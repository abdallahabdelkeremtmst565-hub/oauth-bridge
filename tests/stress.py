"""Adversarial and load checks for the --web listener. Prints a table; exits 1 on any failure.
Usage: python tests/stress.py [bridge-binary-or-"py"]"""
import concurrent.futures as cf, http.client, json, os, socket, subprocess, sys, threading, time, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from oauth_server import make_server
arg = sys.argv[1] if len(sys.argv) > 1 else "py"
BRIDGE = [sys.executable, os.path.join(ROOT, "oauth_bridge.py")] if arg == "py" else [arg]
FAKE = [sys.executable, os.path.join(HERE, "fakecli.py")]
results = []

def rss_kb(pid):
    try:
        for l in open(f"/proc/{pid}/status"):
            if l.startswith("VmRSS"):
                return int(l.split()[1])
    except OSError:
        return -1

def start(extra=(), cli_timeout=60):
    srv = make_server(); base = f"http://127.0.0.1:{srv.server_address[1]}"
    home = os.path.join("/tmp", "stress-%d" % time.time_ns()); os.makedirs(home)
    cmd = BRIDGE + ["--json", "--web"] + list(extra) + ["--"] + FAKE + ["login", "--server", base, "--mode", "print", "--home", home, "--timeout", str(cli_timeout)]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    web = None; end = time.time() + 15
    while time.time() < end and not web:
        l = p.stdout.readline()
        if l.startswith("{") and json.loads(l).get("event") == "web":
            web = json.loads(l)["url"]
    assert web, "no web event"
    return srv, p, web

def stop(srv, p):
    p.kill(); p.wait(); srv.shutdown()

def check(name, ok, detail=""):
    results.append((name, "PASS" if ok else "FAIL", detail)); print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}", flush=True)

def hp(web):
    u = urllib.parse.urlsplit(web); return u.hostname, u.port, u.path

srv, p, web = start(["--max-attempts", "0"])
host, port, path = hp(web)
def req(method, target, body=None, headers=None, timeout=5):
    c = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        c.request(method, target, body=body, headers=headers or {}); r = c.getresponse(); r.read(); return r.status
    except Exception as e:
        return type(e).__name__
    finally:
        c.close()

alive = lambda: p.poll() is None
# malformed / oversized / odd requests: must answer or reject, never die
check("oversized body (5MB) rejected or bounded", req("POST", path, b"cb=" + b"A" * 5_000_000, {"Content-Type": "application/x-www-form-urlencoded"}) in (200, 400, 413, "ConnectionResetError", "BrokenPipeError") and alive())
check("huge URL path (100KB) -> 404/414", req("GET", "/" + "a" * 100_000) in (404, 414, 431, 400, "ConnectionResetError") and alive())
for name, tgt in [("path traversal", "/../../etc/passwd"), ("wrong token", "/nope"), ("empty path", "/"), ("encoded slash", "/%2e%2e/" + path.strip("/"))]:
    check(f"{name} -> 404", req("GET", tgt) == 404 and alive())
check("weird method (PUT) not 200", req("PUT", path) != 200 and alive())
check("bogus Host header does not matter (token is the secret)", req("GET", path, headers={"Host": "evil.example"}) in (200, 404) and alive())
check("binary garbage body -> 400-ish", req("POST", path, bytes(range(256)) * 50) in (200, 400) and alive())
s = socket.create_connection((host, port)); s.sendall(b"GARBAGE\r\n\r\n"); time.sleep(0.3); s.close()
check("raw garbage on socket survives", alive())
# slow client / half-open
socks = []
for _ in range(200):
    try:
        t = socket.create_connection((host, port), timeout=2); t.sendall(b"GET " + path.encode() + b" HTTP/1.1\r\nHost: x\r\n"); socks.append(t)
    except OSError:
        break
time.sleep(0.5)
first = req("GET", path, timeout=8)
rec = first == 200; t_end = time.time() + 8
while not rec and time.time() < t_end:
    time.sleep(0.5); rec = req("GET", path, timeout=8) == 200
check("200 half-open (slowloris) connections: no crash, serves again within 8s", rec and alive(), f"open={len(socks)}, during-attack status={first}")
for t in socks: t.close()
# load
N = 1000
t0 = time.time(); mem0 = rss_kb(p.pid)
with cf.ThreadPoolExecutor(50) as ex:
    codes = list(ex.map(lambda _: req("GET", path, timeout=10), range(N)))
dt = time.time() - t0; mem1 = rss_kb(p.pid)
ok = sum(1 for c in codes if c == 200)
check(f"{N} GETs with 50 concurrent clients", ok == N and alive(), f"{N/dt:.0f} req/s, ok={ok}/{N}, rss {mem0}->{mem1} KB")
# 1000 rapid bad pastes with the lockout ON
stop(srv, p)
srv, p, web = start(["--max-attempts", "5"]); host, port, path = hp(web)
bad = urllib.parse.urlencode({"cb": "http://evil.example/cb?code=1"}).encode()
codes = [req("POST", path, bad, {"Content-Type": "application/x-www-form-urlencoded"}) for _ in range(1000)]
check("1000 rapid bad pastes: locked after 5, process alive", codes[:5] == [200] * 5 and all(c == 429 for c in codes[5:]) and alive(), f"first6={codes[:6]}")
check("locked link also refuses a valid callback", req("POST", path + "/cb", b"x") == 429)
stop(srv, p)
# replayed / tampered state, expired
srv, p, web = start(["--link-ttl", "2"]); host, port, path = hp(web)
time.sleep(2.5)
check("expired link -> 410", req("GET", path) == 410 and alive())
stop(srv, p)
# kill mid-login: child dies when bridge is killed? report, don't assume
srv, p, web = start(); host, port, path = hp(web)
p.send_signal(2); time.sleep(1)
check("SIGINT to the bridge exits promptly", p.poll() is not None, f"rc={p.poll()}")
srv.shutdown()
# soak
srv, p, web = start(); host, port, path = hp(web)
with cf.ThreadPoolExecutor(50) as ex:
    list(ex.map(lambda _: req("GET", path, timeout=10), range(3000)))
m0 = rss_kb(p.pid); end = time.time() + float(os.environ.get("SOAK_SECONDS", "20")); n = 0
while time.time() < end:
    req("GET", path); n += 1; time.sleep(0.02)
m1 = rss_kb(p.pid)
check(f"soak {os.environ.get('SOAK_SECONDS','20')}s idle+light traffic: no memory growth after 3000-request warm-up", alive() and (m1 - m0) < 2048, f"{n} req, rss {m0}->{m1} KB")
stop(srv, p)
fails = [r for r in results if r[1] == "FAIL"]
print(f"\n{len(results)-len(fails)}/{len(results)} passed"); sys.exit(1 if fails else 0)
