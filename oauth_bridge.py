#!/usr/bin/env python3
"""oauth-bridge: finish a localhost OAuth login on a machine you are not sitting at.

Wrap any login command:

    oauth-bridge -- gh auth login --web
    oauth-bridge -- gcloud auth login
    oauth-bridge -- mytool login

It catches the sign-in URL (even when the tool tries to open a browser that does
not exist), shows it once, then waits for you, or an agent, to hand back the URL
the browser ended up on. The callback is replayed to the tool's own loopback
listener on this machine. Standard library only, Python 3.10+.
"""
import argparse
import html
import http.server
import http.client
import json
import os
import re
import secrets
import socket
import socketserver
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

__version__ = "0.3.0"

class FastServer(http.server.ThreadingHTTPServer):
    """ThreadingHTTPServer without the reverse-DNS lookup in server_bind, which can
    stall for many seconds on macOS (socket.getfqdn)."""
    daemon_threads = True

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name, self.server_port = host, port


CSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "[::1]", "::1"}
URL_RE = re.compile(r"https?://[^\s\"'<>\\)\]]+")
OPENER_NAMES = [
    "xdg-open", "open", "sensible-browser", "x-www-browser", "www-browser",
    "gnome-open", "kde-open", "kde-open5", "wslview", "firefox", "google-chrome",
    "chromium", "chromium-browser",
]


class BridgeError(Exception):
    pass


def parse_auth_url(url):
    """Return (redirect_uri parts, state) if url is a sign-in URL with a loopback
    redirect, else None."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError as e:
        raise BridgeError(f"malformed sign-in URL: {e}")
    qs = urllib.parse.parse_qs(parts.query)
    redirect = (qs.get("redirect_uri") or qs.get("redirect_url") or [None])[0]
    if not redirect:
        return None
    try:
        r = urllib.parse.urlsplit(redirect)
        port = r.port
    except ValueError as e:
        raise BridgeError(f"malformed redirect_uri in the sign-in URL: {e}")
    host = r.hostname or ""
    if host not in LOOPBACK_HOSTS and f"[{host}]" not in LOOPBACK_HOSTS:
        return None
    if not port:
        return None
    return {
        "port": port,
        "path": r.path or "/",
        "redirect_uri": redirect,
        "state": (qs.get("state") or [None])[0],
    }


def looks_like_signin(url):
    try:
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    except ValueError:
        return False
    return any(k in qs for k in ("client_id", "response_type", "redirect_uri"))


def build_callback(pasted, target, allow_state_mismatch=False, warn=None, allow_bare_code=True):
    """Turn what the user pasted into the exact loopback URL to replay.

    Accepts a full callback URL, a path+query, a query string, or a bare code.
    Refuses anything that is not aimed at the loopback port the tool announced.
    """
    pasted = pasted.strip()
    m = re.search(r"https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?[^\s\"'<>]*", pasted)
    if m:  # pasted a whole line such as: curl 'http://localhost:1/cb?code=..' or "ERR_CONNECTION_REFUSED http://..."
        pasted = m.group(0)
    else:
        m = re.search(r"https?://[^\s\"'<>]+", pasted)
        if m:
            pasted = m.group(0)
    pasted = pasted.strip().strip("<>\"'")
    if not pasted:
        raise BridgeError("nothing pasted")
    if re.match(r"^https?://", pasted, re.I):
        try:
            p = urllib.parse.urlsplit(pasted)
            pport = p.port
        except ValueError as e:
            raise BridgeError(f"malformed callback URL: {e}")
        host = p.hostname or ""
        if host not in LOOPBACK_HOSTS:
            raise BridgeError(
                f"refusing to forward to {host!r}: the callback must point at "
                "localhost / 127.0.0.1 (copy the URL from the page that failed to load)"
            )
        if pport != target["port"]:
            raise BridgeError(
                f"callback port {pport} does not match the tool's listener on "
                f"{target['port']}; make sure you pasted the URL from this login"
            )
        path, query = p.path or target["path"], p.query
    elif pasted.startswith("/"):
        try:
            p = urllib.parse.urlsplit(pasted)
        except ValueError as e:
            raise BridgeError(f"malformed callback: {e}")
        path, query = p.path, p.query
    elif "=" in pasted:
        path, query = target["path"], pasted.lstrip("?")
    else:
        # bare authorization code: the bridge would add the expected state itself, so state is NOT checked
        if target.get("state") and not allow_bare_code and not allow_state_mismatch:
            raise BridgeError(
                "a bare code cannot be checked against this login's state. Paste the full address of the "
                "failed page (http://localhost:PORT/...?code=...&state=...), or pass --allow-bare-code to accept the code without the check"
            )
        if warn and target.get("state"):
            warn("WARNING: you pasted a bare code, so the state check cannot run (the bridge supplies the state itself).")
        path = target["path"]
        q = {"code": pasted}
        if target.get("state"):
            q["state"] = target["state"]
        query = urllib.parse.urlencode(q)
    qs = urllib.parse.parse_qs(query)
    if "error" not in qs and "code" not in qs and "oauth_token" not in qs:
        raise BridgeError("that does not look like a callback: no code= or error= in it")
    got_state = (qs.get("state") or [None])[0]
    expected = target.get("state")
    if expected and got_state != expected:
        if not allow_state_mismatch:
            raise BridgeError(
                "state in the pasted URL does not match this login attempt "
                "(missing or different: stale tab or a different login). Start over or pass --allow-state-mismatch"
            )
        if warn:
            warn("WARNING: --allow-state-mismatch is on and the callback's state "
                 + ("is missing" if not got_state else "does not match")
                 + "; forwarding it anyway, so a callback from another login or a forged one would be accepted")
    elif not expected and warn:
        warn("WARNING: the sign-in URL carried no state, so this callback cannot be checked against the login")
    return f"http://127.0.0.1:{target['port']}{path}" + (f"?{query}" if query else "")


def port_open(port, host="127.0.0.1"):
    try:
        with socket.create_connection((host, port), timeout=1.5):
            return True
    except OSError:
        return False


def replay(url, wait=20.0):
    """GET the callback on the tool's loopback listener. Returns the HTTP status.

    The listener may be a moment late or bound to ::1 only, so retry for `wait`
    seconds across 127.0.0.1, localhost and ::1.
    """
    port = urllib.parse.urlsplit(url).port
    deadline = time.time() + wait
    last = None
    while True:
        for host in ("127.0.0.1", "localhost", "[::1]"):
            u = url.replace("127.0.0.1", host, 1)
            try:
                req = urllib.request.Request(u, headers={"User-Agent": "oauth-bridge"})
                opener = urllib.request.build_opener(_NoRedirect)
                with opener.open(req, timeout=15) as resp:
                    return resp.status
            except urllib.error.HTTPError as e:  # the tool answered; the caller decides what the code means
                return e.code
            except (urllib.error.URLError, ConnectionError, OSError) as e:
                last = e
        if time.time() >= deadline:
            break
        time.sleep(0.4)
    raise BridgeError(
        f"nothing is listening on port {port} any more ({last}). The tool most likely "
        "timed out waiting for the sign-in. Run the login again and be quicker, or raise the tool's timeout"
    )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


# ---- tiny QR code encoder (byte mode, error correction L, versions 1-10) ------
_QR_EC = {1: (7, [(1, 19)]), 2: (10, [(1, 34)]), 3: (15, [(1, 55)]), 4: (20, [(1, 80)]),
          5: (26, [(1, 108)]), 6: (18, [(2, 68)]), 7: (20, [(2, 78)]), 8: (24, [(2, 97)]),
          9: (30, [(2, 116)]), 10: (18, [(2, 68), (2, 69)])}
_QR_ALIGN = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
             7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50]}


def _gf_tables():
    exp, log, x = [0] * 512, [0] * 256, 1
    for i in range(255):
        exp[i], log[x] = x, i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log


_EXP, _LOG = _gf_tables()


def _rs_ec(data, n):
    gen = [1]
    for i in range(n):
        nxt = [0] * (len(gen) + 1)
        for j, g in enumerate(gen):
            nxt[j] ^= g
            if g:
                nxt[j + 1] ^= _EXP[_LOG[g] + i]
        gen = nxt
    rem = [0] * n
    for b in data:
        f = b ^ rem[0]
        rem = rem[1:] + [0]
        if f:
            for j in range(n):
                if gen[j + 1]:
                    rem[j] ^= _EXP[_LOG[gen[j + 1]] + _LOG[f]]
    return rem


def qr_matrix(text):
    """Return a QR code for `text` as a list of rows of booleans (True = dark)."""
    data = text.encode("utf-8")
    for ver in range(1, 11):
        ec, groups = _QR_EC[ver]
        cap = sum(c * d for c, d in groups)
        need = 4 + (8 if ver < 10 else 16) + 8 * len(data)
        if need <= cap * 8:
            break
    else:
        raise ValueError("text too long for the built-in QR code")
    bits = [0, 1, 0, 0]
    ln = len(data)
    bits += [(ln >> i) & 1 for i in range((7 if ver < 10 else 15), -1, -1)]
    for b in data:
        bits += [(b >> i) & 1 for i in range(7, -1, -1)]
    bits += [0] * min(4, cap * 8 - len(bits))
    bits += [0] * (-len(bits) % 8)
    cw = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = [0xEC, 0x11]
    while len(cw) < cap:
        cw.append(pad[(len(cw) - len(bits) // 8) % 2])
    blocks, pos = [], 0
    for count, dlen in groups:
        for _ in range(count):
            blocks.append(cw[pos:pos + dlen])
            pos += dlen
    eccs = [_rs_ec(b, ec) for b in blocks]
    final = []
    for i in range(max(len(b) for b in blocks)):
        for b in blocks:
            if i < len(b):
                final.append(b[i])
    for i in range(ec):
        for e in eccs:
            final.append(e[i])
    out = []
    for b in final:
        out += [(b >> i) & 1 for i in range(7, -1, -1)]
    size = 17 + 4 * ver
    m = [[0] * size for _ in range(size)]
    fn = [[False] * size for _ in range(size)]

    def put(x, y, v, f=True):
        m[y][x] = 1 if v else 0
        if f:
            fn[y][x] = True

    def finder(cx, cy):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                x, y = cx + dx, cy + dy
                if 0 <= x < size and 0 <= y < size:
                    d = max(abs(dx), abs(dy))
                    put(x, y, d not in (2, 4))

    finder(3, 3); finder(size - 4, 3); finder(3, size - 4)
    for i in range(size):
        if not fn[i][6]:
            put(6, i, i % 2 == 0)
        if not fn[6][i]:
            put(i, 6, i % 2 == 0)
    al = _QR_ALIGN[ver]
    for cy in al:
        for cx in al:
            if (cx == 6 and cy == 6) or (cx == 6 and cy == al[-1]) or (cx == al[-1] and cy == 6):
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    put(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)
    mask = 0
    fmt = (1 << 3) | mask  # error correction L = 01
    rem = fmt
    for _ in range(10):
        rem = (rem << 1) ^ ((rem >> 9) * 0x537)
    fbits = ((fmt << 10) | rem) ^ 0x5412
    for i in range(6):
        put(8, i, (fbits >> i) & 1)
    put(8, 7, (fbits >> 6) & 1); put(8, 8, (fbits >> 7) & 1); put(7, 8, (fbits >> 8) & 1)
    for i in range(9, 15):
        put(14 - i, 8, (fbits >> i) & 1)
    for i in range(8):
        put(size - 1 - i, 8, (fbits >> i) & 1)
    for i in range(8, 15):
        put(8, size - 15 + i, (fbits >> i) & 1)
    put(8, size - 8, 1)
    if ver >= 7:
        rem = ver
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        vbits = (ver << 12) | rem
        for i in range(18):
            a, b = size - 11 + i % 3, i // 3
            put(a, b, (vbits >> i) & 1); put(b, a, (vbits >> i) & 1)
    i, right = 0, size - 1
    while right >= 1:
        if right == 6:
            right = 5
        for vert in range(size):
            for j in range(2):
                x = right - j
                y = size - 1 - vert if ((right + 1) & 2) == 0 else vert
                if not fn[y][x] and i < len(out):
                    m[y][x] = out[i]
                    i += 1
        right -= 2
    for y in range(size):
        for x in range(size):
            if not fn[y][x] and (x + y) % 2 == 0:
                m[y][x] ^= 1
    return [[bool(v) for v in row] for row in m]


def qr_ansi(text, quiet=2):
    """Render a QR code for the terminal using half blocks on a white background,
    so it scans on dark and light themes alike."""
    m = qr_matrix(text)
    n = len(m) + 2 * quiet
    grid = [[False] * n for _ in range(n)]
    for y, row in enumerate(m):
        for x, v in enumerate(row):
            grid[y + quiet][x + quiet] = v
    if n % 2:
        grid.append([False] * n)
    lines = []
    for y in range(0, len(grid), 2):
        s = ""
        for x in range(n):
            t, b = grid[y][x], grid[y + 1][x]
            s += " " if not t and not b else "\u2580" if t and not b else "\u2584" if b and not t else "\u2588"
        lines.append("\x1b[30;47m" + s + "\x1b[0m")
    return "\n".join(lines)


IS_WIN = os.name == "nt"


def make_shims(dirpath, spool):
    """Create fake browser launchers that record the URL instead of opening it."""
    if IS_WIN:
        py = sys.executable
        helper = os.path.join(dirpath, "_record.py")
        with open(helper, "w") as f:
            f.write("import sys\nopen(%r,'a').write(sys.argv[-1]+'\\n')\n" % spool)
        for name in OPENER_NAMES:
            with open(os.path.join(dirpath, name + ".cmd"), "w") as f:
                f.write('@echo off\r\n"%s" "%s" %%*\r\n' % (py, helper))
        return os.path.join(dirpath, "xdg-open.cmd")
    script = "#!/bin/sh\nfor a in \"$@\"; do last=\"$a\"; done\nprintf '%s\\n' \"$last\" >> \"" + spool + "\"\nexit 0\n"
    for name in OPENER_NAMES:
        p = os.path.join(dirpath, name)
        with open(p, "w") as f:
            f.write(script)
        os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return os.path.join(dirpath, "xdg-open")


def lan_ip_if_open(host):
    """Address to print in the web link: loopback stays loopback; 0.0.0.0 shows the LAN address."""
    if host not in ("0.0.0.0", "::", ""):
        return host
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


def catch(argv):
    """Run on the machine with the browser: listen on the callback port, forward what arrives."""
    p = argparse.ArgumentParser(prog="oauth-bridge catch",
                                description="Catch the localhost redirect on this machine and carry it to the bridge.")
    p.add_argument("bridge_url", help="the link printed by `oauth-bridge --web ...`")
    p.add_argument("--timeout", type=int, default=600, help="stop after N seconds (default 600)")
    p.add_argument("--listen-port", type=int, help="listen here instead of the tool's port (testing; the browser must then be sent here)")
    a = p.parse_args(argv)
    base = a.bridge_url.rstrip("/")
    try:
        info = json.load(urllib.request.urlopen(base + "/info", timeout=10))
    except urllib.error.HTTPError as e:
        print(f"oauth-bridge catch: the bridge answered {e.code} {e.reason}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as e:
        print(f"oauth-bridge catch: cannot reach the bridge: {e}", file=sys.stderr)
        return 2
    port = info.get("port")
    if not port:
        print("oauth-bridge catch: the tool has no localhost sign-in yet (or it does not need one)", file=sys.stderr)
        return 2
    result = {}
    lport = a.listen_port or port

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *x):
            pass

        def do_GET(self):
            if self.path.startswith("/favicon"):
                return self.send_error(404)
            full = f"http://localhost:{port}{self.path}"
            try:
                req = urllib.request.Request(base + "/cb", data=full.encode(), method="POST")
                resp = json.load(urllib.request.urlopen(req, timeout=60))
                ok, msg = True, resp.get("message", "")
            except urllib.error.HTTPError as e:
                try:
                    msg = json.load(e).get("message", str(e))
                except ValueError:
                    msg = str(e)
                ok = False
            except OSError as e:
                ok, msg = False, str(e)
            result["ok"] = ok
            body = ("<h2>Callback sent to the tool.</h2><p>%s</p><p>Check the tool's own output to confirm the login finished.</p>" % html.escape(msg) if ok else "<h2>Could not finish the login</h2><p>%s</p>" % html.escape(msg)).encode()
            self.send_response(200 if ok else 502)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            print("oauth-bridge catch: " + ("delivered " + msg if ok else "failed: " + msg), file=sys.stderr)

    servers = []
    for host, cls in (("127.0.0.1", FastServer), ("::1", FastServer)):
        try:
            if host == "::1":
                class V6(cls):
                    address_family = socket.AF_INET6
                srv = V6((host, lport), H)
            else:
                srv = cls((host, lport), H)
            servers.append(srv)
        except OSError as e:
            if host == "127.0.0.1":
                print(f"oauth-bridge catch: port {lport} on this machine is busy ({e}). Close what uses it, or paste the address instead.", file=sys.stderr)
                return 3
    for srv in servers:
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"oauth-bridge catch: listening on localhost:{lport}. Open the sign-in link here and approve:", file=sys.stderr)
    if info.get("signin_url"):
        print("  " + info["signin_url"], file=sys.stderr)
    end = time.time() + a.timeout
    while time.time() < end and not result.get("ok"):
        time.sleep(0.2)
    for srv in servers:
        srv.shutdown()
    if not result.get("ok"):
        print("oauth-bridge catch: nothing was delivered", file=sys.stderr)
        return 1
    return 0


PAGE = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>oauth-bridge</title>
<style>body{font:16px system-ui;max-width:42rem;margin:2rem auto;padding:0 1rem}
textarea{width:100%;height:6rem;font:14px monospace}button,a.b{font:inherit;padding:.5rem 1rem;display:inline-block}
code{word-break:break-all}.ok{color:#080}.err{color:#b00}</style>
<h1>oauth-bridge</h1>
<p><b>Step 1.</b> <a class=b href="__URL__" target=_blank rel="noopener noreferrer">Open the sign-in page</a> and approve.</p>
<p><b>Step 2.</b> The next page will say it cannot connect to <code>localhost:__PORT__</code>. That is expected.
Copy the full address of that page and paste it here:</p>
<form method=post><textarea name=cb placeholder="http://localhost:__PORT__/...?code=..." autofocus></textarea>
<p><button>Send to the tool</button></p></form>__MSG__"""


class Bridge:
    def __init__(self, args):
        self.args = args
        self.seen_urls = []
        self.signin = None  # parsed target of the latest loopback sign-in
        self.signin_url = None
        self.lock = threading.Lock()
        self.deliver_lock = threading.RLock()  # check, deliver and close happen as one step
        self.delivered = False
        self.proc = None
        self.web_token = secrets.token_urlsafe(9)
        self.web_msg = ""
        self.web_closed = False
        self.bad_attempts = 0
        self.expires = time.time() + args.link_ttl if args.link_ttl else 0

    # ---- output helpers -------------------------------------------------
    def emit(self, event, **data):
        if self.args.json:
            print(json.dumps({"event": event, **data}), flush=True)

    def say(self, text=""):
        if not self.args.json:
            print(text, file=sys.stderr, flush=True)

    # ---- URL intake -----------------------------------------------------
    def resolve_local_start(self, url):
        """Some tools (kubelogin) open http://localhost:PORT/ , a start page on their
        own listener that redirects to the real sign-in page. Follow that one hop
        (loopback only, no body read) and return the Location it points to."""
        try:
            p = urllib.parse.urlsplit(url)
            if p.scheme != "http" or (p.hostname or "") not in LOOPBACK_HOSTS or not p.port:
                return None
            conn = http.client.HTTPConnection(p.hostname, p.port, timeout=3)
            conn.request("GET", (p.path or "/") + (("?" + p.query) if p.query else ""))
            r = conn.getresponse()
            loc = r.getheader("Location") if r.status in (301, 302, 303, 307, 308) else None
            conn.close()
            if loc and looks_like_signin(loc) and loc.startswith(("http://", "https://")):
                return loc
        except (OSError, ValueError, http.client.HTTPException):
            pass
        return None

    def may_be_start_page(self, url):
        """Only probe http://localhost:PORT[/] URLs. Never probe the tool's own callback address:
        a code-less hit there makes many tools (oauth2c) abort the login."""
        if not re.match(r"http://(localhost|127\.0\.0\.1|\[::1\]):\d+", url):
            return False
        try:
            p = urllib.parse.urlsplit(url)
            port = p.port
        except ValueError:
            return False
        if p.path not in ("", "/") or p.query:
            return False
        sig = self.signin
        if sig is not None and sig.get("port") == port:
            return False
        return True

    def offer_url(self, url):
        url = url.rstrip(".,;")
        if not looks_like_signin(url) and url not in self.seen_urls and self.may_be_start_page(url):
            loc = None
            for _ in range(10):  # the listener may need a moment to come up
                loc = self.resolve_local_start(url)
                if loc or self.proc is None or self.proc.poll() is not None:
                    break
                time.sleep(0.3)
            if loc:
                self.seen_urls.append(url)
                url = loc
        with self.lock:
            if url in self.seen_urls or not looks_like_signin(url):
                return
            self.seen_urls.append(url)
            try:
                target = parse_auth_url(url)
            except BridgeError as e:
                self.emit("error", message=str(e))
                self.say(f"oauth-bridge: ignoring a sign-in URL: {e}")
                return
            if target is None and self.signin is not None:
                return  # keep waiting on the loopback sign-in we already have
            self.signin, self.signin_url = target, url
            self.delivered = False
        self.announce()

    def announce(self):
        if self.signin:
            port = self.signin["port"]
            self.emit("signin_url", url=self.signin_url, callback_port=port)
            self.say("")
            self.say("oauth-bridge: open this URL in any browser, sign in and approve:")
            self.say("")
            self.say("  " + self.signin_url)
            self.say("")
            self.say(f"The browser will end on http://localhost:{port}/... and say it can't connect.")
            self.say("That is expected. Copy the full address of that page and paste it here.")
            if self.args.callback_file:
                self.say(f"(Agents: write it to {self.args.callback_file})")
            if self.args.web is not None:
                self.say(f"(Or open the bridge page: {self.web_url()})")
            self.say("")
        else:
            self.emit("signin_url", url=self.signin_url, callback_port=None)
            self.say("")
            self.say("oauth-bridge: sign-in link (no localhost callback needed, the tool carries on by itself):")
            self.say("  " + self.signin_url)
            self.say("")

    # ---- delivering a callback ------------------------------------------
    def warn(self, msg):
        self.emit("warning", message=msg)
        print("oauth-bridge: " + msg, file=sys.stderr, flush=True)  # always shown, even with --json

    def deliver(self, pasted):
        """Validate and replay one pasted callback. Returns (ok, message)."""
        with self.deliver_lock:
            return self._deliver(pasted)

    def _deliver(self, pasted):
        if self.args.stdin_code and self.proc is not None and not re.search(r"https?://(localhost|127\.0\.0\.1|\[::1\])", pasted):
            # tools such as `claude auth login` also accept the code typed into their own prompt
            try:
                self.proc.stdin.write((pasted.strip() + "\n").encode())
                self.proc.stdin.flush()
            except (OSError, ValueError, AttributeError):
                return False, "the tool is not reading its input any more"
            self.delivered = True
            self.emit("code_sent_to_tool")
            self.say("oauth-bridge: sent what you pasted to the tool's own prompt. Waiting for the tool to finish...")
            return True, "sent to the tool's prompt"
        with self.lock:
            target = self.signin
        if not target:
            return False, "no sign-in URL has been seen yet"
        try:
            url = build_callback(pasted, target, self.args.allow_state_mismatch, warn=self.warn, allow_bare_code=self.args.allow_bare_code)
            cb_qs = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
            prov_err = (cb_qs.get("error") or [None])[0]
            prov_desc = (cb_qs.get("error_description") or [""])[0]
            if prov_err:
                # the provider refused (access_denied, temporarily_unavailable, ...): name it for the
                # user, then still forward it so the tool can stop waiting and fail cleanly
                self.emit("provider_error", error=prov_err, description=prov_desc)
                self.say(f"oauth-bridge: the provider refused the sign-in: {prov_err}"
                         + (f" ({prov_desc})" if prov_desc else "")
                         + ". Forwarding that to the tool so it can stop waiting...")
            status = replay(url, wait=self.args.listener_wait)
        except BridgeError as e:
            self.emit("error", message=str(e))
            self.say(f"oauth-bridge: {e}")
            return False, str(e)
        if status >= 400:
            # the request arrived, but the tool refused it: not a delivery, the link stays usable
            msg = (f"the tool's listener answered HTTP {status}, so it did not accept this callback "
                   "(expired or reused code, wrong path, or a tool error). Check the tool's own output")
            if prov_err:
                msg = (f"the provider refused the sign-in: {prov_err}"
                       + (f" ({prov_desc})" if prov_desc else "") + ". The refusal was forwarded; " + msg)
            self.emit("callback_rejected", status=status, message=msg)
            self.say(f"oauth-bridge: {msg}")
            return False, msg
        self.delivered = True
        self.emit("callback_delivered", status=status)
        if prov_err:
            msg = (f"the provider refused the sign-in: {prov_err}"
                   + (f" ({prov_desc})" if prov_desc else "")
                   + f". The refusal was passed to the tool (HTTP {status}); the login did not complete. Start over to try again")
            self.say(f"oauth-bridge: {msg}")
            return True, msg
        self.say(f"oauth-bridge: callback sent and accepted by the tool (HTTP {status}). That only means the request arrived; "
                 "the login is done when the tool says so. Waiting for the tool to finish...")
        return True, f"callback accepted by the tool (HTTP {status}); the login is finished only when the tool reports it"

    # ---- child output ---------------------------------------------------
    def pump(self, read, sink):
        buf = b""
        while True:
            try:
                chunk = read(4096)
            except OSError:
                break
            if not chunk:
                break
            sink.buffer.write(chunk)
            sink.buffer.flush()
            buf += chunk
            *lines, buf = buf.split(b"\n")
            for raw in lines:
                for m in URL_RE.findall(raw.decode("utf-8", "replace")):
                    self.offer_url(m)
        for m in URL_RE.findall(buf.decode("utf-8", "replace")):
            self.offer_url(m)

    def watch_spool(self, spool, stop):
        pos = 0
        while not stop.is_set():
            try:
                with open(spool) as f:
                    f.seek(pos)
                    chunk = f.read()
                    pos = f.tell()
                for line in chunk.splitlines():
                    if line.strip().startswith(("http://", "https://")):
                        self.offer_url(line.strip())
            except FileNotFoundError:
                pass
            time.sleep(0.15)

    # ---- callback sources -----------------------------------------------
    def web_url(self):
        host = self.args.public_host or lan_ip_if_open(self.args.web_host)
        return f"http://{host}:{self.web_port}/{self.web_token}"

    def web_state(self):
        """None if the link is usable, else (http status, reason)."""
        if self.web_closed:
            return 410, "this link was already used"
        if self.expires and time.time() > self.expires:
            return 410, "this link has expired"
        if self.args.max_attempts and self.bad_attempts >= self.args.max_attempts:
            return 429, "too many failed attempts, link disabled"
        return None

    def start_web(self):
        bridge = self

        class H(http.server.BaseHTTPRequestHandler):
            timeout = 3  # every socket read has a deadline (slow or half-open clients)

            def log_message(self, *a):
                pass

            def _page(self, code=200):
                t = bridge.signin
                if not t:
                    body = "<p>Waiting for the tool to show its sign-in link... reload in a moment.</p>"
                else:
                    body = (PAGE.replace("__URL__", html.escape(bridge.signin_url, quote=True))
                            .replace("__PORT__", str(t["port"])).replace("__MSG__", bridge.web_msg))
                data = body.encode()
                self.send_response(code)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")  # the page URL contains the link token
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Content-Security-Policy", CSP)
                self.end_headers()
                self.wfile.write(data)

            def _gate(self):
                path = self.path.split("?")[0].rstrip("/")
                base = "/" + bridge.web_token
                if path != base and path not in (base + "/info", base + "/cb"):
                    self.send_error(404)
                    return None
                bad = bridge.web_state()
                if bad:
                    self.send_error(*bad)
                    return None
                return path[len(base):]

            def do_GET(self):
                sub = self._gate()
                if sub is None:
                    return
                if sub == "/info":
                    t = bridge.signin
                    data = json.dumps({"port": t["port"] if t else None, "signin_url": bridge.signin_url}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(data)
                elif sub == "":
                    self._page()
                else:
                    self.send_error(405)

            def do_POST(self):
                sub = self._gate()
                if sub is None:
                    return
                try:
                    n = int(self.headers.get("Content-Length", 0))
                except ValueError:
                    n = -1
                if n < 0:
                    self.send_error(400, "bad Content-Length")
                    return
                raw = self.rfile.read(min(n, 65536)).decode("utf-8", "replace")
                pasted = raw if sub == "/cb" and not raw.startswith("cb=") else (urllib.parse.parse_qs(raw).get("cb") or [""])[0]
                with bridge.deliver_lock:  # two simultaneous requests: only one can consume the link
                    bad = bridge.web_state()
                    if bad:
                        ok = None
                    else:
                        ok, msg = bridge.deliver(pasted)
                        if ok:
                            if not bridge.args.reusable_link:
                                bridge.web_closed = True
                        else:
                            bridge.bad_attempts += 1
                if ok is None:
                    self.send_error(*bad)
                    return
                if sub == "/cb":
                    data = json.dumps({"ok": ok, "message": msg}).encode()
                    self.send_response(200 if ok else 400)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                bridge.web_msg = '<p class=%s>%s</p>' % ("ok" if ok else "err", html.escape(msg))
                self._page()

        host = self.args.web_host
        class Capped(FastServer):
            daemon_threads = True
            request_queue_size = 128
            slots = threading.BoundedSemaphore(64)  # at most 64 requests in flight

            def process_request(self, request, client_address):
                if not self.slots.acquire(blocking=False):
                    try:
                        request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    except OSError:
                        pass
                    return self.shutdown_request(request)
                return super().process_request(request, client_address)

            def process_request_thread(self, request, client_address):
                try:
                    super().process_request_thread(request, client_address)
                finally:
                    self.slots.release()

        self.web_srv = Capped((host, self.args.web or 0), H)
        self.web_port = self.web_srv.server_address[1]
        threading.Thread(target=self.web_srv.serve_forever, daemon=True).start()
        self.emit("web", url=self.web_url())
        self.say(f"oauth-bridge: callback page at {self.web_url()}")
        if self.args.link_ttl:
            self.say(f"(one-time link, expires in {self.args.link_ttl // 60} min; gives up after {self.args.max_attempts} bad pastes)")
        if self.args.qr:
            try:
                self.say(qr_ansi(self.web_url()))
            except ValueError as e:
                self.say(f"oauth-bridge: no QR code: {e}")
        if self.args.web_host not in ("127.0.0.1", "localhost", "::1"):
            self.say("oauth-bridge: the page is reachable from your network; only share the link with yourself.")
        self.say("On your laptop, finish automatically with:  oauth-bridge catch " + self.web_url())

    def read_callbacks(self, proc, stop):
        """Yield pasted callbacks from --callback-url, --callback-file or stdin."""
        a = self.args
        if a.callback_url:
            yield a.callback_url
            return
        if a.callback_file:
            seen = None
            while not stop.is_set() and proc.poll() is None:
                try:
                    with open(a.callback_file) as f:
                        txt = f.read().strip()
                    if txt and txt != seen:
                        seen = txt
                        yield txt
                except FileNotFoundError:
                    pass
                time.sleep(0.3)
            return
        if a.web is not None and not sys.stdin.isatty():
            while not stop.is_set() and proc.poll() is None:
                time.sleep(0.3)
            return
        if not sys.stdin or sys.stdin.closed:
            return
        while not stop.is_set() and proc.poll() is None:
            if sys.stdin.isatty():
                self.say("paste callback URL> ")
            line = sys.stdin.readline()
            if line == "":
                return
            if line.strip():
                yield line.strip()

    def run(self):
        a = self.args
        if a.allow_state_mismatch:
            self.warn("WARNING: --allow-state-mismatch turns off the OAuth state check. A callback from a "
                      "different login, or one crafted by someone else, will be forwarded to the tool.")
        tmp = tempfile.mkdtemp(prefix="oauth-bridge-")
        spool = os.path.join(tmp, "urls.txt")
        open(spool, "w").close()
        shimdir = os.path.join(tmp, "bin")
        os.makedirs(shimdir)
        browser = make_shims(shimdir, spool)
        env = dict(os.environ)
        env["BROWSER"] = browser
        env["PATH"] = shimdir + os.pathsep + env.get("PATH", "")
        env["OAUTH_BRIDGE"] = "1"
        exe = shutil.which(a.command[0])  # resolve on the real PATH, not the shim PATH
        if exe is None:
            print(f"oauth-bridge: command not found: {a.command[0]}", file=sys.stderr)
            shutil.rmtree(tmp, ignore_errors=True)
            return 127
        stop = threading.Event()
        master = None
        try:
            if a.pty and not IS_WIN:
                import pty
                master, slave = pty.openpty()
                proc = subprocess.Popen([exe] + a.command[1:], env=env, stdin=slave, stdout=slave,
                                        stderr=slave, close_fds=True, start_new_session=True)
                os.close(slave)
                reader = lambda n: os.read(master, n)
            else:
                proc = subprocess.Popen(
                    [exe] + a.command[1:], env=env,
                    stdin=subprocess.PIPE if a.stdin_code else (None if a.child_stdin else subprocess.DEVNULL),
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                reader = proc.stdout.read1 if hasattr(proc.stdout, "read1") else proc.stdout.read
        except PermissionError:
            print(f"oauth-bridge: cannot execute: {a.command[0]}", file=sys.stderr)
            shutil.rmtree(tmp, ignore_errors=True)
            return 126
        self.proc = proc

        def bail(signum, _frame):
            try:
                proc.terminate()
            except OSError:
                pass
            shutil.rmtree(tmp, ignore_errors=True)
            os._exit(128 + signum)
        if threading.current_thread() is threading.main_thread():
            for name in ("SIGINT", "SIGTERM", "SIGHUP"):
                if hasattr(signal, name):
                    signal.signal(getattr(signal, name), bail)
        if a.web is not None:
            self.start_web()
        threading.Thread(target=self.pump, args=(reader, sys.stderr if a.json else sys.stdout), daemon=True).start()
        threading.Thread(target=self.watch_spool, args=(spool, stop), daemon=True).start()

        def deliver_loop():
            deadline = time.time() + a.url_timeout
            while time.time() < deadline and proc.poll() is None and not self.signin_url:
                time.sleep(0.1)
            if proc.poll() is not None:
                return
            if not self.signin_url:
                self.say(f"oauth-bridge: no sign-in URL seen after {a.url_timeout}s, waiting for the command to finish")
                return
            started = time.time()
            for pasted in self.read_callbacks(proc, stop):
                if pty_forward(pasted):
                    continue
                ok, _ = self.deliver(pasted)
                if ok or a.callback_url:
                    return
                if a.callback_timeout and time.time() - started > a.callback_timeout:
                    return

        def pty_forward(line):
            # in --pty mode, lines that are not callbacks go to the tool (e.g. "press Enter")
            if master is None:
                return False
            if re.search(r"(code=|error=|https?://(localhost|127\.0\.0\.1|\[::1\]))", line):
                return False
            os.write(master, (line + "\n").encode())
            return True

        threading.Thread(target=deliver_loop, daemon=True).start()
        if a.callback_timeout:
            def nag():
                end = time.time() + a.callback_timeout
                while time.time() < end and proc.poll() is None and not stop.is_set():
                    time.sleep(0.5)
                if proc.poll() is None and self.signin and not self.delivered and not stop.is_set():
                    msg = f"no callback received after {a.callback_timeout}s; the tool may time out soon"
                    self.emit("warning", message=msg)
                    self.say("oauth-bridge: " + msg)
            threading.Thread(target=nag, daemon=True).start()
        try:
            rc = proc.wait(timeout=a.timeout if a.timeout else None)
        except subprocess.TimeoutExpired:
            proc.kill()
            self.say(f"oauth-bridge: gave up after {a.timeout}s")
            rc = 124
        stop.set()
        time.sleep(0.2)
        self.emit("exit", code=rc, delivered=self.delivered)
        if a.web is not None:
            self.web_srv.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
        return rc


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "catch":
        return catch(argv[1:])
    p = argparse.ArgumentParser(
        prog="oauth-bridge",
        description="Finish a localhost OAuth login on a machine without a browser.",
        usage="oauth-bridge [options] -- COMMAND [ARGS...]",
    )
    p.add_argument("--callback-url", help="callback URL to deliver (non-interactive)")
    p.add_argument("--callback-file", help="watch this file; write the callback URL into it")
    p.add_argument("--web", nargs="?", type=int, const=0, default=None, metavar="PORT",
                   help="serve a small page with the sign-in link and a paste box (random port by default)")
    p.add_argument("--web-host", default="127.0.0.1", help="address for --web (default 127.0.0.1; use 0.0.0.0 to reach it from a phone on your network)")
    p.add_argument("--public-host", help="host name or address to print in the --web link (default: the bind address)")
    p.add_argument("--qr", action="store_true", help="print a QR code of the --web link")
    p.add_argument("--link-ttl", type=int, default=900, help="seconds the --web link works (default 900, 0 = no limit)")
    p.add_argument("--max-attempts", type=int, default=5, help="disable the --web link after N bad pastes (default 5, 0 = no limit)")
    p.add_argument("--reusable-link", action="store_true", help="keep the --web link open after a successful delivery")
    p.add_argument("--json", action="store_true", help="print JSON events to stdout instead of prompts")
    p.add_argument("--pty", action="store_true", help="run the command on a pseudo-terminal (colours, prompts, tools that need a TTY)")
    p.add_argument("--timeout", type=int, default=0, help="kill the command after N seconds (default: no limit)")
    p.add_argument("--url-timeout", type=int, default=60, help="seconds to wait for a sign-in URL (default 60)")
    p.add_argument("--callback-timeout", type=int, default=0, help="warn if no callback arrives within N seconds")
    p.add_argument("--listener-wait", type=float, default=20.0, help="seconds to keep retrying the tool's listener (default 20)")
    p.add_argument("--allow-bare-code", action="store_true", help="accept a pasted bare code without the OAuth state check (by default the full callback address is required)")
    p.add_argument("--allow-state-mismatch", action="store_true", help="skip the OAuth state check. UNSAFE: forged or stale callbacks get forwarded (a warning is printed)")
    p.add_argument("--stdin-code", action="store_true", help="send pasted text that is not a localhost URL (for example a code shown by the sign-in page) to the tool's own prompt")
    p.add_argument("--child-stdin", action="store_true", help="pass our stdin to the command")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("command", nargs=argparse.REMAINDER)
    args = p.parse_args(argv)
    if args.command and args.command[0] == "--":
        args.command = args.command[1:]
    if not args.command:
        p.error("give the login command after --, e.g. oauth-bridge -- gh auth login --web")
    return Bridge(args).run()


if __name__ == "__main__":
    sys.exit(main())
