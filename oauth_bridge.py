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
import json
import os
import re
import secrets
import socket
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

__version__ = "0.2.0"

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
    except ValueError:
        return None
    qs = urllib.parse.parse_qs(parts.query)
    redirect = (qs.get("redirect_uri") or qs.get("redirect_url") or [None])[0]
    if not redirect:
        return None
    r = urllib.parse.urlsplit(redirect)
    host = r.hostname or ""
    if host not in LOOPBACK_HOSTS and f"[{host}]" not in LOOPBACK_HOSTS:
        return None
    if not r.port:
        return None
    return {
        "port": r.port,
        "path": r.path or "/",
        "redirect_uri": redirect,
        "state": (qs.get("state") or [None])[0],
    }


def looks_like_signin(url):
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    return any(k in qs for k in ("client_id", "response_type", "redirect_uri"))


def build_callback(pasted, target, allow_state_mismatch=False):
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
        p = urllib.parse.urlsplit(pasted)
        host = p.hostname or ""
        if host not in LOOPBACK_HOSTS:
            raise BridgeError(
                f"refusing to forward to {host!r}: the callback must point at "
                "localhost / 127.0.0.1 (copy the URL from the page that failed to load)"
            )
        if p.port != target["port"]:
            raise BridgeError(
                f"callback port {p.port} does not match the tool's listener on "
                f"{target['port']}; make sure you pasted the URL from this login"
            )
        path, query = p.path or target["path"], p.query
    elif pasted.startswith("/"):
        p = urllib.parse.urlsplit(pasted)
        path, query = p.path, p.query
    elif "=" in pasted:
        path, query = target["path"], pasted.lstrip("?")
    else:
        # bare authorization code
        path = target["path"]
        q = {"code": pasted}
        if target.get("state"):
            q["state"] = target["state"]
        query = urllib.parse.urlencode(q)
    qs = urllib.parse.parse_qs(query)
    if "error" not in qs and "code" not in qs and "oauth_token" not in qs:
        raise BridgeError("that does not look like a callback: no code= or error= in it")
    got_state = (qs.get("state") or [None])[0]
    if target.get("state") and got_state != target["state"] and not allow_state_mismatch:
        raise BridgeError(
            "state in the pasted URL does not match this login attempt "
            "(stale tab or a different login). Start over or pass --allow-state-mismatch"
        )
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
            except urllib.error.HTTPError as e:  # 3xx/4xx still means it was delivered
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


PAGE = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>oauth-bridge</title>
<style>body{font:16px system-ui;max-width:42rem;margin:2rem auto;padding:0 1rem}
textarea{width:100%;height:6rem;font:14px monospace}button,a.b{font:inherit;padding:.5rem 1rem;display:inline-block}
code{word-break:break-all}.ok{color:#080}.err{color:#b00}</style>
<h1>oauth-bridge</h1>
<p><b>Step 1.</b> <a class=b href="__URL__" target=_blank rel=noopener>Open the sign-in page</a> and approve.</p>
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
        self.delivered = False
        self.proc = None
        self.web_token = secrets.token_urlsafe(9)
        self.web_msg = ""

    # ---- output helpers -------------------------------------------------
    def emit(self, event, **data):
        if self.args.json:
            print(json.dumps({"event": event, **data}), flush=True)

    def say(self, text=""):
        if not self.args.json:
            print(text, file=sys.stderr, flush=True)

    # ---- URL intake -----------------------------------------------------
    def offer_url(self, url):
        url = url.rstrip(".,;")
        with self.lock:
            if url in self.seen_urls or not looks_like_signin(url):
                return
            self.seen_urls.append(url)
            target = parse_auth_url(url)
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
    def deliver(self, pasted):
        """Validate and replay one pasted callback. Returns (ok, message)."""
        with self.lock:
            target = self.signin
        if not target:
            return False, "no sign-in URL has been seen yet"
        try:
            url = build_callback(pasted, target, self.args.allow_state_mismatch)
            status = replay(url, wait=self.args.listener_wait)
        except BridgeError as e:
            self.emit("error", message=str(e))
            self.say(f"oauth-bridge: {e}")
            return False, str(e)
        self.delivered = True
        self.emit("callback_delivered", status=status)
        self.say(f"oauth-bridge: callback delivered (HTTP {status}). Waiting for the tool to finish...")
        return True, f"delivered (HTTP {status})"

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
        return f"http://127.0.0.1:{self.web_port}/{self.web_token}"

    def start_web(self):
        bridge = self

        class H(http.server.BaseHTTPRequestHandler):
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
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.path.rstrip("/") != "/" + bridge.web_token:
                    return self.send_error(404)
                self._page()

            def do_POST(self):
                if self.path.rstrip("/") != "/" + bridge.web_token:
                    return self.send_error(404)
                n = int(self.headers.get("Content-Length", 0))
                form = urllib.parse.parse_qs(self.rfile.read(min(n, 65536)).decode("utf-8", "replace"))
                ok, msg = bridge.deliver((form.get("cb") or [""])[0])
                bridge.web_msg = '<p class=%s>%s</p>' % ("ok" if ok else "err", html.escape(msg))
                self._page()

        host = self.args.web_host
        self.web_srv = http.server.ThreadingHTTPServer((host, self.args.web or 0), H)
        self.web_port = self.web_srv.server_address[1]
        threading.Thread(target=self.web_srv.serve_forever, daemon=True).start()
        self.emit("web", url=self.web_url())
        self.say(f"oauth-bridge: callback page at {self.web_url()} (in Codespaces/Gitpod, open the forwarded port)")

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
                    [exe] + a.command[1:], env=env, stdin=None if a.child_stdin else subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                reader = proc.stdout.read1 if hasattr(proc.stdout, "read1") else proc.stdout.read
        except PermissionError:
            print(f"oauth-bridge: cannot execute: {a.command[0]}", file=sys.stderr)
            shutil.rmtree(tmp, ignore_errors=True)
            return 126
        self.proc = proc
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
    p = argparse.ArgumentParser(
        prog="oauth-bridge",
        description="Finish a localhost OAuth login on a machine without a browser.",
        usage="oauth-bridge [options] -- COMMAND [ARGS...]",
    )
    p.add_argument("--callback-url", help="callback URL to deliver (non-interactive)")
    p.add_argument("--callback-file", help="watch this file; write the callback URL into it")
    p.add_argument("--web", nargs="?", type=int, const=0, default=None, metavar="PORT",
                   help="serve a small page with the sign-in link and a paste box (random port by default)")
    p.add_argument("--web-host", default="127.0.0.1", help="address for --web (default 127.0.0.1)")
    p.add_argument("--json", action="store_true", help="print JSON events to stdout instead of prompts")
    p.add_argument("--pty", action="store_true", help="run the command on a pseudo-terminal (colours, prompts, tools that need a TTY)")
    p.add_argument("--timeout", type=int, default=0, help="kill the command after N seconds (default: no limit)")
    p.add_argument("--url-timeout", type=int, default=60, help="seconds to wait for a sign-in URL (default 60)")
    p.add_argument("--callback-timeout", type=int, default=0, help="warn if no callback arrives within N seconds")
    p.add_argument("--listener-wait", type=float, default=20.0, help="seconds to keep retrying the tool's listener (default 20)")
    p.add_argument("--allow-state-mismatch", action="store_true", help="skip the OAuth state check (not recommended)")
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
