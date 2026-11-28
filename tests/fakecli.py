#!/usr/bin/env python3
"""A stand-in for a real CLI's `login`: loopback listener + PKCE + token exchange,
the same shape as gh, gcloud, codex, az, firebase and friends."""
import argparse, base64, hashlib, json, os, secrets, socket, subprocess, sys, threading, time
import urllib.parse, urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer

ap = argparse.ArgumentParser()
ap.add_argument("cmd")
ap.add_argument("--server", required=True)
ap.add_argument("--mode", default="xdg", choices=["xdg", "webbrowser", "print", "device", "startpage"])
ap.add_argument("--timeout", type=int, default=20)
ap.add_argument("--home", required=True)
ap.add_argument("--path", default="/callback")
ap.add_argument("--require-tty", action="store_true")
ap.add_argument("--prompt-code", action="store_true")
ap.add_argument("--fixed-port", type=int, default=0)      # lets a test precompute the callback URL
ap.add_argument("--fixed-state", default="")
ap.add_argument("--fixed-verifier", default="")
ap.add_argument("--print-redirect", action="store_true")  # like oauth2c: echo our own callback address
ap.add_argument("--respond-status", type=int, default=200)  # answer the callback with this status and ignore it
ap.add_argument("--linger", type=float, default=0)        # keep running after the login, like a slow tool
a = ap.parse_args()

if a.require_tty and not (sys.stdin.isatty() and sys.stdout.isatty()):
    print("error: this command needs a terminal", flush=True); sys.exit(4)
if a.mode == "device":
    print("Open https://example.com/device and enter code ABCD-1234", flush=True)
    time.sleep(1)
    open(os.path.join(a.home, "token"), "w").write("device-ok")
    print("Logged in (device flow)", flush=True)
    sys.exit(0)

got = {}
class H(BaseHTTPRequestHandler):
    def log_message(self, *x): pass
    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        if u.path == "/" and a.mode == "startpage":
            self.send_response(302); self.send_header("Location", url); self.end_headers(); return
        if u.path != a.path:
            self.send_response(404); self.end_headers(); return
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        if a.respond_status >= 400:
            self.send_response(a.respond_status); self.end_headers(); self.wfile.write(b"refused"); return
        if "code" not in q and "error" not in q:
            got["bad"] = 1   # a code-less hit on the callback: this tool would abort the login
        got.update(q)
        self.send_response(200); self.end_headers(); self.wfile.write(b"You can close this tab.")

s = socket.socket(); s.bind(("127.0.0.1", a.fixed_port)); port = s.getsockname()[1]; s.close()
class FastHTTPServer(HTTPServer):
    def server_bind(self):  # skip socket.getfqdn(), which can stall on macOS
        import socketserver
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


httpd = FastHTTPServer(("127.0.0.1", port), H)
httpd.timeout = 0.5
verifier = a.fixed_verifier or secrets.token_urlsafe(48)
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
state = a.fixed_state or secrets.token_urlsafe(12)
redirect = f"http://localhost:{port}{a.path}"
url = a.server + "/authorize?" + urllib.parse.urlencode({
    "client_id": "fakecli", "response_type": "code", "redirect_uri": redirect, "state": state,
    "code_challenge": challenge, "code_challenge_method": "S256"})

if a.mode == "startpage":  # like kubelogin: open our own local page, which redirects to the real sign-in
    subprocess.run(["xdg-open", f"http://localhost:{port}/"], check=False)
elif a.mode == "xdg":
    try:
        subprocess.run(["xdg-open", url], check=False)
    except FileNotFoundError:
        print("Could not open a browser", flush=True)
elif a.mode == "webbrowser":
    webbrowser.open(url)
else:
    print("Visit this URL to log in:\n" + url, flush=True)
if a.print_redirect:
    print(f"redirect_uri: {redirect}", flush=True)
    print(f"redirect_uri: http://127.0.0.1:{port}{a.path}", flush=True)
print(f"Waiting for login callback on port {port} ...", flush=True)

if a.prompt_code:
    print("Paste code here if prompted > ", end="", flush=True)
    line = sys.stdin.readline().strip()
    if line != "PASTED-CODE-123":
        print("bad code", flush=True); sys.exit(5)
    open(os.path.join(a.home, "token"), "w").write("tok_prompt")
    print("Logged in via prompt", flush=True); sys.exit(0)
end = time.time() + a.timeout
while time.time() < end and "code" not in got and "error" not in got and "bad" not in got:
    httpd.handle_request()
if "bad" in got:
    print("callback hit without a code, aborting", flush=True); sys.exit(6)
if "code" not in got:
    print("Login timed out", flush=True); sys.exit(1)
if got.get("state") != state:
    print("State mismatch, aborting", flush=True); sys.exit(2)
data = urllib.parse.urlencode({"code": got["code"], "code_verifier": verifier,
                               "redirect_uri": redirect, "client_id": "fakecli"}).encode()
try:
    resp = json.load(urllib.request.urlopen(urllib.request.Request(a.server + "/token", data=data)))
except Exception as e:
    print("Token exchange failed:", e, flush=True); sys.exit(3)
open(os.path.join(a.home, "token"), "w").write(resp["access_token"])
print("Logged in", flush=True)
time.sleep(a.linger)
