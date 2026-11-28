"""A small, spec-faithful OAuth 2.0 authorization-code + PKCE server for tests."""
import base64, hashlib, json, secrets, threading, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class State:
    def __init__(self):
        self.codes = {}      # code -> dict(challenge, redirect_uri, client_id, used)
        self.tokens = []
        self.token_requests = 0


def make_server(port=0):
    st = State()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body=b"", headers=None, ctype="text/plain"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            u = urllib.parse.urlsplit(self.path)
            q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            if u.path != "/authorize":
                return self._send(404)
            if q.get("response_type") != "code" or q.get("code_challenge_method") != "S256":
                return self._send(400, b"bad request")
            code = secrets.token_urlsafe(16)
            st.codes[code] = dict(challenge=q["code_challenge"], redirect_uri=q["redirect_uri"],
                                  client_id=q.get("client_id"), used=False)
            loc = q["redirect_uri"] + ("&" if "?" in q["redirect_uri"] else "?") + urllib.parse.urlencode(
                {"code": code, "state": q.get("state", "")})
            self._send(302, headers={"Location": loc})

        def do_POST(self):
            if self.path != "/token":
                return self._send(404)
            st.token_requests += 1
            n = int(self.headers.get("Content-Length", 0))
            f = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(n).decode()).items()}
            c = st.codes.get(f.get("code"))
            err = None
            if not c or c["used"]:
                err = "invalid_grant"
            elif c["redirect_uri"] != f.get("redirect_uri"):
                err = "redirect_uri_mismatch"
            else:
                digest = base64.urlsafe_b64encode(hashlib.sha256(f.get("code_verifier", "").encode()).digest()).rstrip(b"=").decode()
                if digest != c["challenge"]:
                    err = "pkce_failed"
            if err:
                return self._send(400, json.dumps({"error": err}).encode(), ctype="application/json")
            c["used"] = True
            tok = "tok_" + secrets.token_hex(8)
            st.tokens.append(tok)
            self._send(200, json.dumps({"access_token": tok, "token_type": "bearer"}).encode(), ctype="application/json")

    class _Fast(ThreadingHTTPServer):
        def server_bind(self):  # skip socket.getfqdn(), which can stall on macOS
            import socketserver
            socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = self.server_address[:2]
    srv = _Fast(("127.0.0.1", port), H)
    srv.state = st
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
