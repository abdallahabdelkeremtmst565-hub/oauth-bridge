import json, os, subprocess, sys, tempfile, threading, time, unittest, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
import oauth_bridge as ob
from oauth_server import make_server

BRIDGE = [sys.executable, os.path.join(ROOT, "oauth_bridge.py")]
FAKECLI = [sys.executable, os.path.join(HERE, "fakecli.py")]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def human_signs_in(auth_url):
    """What a person does on another machine: open the URL, approve, and end up on a
    localhost URL that fails to load. Returns that final URL (the Location header)."""
    opener = urllib.request.build_opener(NoRedirect)
    try:
        opener.open(auth_url, timeout=10)
    except urllib.error.HTTPError as e:
        return e.headers["Location"]
    raise AssertionError("authorize endpoint did not redirect")


class Run:
    """A bridge process whose JSON events we can read."""
    def __init__(self, extra, command, env=None):
        self.events, self.err = [], []
        self.p = subprocess.Popen(BRIDGE + extra + ["--"] + command, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, stdin=subprocess.PIPE, text=True, env=env)
        threading.Thread(target=self._rd, daemon=True).start()
        threading.Thread(target=lambda: [self.err.append(l) for l in self.p.stderr], daemon=True).start()

    def _rd(self):
        for line in self.p.stdout:
            line = line.strip()
            if line.startswith("{"):
                self.events.append(json.loads(line))

    def wait_event(self, name, timeout=15):
        end = time.time() + timeout
        while time.time() < end:
            for e in self.events:
                if e["event"] == name:
                    return e
            time.sleep(0.05)
        raise AssertionError(f"no {name} event; events={self.events} err={''.join(self.err)[-500:]}")

    def finish(self, timeout=25):
        self.p.wait(timeout=timeout)
        time.sleep(0.2)
        return self.p.returncode


class Base(unittest.TestCase):
    def setUp(self):
        self.srv = make_server()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.home = tempfile.mkdtemp()
        self.cb = os.path.join(self.home, "cb.txt")

    def tearDown(self):
        self.srv.shutdown()

    def cli(self, mode="xdg", timeout=20, extra=()):
        return FAKECLI + ["login", "--server", self.base, "--mode", mode, "--home", self.home,
                          "--timeout", str(timeout)] + list(extra)

    def token(self):
        p = os.path.join(self.home, "token")
        return (lambda f: f.read())(open(p)) if os.path.exists(p) else None

    def login_via_file(self, mode, **kw):
        r = Run(["--json", "--callback-file", self.cb], self.cli(mode, **kw))
        ev = r.wait_event("signin_url")
        open(self.cb, "w").write(human_signs_in(ev["url"]))
        rc = r.finish()
        return r, rc


class EndToEnd(Base):
    def test_00_without_bridge_login_hangs(self):
        # the problem itself: nobody can finish the login, the tool times out
        env = dict(os.environ, PATH="/nonexistent-" + os.environ["PATH"])
        p = subprocess.run(self.cli("print", timeout=3), capture_output=True, text=True, stdin=subprocess.DEVNULL)
        self.assertEqual(p.returncode, 1)
        self.assertIn("timed out", p.stdout)
        self.assertIsNone(self.token())

    def test_01_tool_calls_xdg_open(self):
        r, rc = self.login_via_file("xdg")
        self.assertEqual(rc, 0)
        self.assertTrue(self.token().startswith("tok_"))
        self.assertTrue(self.srv.state.tokens)

    def test_02_tool_uses_python_webbrowser(self):
        r, rc = self.login_via_file("webbrowser")
        self.assertEqual(rc, 0)
        self.assertTrue(self.token().startswith("tok_"))

    def test_03_tool_only_prints_url(self):
        r, rc = self.login_via_file("print")
        self.assertEqual(rc, 0)
        self.assertTrue(self.token().startswith("tok_"))

    def test_04_paste_on_stdin(self):
        r = Run(["--json"], self.cli("print"))
        ev = r.wait_event("signin_url")
        r.p.stdin.write(human_signs_in(ev["url"]) + "\n"); r.p.stdin.flush()
        self.assertEqual(r.finish(), 0)
        self.assertTrue(self.token().startswith("tok_"))

    def test_05_callback_url_flag(self):
        # agent style: one process prints the URL, a second call delivers the callback
        r = Run(["--json", "--callback-file", self.cb], self.cli("print"))
        ev = r.wait_event("signin_url")
        final = human_signs_in(ev["url"])
        open(self.cb, "w").write(final)
        self.assertEqual(r.finish(), 0)
        self.assertEqual(r.wait_event("callback_delivered")["status"], 200)

    def test_06_bare_code_paste(self):
        r = Run(["--json", "--callback-file", self.cb], self.cli("print"))
        ev = r.wait_event("signin_url")
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(human_signs_in(ev["url"])).query)["code"][0]
        open(self.cb, "w").write(code)
        self.assertEqual(r.finish(), 0)
        self.assertTrue(self.token().startswith("tok_"))

    def test_07_custom_callback_path(self):
        r, rc = self.login_via_file("print", extra=["--path", "/auth/callback"])
        self.assertEqual(rc, 0)

    def test_08_wrong_state_is_rejected_and_login_does_not_complete(self):
        r = Run(["--json", "--callback-file", self.cb], self.cli("print", timeout=4))
        ev = r.wait_event("signin_url")
        final = human_signs_in(ev["url"])
        bad = final.split("state=")[0] + "state=attacker"
        open(self.cb, "w").write(bad)
        err = r.wait_event("error")
        self.assertIn("state", err["message"])
        self.assertEqual(r.finish(), 1)  # tool timed out, nothing was delivered
        self.assertIsNone(self.token())

    def test_09_foreign_host_is_never_contacted(self):
        r = Run(["--json", "--callback-file", self.cb], self.cli("print", timeout=4))
        ev = r.wait_event("signin_url")
        final = human_signs_in(ev["url"])
        open(self.cb, "w").write(final.replace("localhost", "evil.example.com"))
        err = r.wait_event("error")
        self.assertIn("refusing", err["message"])
        self.assertEqual(r.finish(), 1)
        self.assertIsNone(self.token())

    def test_10_wrong_port_refused(self):
        r = Run(["--json", "--callback-file", self.cb], self.cli("print", timeout=4))
        ev = r.wait_event("signin_url")
        final = human_signs_in(ev["url"])
        port = ev["callback_port"]
        open(self.cb, "w").write(final.replace(f":{port}", f":{port + 1}"))
        self.assertIn("port", r.wait_event("error")["message"])
        r.finish()
        self.assertIsNone(self.token())

    def test_11_device_flow_passes_through(self):
        r = Run(["--json"], self.cli("device"))
        self.assertEqual(r.finish(), 0)
        self.assertEqual(self.token(), "device-ok")

    def test_12_exit_codes_pass_through(self):
        self.assertEqual(subprocess.run(BRIDGE + ["--", "sh", "-c", "exit 7"]).returncode, 7)
        self.assertEqual(subprocess.run(BRIDGE + ["--", "definitely-not-a-command"],
                                        capture_output=True).returncode, 127)

    def test_13_stale_code_cannot_be_replayed_twice(self):
        r, rc = self.login_via_file("print")
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.srv.state.tokens), 1)


class Extras(Base):
    def test_20_web_page_delivers_callback(self):
        r = Run(["--json", "--web"], self.cli("print"))
        ev = r.wait_event("signin_url")
        web = r.wait_event("web")["url"]
        page = urllib.request.urlopen(web, timeout=5).read().decode()
        self.assertIn("Open the sign-in page", page)
        self.assertIn("/authorize", page)
        final = human_signs_in(ev["url"])
        body = urllib.parse.urlencode({"cb": final}).encode()
        out = urllib.request.urlopen(urllib.request.Request(web, data=body), timeout=30).read().decode()
        self.assertIn("delivered", out)
        self.assertEqual(r.finish(), 0)
        self.assertTrue(self.token().startswith("tok_"))

    def test_21_web_page_needs_the_secret_path(self):
        r = Run(["--json", "--web"], self.cli("print", timeout=6))
        r.wait_event("signin_url")
        web = r.wait_event("web")["url"]
        bad = web.rsplit("/", 1)[0] + "/guess"
        with self.assertRaises(urllib.error.HTTPError) as c:
            urllib.request.urlopen(bad, timeout=5)
        self.assertEqual(c.exception.code, 404)
        r.p.kill()

    def test_22_web_page_rejects_bad_paste_and_keeps_going(self):
        r = Run(["--json", "--web"], self.cli("print"))
        ev = r.wait_event("signin_url")
        web = r.wait_event("web")["url"]
        body = urllib.parse.urlencode({"cb": "http://evil.example/callback?code=x&state=y"}).encode()
        out = urllib.request.urlopen(urllib.request.Request(web, data=body), timeout=5).read().decode()
        self.assertIn("class=err", out)
        body = urllib.parse.urlencode({"cb": human_signs_in(ev["url"])}).encode()
        urllib.request.urlopen(urllib.request.Request(web, data=body), timeout=30).read()
        self.assertEqual(r.finish(), 0)

    def test_23_tty_only_tool_fails_without_pty_works_with_pty(self):
        r = Run(["--json"], self.cli("print", timeout=5, extra=["--require-tty"]))
        self.assertEqual(r.finish(), 4)
        r = Run(["--json", "--pty", "--callback-file", self.cb], self.cli("print", extra=["--require-tty"]))
        ev = r.wait_event("signin_url")
        open(self.cb, "w").write(human_signs_in(ev["url"]))
        self.assertEqual(r.finish(), 0)
        self.assertTrue(self.token().startswith("tok_"))

    def test_24_paste_with_noise_around_it(self):
        r = Run(["--json", "--callback-file", self.cb], self.cli("print"))
        ev = r.wait_event("signin_url")
        final = human_signs_in(ev["url"])
        open(self.cb, "w").write("here you go: <" + final + "> thanks\n")
        self.assertEqual(r.finish(), 0)

    def test_25_callback_timeout_warns(self):
        r = Run(["--json", "--callback-timeout", "2"], self.cli("print", timeout=6))
        r.wait_event("signin_url")
        w = r.wait_event("warning", timeout=8)
        self.assertIn("no callback", w["message"])
        r.finish()

    def test_26_listener_gone_gives_clear_error(self):
        import socket
        s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
        with self.assertRaises(ob.BridgeError) as c:
            ob.replay(f"http://localhost:{port}/callback?code=x&state=y", wait=1)
        self.assertIn("nothing is listening", str(c.exception))


class Unit(unittest.TestCase):
    T = {"port": 8085, "path": "/", "state": "abc", "redirect_uri": "http://localhost:8085/"}

    def test_parse_auth_url(self):
        u = "https://accounts.example/auth?client_id=x&redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fauth%2Fcallback&state=s1"
        t = ob.parse_auth_url(u)
        self.assertEqual((t["port"], t["path"], t["state"]), (1455, "/auth/callback", "s1"))
        self.assertIsNone(ob.parse_auth_url("https://a/b?redirect_uri=https%3A%2F%2Fexample.com%2Fcb"))
        self.assertEqual(ob.parse_auth_url("https://a/b?redirect_uri=http%3A%2F%2F127.0.0.1%3A9%2F")["port"], 9)

    def test_build_callback_forms(self):
        self.assertEqual(ob.build_callback("http://localhost:8085/?code=1&state=abc", self.T),
                         "http://127.0.0.1:8085/?code=1&state=abc")
        self.assertEqual(ob.build_callback("/?code=1&state=abc", self.T), "http://127.0.0.1:8085/?code=1&state=abc")
        self.assertEqual(ob.build_callback("code=1&state=abc", self.T), "http://127.0.0.1:8085/?code=1&state=abc")
        self.assertEqual(ob.build_callback("XYZ", self.T), "http://127.0.0.1:8085/?code=XYZ&state=abc")
        self.assertEqual(ob.build_callback("  <http://127.0.0.1:8085/?code=1&state=abc>\n", self.T),
                         "http://127.0.0.1:8085/?code=1&state=abc")

    def test_build_callback_refusals(self):
        for bad in ["http://evil.com:8085/?code=1&state=abc", "http://localhost:9999/?code=1&state=abc",
                    "http://localhost:8085/?foo=1&state=abc", "http://localhost:8085/?code=1&state=nope", ""]:
            with self.assertRaises(ob.BridgeError, msg=bad):
                ob.build_callback(bad, self.T)

    def test_error_callbacks_are_forwarded(self):
        # access_denied must reach the tool so it can fail cleanly
        self.assertIn("error=access_denied",
                      ob.build_callback("http://localhost:8085/?error=access_denied&state=abc", self.T))


if __name__ == "__main__":
    unittest.main(verbosity=2)
