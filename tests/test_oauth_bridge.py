import shutil
import json, os, signal, stat, subprocess, sys, tempfile, threading, time, unittest, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
import oauth_bridge as ob
from oauth_server import make_server

BRIDGE = [os.environ["OAUTH_BRIDGE_BIN"]] if os.environ.get("OAUTH_BRIDGE_BIN") else [sys.executable, os.path.join(ROOT, "oauth_bridge.py")]
IS_BIN = bool(os.environ.get("OAUTH_BRIDGE_BIN"))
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

    def _free(self):
        import socket
        s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

    def _precomputed(self):
        """port/state/verifier fixed up front so the callback URL is known before the tool starts."""
        import base64, hashlib
        port, state, ver = self._free(), "st-fixed-1", "v" * 50
        ch = base64.urlsafe_b64encode(hashlib.sha256(ver.encode()).digest()).rstrip(b"=").decode()
        auth = self.base + "/authorize?" + urllib.parse.urlencode({
            "client_id": "fakecli", "response_type": "code", "state": state, "code_challenge": ch,
            "code_challenge_method": "S256", "redirect_uri": f"http://localhost:{port}/callback"})
        extra = ["--fixed-port", str(port), "--fixed-state", state, "--fixed-verifier", ver]
        return extra, human_signs_in(auth), ver, port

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
        # real --callback-url: the callback is given on the command line, no file, no stdin
        extra, final, ver, port = self._precomputed()
        r = Run(["--json", "--callback-url", final], self.cli("print", extra=extra))
        self.assertEqual(r.finish(), 0)
        self.assertTrue(self.token().startswith("tok_"))
        self.assertEqual(r.wait_event("callback_delivered")["status"], 200)

    def test_05b_callback_file_flag(self):
        # agent style: one process prints the URL, a second call delivers the callback via a file
        r = Run(["--json", "--callback-file", self.cb], self.cli("print"))
        ev = r.wait_event("signin_url")
        final = human_signs_in(ev["url"])
        open(self.cb, "w").write(final)
        self.assertEqual(r.finish(), 0)
        self.assertEqual(r.wait_event("callback_delivered")["status"], 200)

    def test_06_bare_code_paste(self):
        r = Run(["--json", "--allow-bare-code", "--callback-file", self.cb], self.cli("print"))
        ev = r.wait_event("signin_url")
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(human_signs_in(ev["url"])).query)["code"][0]
        open(self.cb, "w").write(code)
        self.assertEqual(r.finish(), 0)
        self.assertTrue(self.token().startswith("tok_"))

    def test_06b_bare_code_refused_by_default(self):
        r = Run(["--json", "--callback-file", self.cb], self.cli("print", timeout=8))
        ev = r.wait_event("signin_url")
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(human_signs_in(ev["url"])).query)["code"][0]
        open(self.cb, "w").write(code)
        r.finish()
        self.assertIsNone(self.token())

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
        # deliver the same callback a second time through a reusable web link, then replay
        # the used code at the token endpoint. Only one token may ever exist.
        extra, final, ver, port = self._precomputed()
        r = Run(["--json", "--web", "--reusable-link"], self.cli("print", extra=extra + ["--linger", "5"]))
        r.wait_event("signin_url"); web = r.wait_event("web")["url"]
        body = urllib.parse.urlencode({"cb": final}).encode()
        urllib.request.urlopen(urllib.request.Request(web, data=body), timeout=30).read()
        time.sleep(0.5)
        self.assertEqual(len(self.srv.state.tokens), 1)
        try:  # second delivery of the same callback: the tool is done with it
            urllib.request.urlopen(urllib.request.Request(web, data=body), timeout=30).read()
        except Exception:
            pass
        self.assertEqual(len(self.srv.state.tokens), 1)
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(final).query)["code"][0]
        data = urllib.parse.urlencode({"code": code, "code_verifier": ver, "client_id": "fakecli",
                                       "redirect_uri": f"http://localhost:{port}/callback"}).encode()
        with self.assertRaises(urllib.error.HTTPError) as c:
            urllib.request.urlopen(urllib.request.Request(self.base + "/token", data=data), timeout=5)
        self.assertEqual(c.exception.code, 400)
        self.assertEqual(len(self.srv.state.tokens), 1)
        r.p.kill()


class Extras(Base):
    def test_20_web_page_delivers_callback(self):
        r = Run(["--json", "--web"], self.cli("print"))
        ev = r.wait_event("signin_url")
        web = r.wait_event("web")["url"]
        resp = urllib.request.urlopen(web, timeout=5)
        page = resp.read().decode()
        self.assertIn("Open the sign-in page", page)
        self.assertIn("/authorize", page)
        self.assertEqual(resp.headers.get("Referrer-Policy"), "no-referrer")
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertIn("frame-ancestors 'none'", resp.headers.get("Content-Security-Policy", ""))
        final = human_signs_in(ev["url"])
        body = urllib.parse.urlencode({"cb": final}).encode()
        out = urllib.request.urlopen(urllib.request.Request(web, data=body), timeout=30).read().decode()
        self.assertIn("accepted by the tool", out)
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

    @unittest.skipIf(IS_BIN, "--pty is only in the Python version")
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


class V3(Base):
    def _free_port(self):
        import socket
        s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

    def test_30_catch_finishes_login_automatically(self):
        r = Run(["--json", "--web"], self.cli("print"))
        ev = r.wait_event("signin_url")
        web = r.wait_event("web")["url"]
        lp = self._free_port()
        c = subprocess.Popen(BRIDGE + ["catch", web, "--listen-port", str(lp), "--timeout", "30"],
                             stderr=subprocess.PIPE, text=True)
        time.sleep(1)
        final = human_signs_in(ev["url"])  # http://localhost:PORT/callback?code=..&state=..
        tail = final.split("/callback", 1)[1]
        page = urllib.request.urlopen(f"http://127.0.0.1:{lp}/callback{tail}", timeout=30).read().decode()
        self.assertIn("Callback sent to the tool", page)
        self.assertEqual(c.wait(timeout=20), 0)
        self.assertEqual(r.finish(), 0)
        self.assertTrue(self.token().startswith("tok_"))

    @unittest.skipUnless(shutil.which("socat"), "needs socat to stand in for a port forward")
    def test_30b_catch_through_a_port_forward(self):
        """catch reaches the bridge only through a forwarded port (socat stands in for ssh -L / a tunnel)."""
        r = Run(["--json", "--web"], self.cli("print"))
        ev = r.wait_event("signin_url")
        web = r.wait_event("web")["url"]
        u = urllib.parse.urlsplit(web)
        fwd = self._free_port()
        sc = subprocess.Popen(["socat", f"TCP-LISTEN:{fwd},bind=127.0.0.1,reuseaddr,fork", f"TCP:{u.hostname}:{u.port}"])
        try:
            lp = self._free_port()
            c = subprocess.Popen(BRIDGE + ["catch", f"http://127.0.0.1:{fwd}{u.path}", "--listen-port", str(lp), "--timeout", "30"],
                                 stderr=subprocess.PIPE, text=True)
            time.sleep(1)
            final = human_signs_in(ev["url"])
            tail = final.split("/callback", 1)[1]
            page = urllib.request.urlopen(f"http://127.0.0.1:{lp}/callback{tail}", timeout=30).read().decode()
            self.assertIn("Callback sent to the tool", page)
            self.assertEqual(c.wait(timeout=20), 0)
            self.assertEqual(r.finish(), 0)
            self.assertTrue(self.token().startswith("tok_"))
        finally:
            sc.terminate(); sc.wait(timeout=5)

    def test_31_link_is_one_time(self):
        r = Run(["--json", "--web"], self.cli("print"))
        ev = r.wait_event("signin_url"); web = r.wait_event("web")["url"]
        body = urllib.parse.urlencode({"cb": human_signs_in(ev["url"])}).encode()
        urllib.request.urlopen(urllib.request.Request(web, data=body), timeout=30).read()
        r.finish()
        # process has exited, the server is gone: connection refused is the strongest form of "used"
        with self.assertRaises(Exception):
            urllib.request.urlopen(web, timeout=3)

    def test_32_link_expires(self):
        r = Run(["--json", "--web", "--link-ttl", "1"], self.cli("print", timeout=8))
        r.wait_event("signin_url"); web = r.wait_event("web")["url"]
        time.sleep(1.5)
        with self.assertRaises(urllib.error.HTTPError) as c:
            urllib.request.urlopen(web, timeout=5)
        self.assertEqual(c.exception.code, 410)
        r.p.kill()

    def test_33_link_locks_after_bad_pastes(self):
        r = Run(["--json", "--web", "--max-attempts", "2"], self.cli("print", timeout=10))
        r.wait_event("signin_url"); web = r.wait_event("web")["url"]
        bad = urllib.parse.urlencode({"cb": "http://evil.example/x?code=1"}).encode()
        for _ in range(2):
            urllib.request.urlopen(urllib.request.Request(web, data=bad), timeout=5).read()
        with self.assertRaises(urllib.error.HTTPError) as c:
            urllib.request.urlopen(web, timeout=5)
        self.assertEqual(c.exception.code, 429)
        r.p.kill()

    def test_33b_single_use_link_survives_simultaneous_posts(self):
        extra, final, ver, port = self._precomputed()
        r = Run(["--json", "--web"], self.cli("print", extra=extra + ["--linger", "3"]))
        r.wait_event("signin_url"); web = r.wait_event("web")["url"]
        body = urllib.parse.urlencode({"cb": final}).encode()
        codes, gate = [], threading.Barrier(8)
        def post():
            gate.wait()
            try:
                codes.append(urllib.request.urlopen(urllib.request.Request(web, data=body), timeout=30).status)
            except urllib.error.HTTPError as e:
                codes.append(e.code)
            except OSError:
                codes.append("closed")
        ths = [threading.Thread(target=post) for _ in range(8)]
        [x.start() for x in ths]; [x.join() for x in ths]
        time.sleep(0.5)
        self.assertEqual(codes.count(200), 1, codes)
        self.assertEqual(len([e for e in r.events if e["event"] == "callback_delivered"]), 1)
        self.assertEqual(len(self.srv.state.tokens), 1)
        r.p.kill()

    def test_34a_catch_reports_busy_port(self):
        import socket
        s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1); busy = s.getsockname()[1]
        r = Run(["--json", "--web"], self.cli("print", timeout=8))
        try:
            r.wait_event("signin_url"); web = r.wait_event("web")["url"]
            out = subprocess.run(BRIDGE + ["catch", web, "--listen-port", str(busy)],
                                 capture_output=True, text=True, timeout=20)
            self.assertEqual(out.returncode, 3, out.stderr)
            self.assertIn("busy", out.stderr.lower())
        finally:
            s.close(); r.p.kill()

    def test_34_catch_reports_dead_bridge(self):
        import socket
        s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1); p = s.getsockname()[1]
        out = subprocess.run(BRIDGE + ["catch", "http://127.0.0.1:%d/nope" % self._free_port()],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 2)
        self.assertIn("cannot reach the bridge", out.stderr)
        s.close()

    def test_35_web_host_all_interfaces_prints_lan_link_and_qr(self):
        p = subprocess.Popen(BRIDGE + ["--web", "0", "--web-host", "0.0.0.0", "--qr", "--"] + self.cli("print", timeout=6),
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, text=True)
        out, err = p.communicate(timeout=30)
        self.assertIn("reachable from your network", err)
        self.assertIn("\x1b[30;47m", err)
        self.assertIn("oauth-bridge catch http://", err)
        self.assertIn("one-time link", err)


class ToolRefusesCallback(Base):
    def _refused(self, status):
        extra, final, ver, port = self._precomputed()
        r = Run(["--json", "--web"], self.cli("print", timeout=10, extra=extra + ["--respond-status", str(status)]))
        r.wait_event("signin_url"); web = r.wait_event("web")["url"]
        body = urllib.parse.urlencode({"cb": final}).encode()
        with self.assertRaises(urllib.error.HTTPError) as c:
            urllib.request.urlopen(urllib.request.Request(web + "/cb", data=body), timeout=30)
        self.assertEqual(c.exception.code, 400)
        j = json.loads(c.exception.read())
        self.assertFalse(j["ok"])
        self.assertIn(f"HTTP {status}", j["message"])
        ev = r.wait_event("callback_rejected")
        self.assertEqual(ev["status"], status)
        self.assertFalse(any(e["event"] == "callback_delivered" for e in r.events))
        # the link was not consumed by the refused callback
        self.assertEqual(urllib.request.urlopen(web, timeout=5).status, 200)
        r.p.kill()

    @unittest.skipIf(IS_BIN, "provider_error event is only in the Python version so far")
    def test_provider_error_is_named_for_the_user(self):
        extra, final, ver, port = self._precomputed()
        r = Run(["--json", "--web"], self.cli("print", timeout=10, extra=extra))
        r.wait_event("signin_url"); web = r.wait_event("web")["url"]
        denied = (f"http://localhost:{port}/callback?" + urllib.parse.urlencode(
            {"error": "access_denied", "error_description": "The user cancelled", "state": "st-fixed-1"}))
        body = urllib.parse.urlencode({"cb": denied}).encode()
        j = json.loads(urllib.request.urlopen(urllib.request.Request(web + "/cb", data=body), timeout=30).read())
        self.assertTrue(j["ok"])
        self.assertIn("access_denied", j["message"])
        self.assertIn("The user cancelled", j["message"])
        ev = r.wait_event("provider_error")
        self.assertEqual(ev["error"], "access_denied")
        self.assertEqual(ev["description"], "The user cancelled")
        r.p.kill()

    def test_tool_answers_400_is_not_a_delivery(self): self._refused(400)
    def test_tool_answers_500_is_not_a_delivery(self): self._refused(500)

    def test_accepted_callback_message_does_not_claim_login_succeeded(self):
        r = Run(["--callback-file", self.cb], self.cli("print"))
        end = time.time() + 15
        while time.time() < end:
            if any("/authorize" in l for l in r.err):
                break
            time.sleep(0.1)
        u = next(l.strip() for l in r.err if l.strip().startswith("http") and "/authorize" in l)
        open(self.cb, "w").write(human_signs_in(u))
        self.assertEqual(r.finish(), 0)
        self.assertIn("only means the request arrived", "".join(r.err))


class NoProbeOfCallback(Base):
    def test_bridge_never_probes_the_tools_own_callback_address(self):
        # the tool echoes its callback address (as oauth2c does) while listening; a probe would abort its login
        r = Run(["--json", "--callback-file", self.cb], self.cli("print", extra=["--print-redirect"]))
        ev = r.wait_event("signin_url")
        time.sleep(1.5)
        open(self.cb, "w").write(human_signs_in(ev["url"]))
        self.assertEqual(r.finish(), 0)
        self.assertTrue(self.token().startswith("tok_"))


class StateFlag(Base):
    def test_flag_prints_startup_warning_and_event(self):
        r = Run(["--json", "--allow-state-mismatch", "--callback-file", self.cb], self.cli("print", timeout=6))
        ev = r.wait_event("warning")
        self.assertIn("state", ev["message"])
        time.sleep(0.5)
        self.assertTrue(any("WARNING" in l for l in r.err), r.err)
        r.p.kill()

    def test_malformed_signin_url_from_tool_does_not_crash_bridge(self):
        cmd = ["sh", "-c", "echo 'visit https://a.example/auth?redirect_uri=http%3A%2F%2Flocalhost%3Aabc%2F'; sleep 2"]
        r = Run(["--json"], cmd)
        self.assertEqual(r.finish(), 0)
        self.assertFalse(any("Traceback" in l for l in r.err), r.err)


class StdinCode(Base):
    @unittest.skipIf(IS_BIN, "--stdin-code is only in the Python version so far")
    def test_36_code_pasted_goes_to_tools_own_prompt(self):
        r = Run(["--json", "--stdin-code", "--callback-file", self.cb], self.cli("print", extra=["--prompt-code"]))
        r.wait_event("signin_url")
        open(self.cb, "w").write("PASTED-CODE-123")
        self.assertEqual(r.finish(), 0)
        self.assertEqual(open(os.path.join(self.home, "token")).read(), "tok_prompt")


class LocalStartPage(Base):
    def test_37_tool_opens_its_own_local_page_that_redirects_to_signin(self):
        r = Run(["--json", "--callback-file", self.cb], self.cli("startpage"))
        ev = r.wait_event("signin_url")
        self.assertTrue(ev["url"].startswith(self.base), ev)
        self.assertTrue(ev["callback_port"])
        open(self.cb, "w").write(human_signs_in(ev["url"]))
        self.assertEqual(r.finish(), 0)
        self.assertTrue((self.token() or "").startswith("tok"), self.token())


class Defensive(Base):
    """Secrets and temp files: the authorization code must never be printed, and the
    private temp directory must be 0700 while running and gone afterwards."""

    def _tmpenv(self):
        d = tempfile.mkdtemp(prefix="obtest-tmp-")
        return d, dict(os.environ, TMPDIR=d)

    def test_38_code_never_in_output_and_tmp_private_then_removed(self):
        d, env = self._tmpenv()
        r = Run(["--json", "--callback-file", self.cb], self.cli("xdg"), env=env)
        ev = r.wait_event("signin_url")
        dirs = [x for x in os.listdir(d) if x.startswith("oauth-bridge-")]
        self.assertEqual(len(dirs), 1)
        mode = stat.S_IMODE(os.stat(os.path.join(d, dirs[0])).st_mode)
        self.assertEqual(mode, 0o700, oct(mode))
        cb = human_signs_in(ev["url"])
        code = urllib.parse.parse_qs(urllib.parse.urlsplit(cb).query)["code"][0]
        open(self.cb, "w").write(cb)
        self.assertEqual(r.finish(), 0)
        out = json.dumps(r.events) + "".join(r.err)
        self.assertNotIn(code, out)
        self.assertNotIn("code=", out)
        self.assertEqual([x for x in os.listdir(d) if x.startswith("oauth-bridge-")], [])

    def test_39_bad_paste_and_sigterm_leave_no_code_and_no_tmp(self):
        d, env = self._tmpenv()
        r = Run(["--json", "--callback-file", self.cb], self.cli("xdg", timeout=30), env=env)
        r.wait_event("signin_url")
        secret = "SUPERSECRETCODE123"
        open(self.cb, "w").write("http://localhost:1/cb?code=%s&state=wrong" % secret)
        time.sleep(1.5)
        r.p.send_signal(signal.SIGTERM)
        r.finish()
        out = json.dumps(r.events) + "".join(r.err)
        self.assertNotIn(secret, out)
        self.assertEqual([x for x in os.listdir(d) if x.startswith("oauth-bridge-")], [], "temp dir left behind after SIGTERM")


class QR(unittest.TestCase):
    def test_qr_decodes(self):
        try:
            import zxingcpp
            from PIL import Image
        except ImportError:
            self.skipTest("zxing-cpp and Pillow not installed (dev-only check)")
        for t in ["http://127.0.0.1:8765/abc", "http://192.168.1.23:43617/" + "x" * 60, "a" * 250]:
            m = ob.qr_matrix(t); n = len(m); sc = 6
            im = Image.new("L", ((n + 8) * sc, (n + 8) * sc), 255)
            px = im.load()
            for y, row in enumerate(m):
                for x, v in enumerate(row):
                    if v:
                        for a in range(sc):
                            for b in range(sc):
                                px[(x + 4) * sc + a, (y + 4) * sc + b] = 0
            self.assertEqual([r.text for r in zxingcpp.read_barcodes(im)], [t])

    def test_qr_sizes_and_limit(self):
        self.assertEqual(len(ob.qr_matrix("hi")), 21)
        with self.assertRaises(ValueError):
            ob.qr_matrix("x" * 400)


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

    def test_malformed_urls_raise_bridge_error_not_valueerror(self):
        for u in ["https://a/b?redirect_uri=http%3A%2F%2Flocalhost%3Aabc%2F",
                  "https://a/b?redirect_uri=http%3A%2F%2Flocalhost%3A99999%2F",
                  "https://a/b?redirect_uri=http%3A%2F%2Flocalhost%3A-1%2F",
                  "http://[::1/x?redirect_uri=http%3A%2F%2Flocalhost%3A1%2F"]:
            with self.assertRaises(ob.BridgeError, msg=u):
                ob.parse_auth_url(u)
        for bad in ["http://localhost:abc/?code=1&state=abc", "http://localhost:99999/?code=1&state=abc",
                    "http://[::1/?code=1&state=abc"]:
            with self.assertRaises(ob.BridgeError, msg=bad):
                ob.build_callback(bad, self.T)

    def test_missing_state_is_refused_when_one_is_expected(self):
        for bad in ["http://localhost:8085/?code=1", "code=1", "http://localhost:8085/?code=1&state="]:
            with self.assertRaises(ob.BridgeError, msg=bad):
                ob.build_callback(bad, self.T)

    def test_allow_state_mismatch_accepts_but_warns(self):
        w = []
        for pasted in ["http://localhost:8085/?code=1", "http://localhost:8085/?code=1&state=other"]:
            out = ob.build_callback(pasted, self.T, allow_state_mismatch=True, warn=w.append)
            self.assertIn("code=1", out)
        self.assertEqual(len(w), 2)
        self.assertIn("forwarding it anyway", w[0])

    def test_no_expected_state_warns(self):
        w = []
        T = dict(self.T, state=None)
        ob.build_callback("http://localhost:8085/?code=1", T, warn=w.append)
        self.assertEqual(len(w), 1)
        self.assertIn("no state", w[0])

    def test_error_callbacks_are_forwarded(self):
        # access_denied must reach the tool so it can fail cleanly
        self.assertIn("error=access_denied",
                      ob.build_callback("http://localhost:8085/?error=access_denied&state=abc", self.T))


if __name__ == "__main__":
    unittest.main(verbosity=2)
