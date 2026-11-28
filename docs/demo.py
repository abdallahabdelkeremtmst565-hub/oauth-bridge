"""Runs a real end-to-end login against the test OAuth server and prints a transcript."""
import os, subprocess, sys, tempfile, threading, time, urllib.request
sys.path.insert(0, "tests")
from oauth_server import make_server
from test_oauth_bridge import human_signs_in
srv = make_server(); base = f"http://127.0.0.1:{srv.server_address[1]}"
home = tempfile.mkdtemp(); cb = os.path.join(home, "cb")
cmd = [sys.executable, "oauth_bridge.py", "--callback-file", cb, "--", sys.executable, "tests/fakecli.py", "login",
       "--server", base, "--mode", "xdg", "--home", home]
print("$ oauth-bridge -- fakecli login        # headless box, no browser, tool listens on a random localhost port\n", flush=True)
p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
def human():
    time.sleep(1.5)
    # find the URL in the first lines the bridge printed
    while not os.path.exists(cb) and p.poll() is None:
        url = [l.strip() for l in open(home + "/seen.txt")] if os.path.exists(home + "/seen.txt") else []
        time.sleep(0.2)
        break
lines = []
def reader():
    for l in p.stdout:
        lines.append(l); print(l, end="", flush=True)
        if l.strip().startswith("http://127.0.0.1") and "/authorize" in l and not os.path.exists(cb):
            print("\n[on another machine] open the URL, sign in, copy the address of the page that fails to load:", flush=True)
            final = human_signs_in(l.strip())
            print("  " + final + "\n", flush=True)
            print("[paste it into the bridge]\n", flush=True)
            open(cb, "w").write(final)
t = threading.Thread(target=reader); t.start(); p.wait(); t.join()
print(f"\nexit code: {p.returncode}")
print("token saved by the tool:", "yes" if os.path.exists(home + "/token") else "no")
