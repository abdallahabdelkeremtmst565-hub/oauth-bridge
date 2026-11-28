# oauth-bridge

Log in to a CLI on a machine that has no browser, without port forwarding and without editing the CLI.

```
oauth-bridge -- gh auth login --web
oauth-bridge -- gcloud auth login
oauth-bridge -- some-cli login
```

## The problem

You SSH into a server, open a Codespace, or let an agent run a command. The tool prints a sign-in link, you open it on your laptop, approve, and the browser lands on `http://localhost:54213/callback?code=...` with "This site can't be reached". The tool is waiting on *its* localhost, not yours. The login hangs.

The usual fixes are `ssh -L`, or copy the URL and `curl` it on the server before the tool times out. That works if you know the port ahead of time, can reach the box over SSH, and are fast. It does not work when the one signing in is an agent with a cloud browser, or when the CLI picks a random port each run.

People ask for a fix in every tool separately: [claude-code#22992](https://github.com/anthropics/claude-code/issues/22992) (41 reactions), [argo-cd#4424](https://github.com/argoproj/argo-cd/issues/4424), [claude-code#83380](https://github.com/anthropics/claude-code/issues/83380), [Kiro#10817](https://github.com/kirodotdev/Kiro/issues/10817). Some tools added a paste option ([opencode#36386](https://github.com/anomalyco/opencode/issues/36386), [oh-my-pi#10506](https://github.com/can1357/oh-my-pi/issues/10506)). Most did not. A paid Mac/iPhone app (Handback) solves it for Apple devices. This is a free one for everyone.

A real run against the local test server (`docs/demo.py`, recorded in `docs/demo.txt`):

```
$ oauth-bridge -- fakecli login        # headless box, no browser, tool listens on a random localhost port

Waiting for login callback on port 45205 ...

oauth-bridge: open this URL in any browser, sign in and approve:

  http://127.0.0.1:34643/authorize?client_id=fakecli&response_type=code&redirect_uri=http%3A%2F%2Flocalhost%3A45205%2Fcallback&state=W2QMx4DbXRJLCShv&code_challenge=uz7FasgULGE8pJl1MvdjY_fd1-CtbkekpkIQo0s-cUc&code_challenge_method=S256

[on another machine] open the URL, sign in, copy the address of the page that fails to load:
  http://localhost:45205/callback?code=AGZQdLKZnhNEI4QD9IMYzw&state=W2QMx4DbXRJLCShv

[paste it into the bridge]


The browser will end on http://localhost:45205/... and say it can't connect.
That is expected. Copy the full address of that page and paste it here.
(Agents: write it to /tmp/tmpdm6ucvzp/cb)

oauth-bridge: callback delivered (HTTP 200). Waiting for the tool to finish...
Logged in

exit code: 0
token saved by the tool: yes
```

## What it does

1. Runs your command with a fake browser launcher on `PATH` and in `$BROWSER`, so `xdg-open`, `open`, and Python's `webbrowser` hand the URL to oauth-bridge instead of failing.
2. Also reads URLs the tool prints, so tools that only print a link work too.
3. Finds the loopback port in the `redirect_uri`, shows you the sign-in URL once, and waits.
4. You paste the address of the page that failed to load (or just the `code`). It replays that to the tool's own listener on `127.0.0.1`.
5. The tool finishes the login on its own and oauth-bridge returns its exit code.

If the sign-in has no loopback redirect (device-code flows), it shows the link and gets out of the way.

## Install

```
pipx install git+https://github.com/abdallahabdelkeremtmst565-hub/oauth-bridge
```

or copy `oauth_bridge.py`. It is one file, standard library only. Written for Python 3.8+. Local runs were on 3.10; CI runs 3.8, 3.10 and 3.12 on Linux, and 3.10 and 3.12 on macOS.

## Use

Interactive: run the command, open the URL anywhere, paste the final address when asked. You can paste the whole line, quotes and all. The bridge finds the localhost URL in it.

```
oauth-bridge -- gh auth login --web
```

**Web page mode** (no terminal access needed for the paste step):

```
oauth-bridge --web 8765 -- gcloud auth login
# prints http://127.0.0.1:8765/<random-token>
```

The page has the sign-in link and a box for the failed address. In Codespaces or over `ssh -L 8765:localhost:8765`, open that one forwarded port. The path has a random token, and it binds to `127.0.0.1` only.

**Scripts and agents** (JSON events, file hand-off):

```
oauth-bridge --json --callback-file /tmp/cb -- mytool login
# stdout: {"event": "signin_url", "url": "...", "callback_port": 43617}
# ... sign in somewhere, then:
echo 'http://localhost:43617/callback?code=...&state=...' > /tmp/cb
# stdout: {"event": "callback_delivered", "status": 200}
# {"event": "exit", "code": 0, "delivered": true}
```

Options: `--callback-url URL` (deliver one callback), `--pty` (run the tool on a terminal, for tools that refuse to run without one), `--callback-timeout N` (warn when nothing arrived after N seconds), `--listener-wait N` (how long to retry the tool's port, default 20), `--timeout N` (kill the command), `--url-timeout N`.

## Use cases

**Codespaces / remote dev containers.** Port forwarding is flaky and the random port changes every run.
```
oauth-bridge --web 8765 -- gh auth login --web
```

**SSH servers.** No `-L` needed, and it works when the port is random.
```
ssh myserver
oauth-bridge -- gcloud auth login
```
Open the link on your laptop, paste the failed `localhost` address back into the SSH session.

**AI agents with a cloud browser.** The agent runs the command, signs in with its own browser, and hands the final address back through a file. No terminal paste, no human needed.
```
oauth-bridge --json --callback-file /tmp/cb -- claude auth login
```

**Docker and CI.** There is no browser in the container, and `docker run -p` cannot guess the port. Run it and read the JSON events.
```
docker exec -it dev oauth-bridge --json --callback-file /tmp/cb -- aws sso login
```

**WSL.** If Windows does not pick up the link, the bridge prints it and you open it yourself.
```
oauth-bridge -- az login
```

**Raspberry Pi and headless boxes.**
```
oauth-bridge -- firebase login
```

**CLIs that want a terminal** (colours, prompts, "press Enter to open the browser"):
```
oauth-bridge --pty -- gh auth login
```
Lines you type that are not callbacks go to the tool.

**Shared team servers.** Each person runs their own login in their own session. The bridge only talks to `127.0.0.1` on the port that session's tool announced.
```
oauth-bridge --web 0 -- opencode auth login
```

These are the shapes that fit; I have only run them against the local test server and a stand-in CLI (see Tested), not against each real tool. If a tool behaves differently, open an issue with its name.

## Compared with Handback

Handback is a paid app for the same problem ([gethandback.com](https://gethandback.com/), $7.99, Mac/iPhone/iPad, closed source, needs a tailnet). It is polished, and it does one thing this does not: it catches the localhost redirect on your phone and tunnels it back by itself, so there is no paste step.

| | Handback | oauth-bridge |
|---|---|---|
| Price | $7.99 | free, MIT |
| Source | closed | open |
| Where it runs | Mac, iPhone, iPad | any OS with Python 3.8+ (Linux and macOS tested) |
| Needs | tailnet + the app on your phone | nothing else |
| Browser used to sign in | the phone | any browser, any device, or an agent's cloud browser |
| Changes the CLI | no | no |
| Callback | automatic tunnel | paste, web page, or file hand-off |
| Agent / scripted use | not its focus | `--json` events + `--callback-file` |
| Checks the callback | n/a | localhost only, port and `state` verified |
| Tools that need a TTY | n/a | `--pty` |
| Timeouts and errors | n/a | `--callback-timeout`, `--listener-wait`, clear messages |
| Tests / CI | not public | 25 tests, CI on Linux and macOS |

If you live on Apple devices and want zero paste, Handback is nicer. If you are on Linux, Windows, a container, or an agent, this is the one that works.

## Safety

- It only ever sends to `127.0.0.1` on the port the tool announced. A pasted URL pointing at another host or port is refused, so a pasted link can't make it contact a third party.
- It checks the OAuth `state` against the one in the sign-in URL and refuses a mismatch.
- It never reads, stores, or logs tokens. The tool does the token exchange itself, as it always did.
- The sign-in URL and callback pass through your terminal. Treat the callback URL like a password until it is used: the code is single use and short lived.

## Tested

`python -m unittest discover -s tests` runs 25 tests, including real end-to-end logins (OAuth 2.0 authorization code with PKCE) against a local test server and a stand-in CLI. They cover tools that call `xdg-open`, tools that use Python's `webbrowser`, tools that only print the URL, stdin paste, file hand-off, bare-code paste, a wrong `state`, a foreign host, a wrong port, device-code passthrough, exit codes, the `--web` page (including a wrong secret path and a bad paste), `--pty`, noisy pastes, and the timeout warnings. See `docs/demo.txt` for a recorded run.

Not tested yet: logins against real providers. The test server follows the spec; real CLIs may differ in small ways. Issues with the name of the CLI and what happened are welcome.

## Limits

- The callback must arrive before the tool's listener times out (often 1 to 5 minutes).
- Tools that open a hard-coded absolute browser path instead of `xdg-open`/`$BROWSER` are still caught if they print the URL.
- It is a paste, not an automatic tunnel. That is the trade for working anywhere.
- Windows has `.cmd` launcher shims in the code but is untested. `--pty` is Unix only.

## License

MIT

---

## بالعربي

لو بتعمل login لأداة CLI على سيرفر أو Codespace أو بيعملها وكيل ذكاء اصطناعي، الأداة بتفتح لينك ويتحول لـ `localhost` على الجهاز التاني، والمتصفح يقول "can't be reached" والأداة تفضل مستنية.

`oauth-bridge` بتلف أي أمر login: بتمسك اللينك (حتى لو الأداة حاولت تفتح متصفح مش موجود)، تعرضه لك، وانت تفتحه من أي جهاز، تسجل دخول، وبعدين تلزق عنوان الصفحة اللي فشلت (أو الـ code بس). هي بتبعته للأداة على نفس الجهاز، والأداة تكمل بنفسها.

```
oauth-bridge -- gh auth login --web
```

مجانية، ملف واحد، Python بدون مكتبات. بتبعت بس لـ `127.0.0.1` وعلى البورت اللي الأداة قالته، وبتتأكد من الـ `state`، ومبتشوفش ولا تحفظ أي token.
