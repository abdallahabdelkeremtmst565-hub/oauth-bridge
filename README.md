# oauth-bridge

> **Pre-release (0.3.x, not tagged).** Still going through the test gate.
> Verified on Linux (Python 3.10): 53 unit and end-to-end tests, a 17-check stress and abuse script, and real logins against a real OIDC server (Dex 2.46) with two real CLIs: `oauth2c` and `kubelogin` (kubectl oidc-login). A wrong `state` is refused, and two logins fighting for one callback port fail cleanly. The experimental Go port (`go/`) passes the same suite (52, 2 skipped: `--pty` and `--stdin-code`, which it does not have yet) plus its own Go tests.
> CI (measured on the latest run, not assumed): Python on Ubuntu and macOS (3.10, 3.12, 3.13) passes. Go on Ubuntu passes. Go on macOS first failed with a toolchain error from the Go 1.22 test binary on the macOS runner (`missing LC_UUID load command`, before any of this project's code ran); with the current stable Go it passes (vet, unit tests and build; the end-to-end suite on the Go binary was run on Linux only). **Windows fails**: the Go build and unit tests pass there, but the Python end-to-end suite fails (the tests assume POSIX tools, signals and file modes; for example `xdg-open` and mode 0700). Windows is not supported. macOS had failed earlier because Python's HTTP server stalled on a reverse-DNS lookup when binding; that is fixed. **Not verified yet:** macOS by hand (CI only), gh/glab/firebase/aws/az/rclone, Claude Code with a real account, and long soaks beyond a few minutes. A live `gh auth login --web` run completed with the bridge as a wrapper, but the device flow needs no callback, so the bridge only passed the text through and did not help with it. Treat anything the list below does not tie to a test as intended behaviour.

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

oauth-bridge: callback sent and accepted by the tool (HTTP 200). That only means the request arrived; the login is done when the tool says so. Waiting for the tool to finish...
Logged in

exit code: 0
token saved by the tool: yes
```

## What it does

1. Runs your command with a fake browser launcher on `PATH` and in `$BROWSER`, so `xdg-open`, `open`, and Python's `webbrowser` hand the URL to oauth-bridge instead of failing.
2. Also reads URLs the tool prints, so tools that only print a link work too.
3. Finds the loopback port in the `redirect_uri`, shows you the sign-in URL once, and waits.
4. You paste the address of the page that failed to load (a bare `code` is refused unless you pass `--allow-bare-code`). It replays that to the tool's own listener on `127.0.0.1`.
5. The tool finishes the login on its own and oauth-bridge returns its exit code.

If the sign-in has no loopback redirect (device-code flows), it shows the link and gets out of the way.

## Install

```
pipx install git+https://github.com/abdallahabdelkeremtmst565-hub/oauth-bridge
```

or copy `oauth_bridge.py`. It is one file, standard library only. Needs Python 3.10+. CI runs 3.10, 3.12 and 3.13 on Linux and macOS.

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

**Automatic finish, no paste** (`catch`). Run the bridge with a web page, then run `catch` on the laptop where your browser is:

```
# on the box
oauth-bridge --web 8765 --qr -- gcloud auth login
# on your laptop (any OS), with the box's port reachable, e.g. ssh -L 8765:localhost:8765 box
oauth-bridge catch http://127.0.0.1:8765/<token>
```

`catch` listens on the same `localhost` port the tool chose, so when the browser lands on the "can't connect" page, `catch` answers it and carries the redirect to the box. The sign-in finishes by itself. This is the same idea as Handback's tunnel, with no app and no tailnet. It needs the laptop to reach the bridge page (SSH forward, LAN, Tailscale, or a forwarded Codespaces port).

**Phone and QR.** `--qr` prints a QR code of the page link (built in, no library). With `--web-host 0.0.0.0` the link uses your LAN address, so a phone on the same network can scan it, open the sign-in link and paste the final address. The page link is random, **one time** (closed after a successful delivery), **expires** after 15 minutes (`--link-ttl`), and is **disabled after 5 bad pastes** (`--max-attempts`). On a shared network, treat it like a password.

**Scripts and agents** (JSON events, file hand-off):

```
oauth-bridge --json --callback-file /tmp/cb -- mytool login
# stdout: {"event": "signin_url", "url": "...", "callback_port": 43617}
# ... sign in somewhere, then:
echo 'http://localhost:43617/callback?code=...&state=...' > /tmp/cb
# stdout: {"event": "callback_delivered", "status": 200}
# {"event": "exit", "code": 0, "delivered": true}
```

Options: `--callback-url URL` (deliver one callback), `--pty` (run the tool on a terminal, for tools that refuse to run without one), `--qr`, `--link-ttl N`, `--max-attempts N`, `--reusable-link`, `--public-host HOST`, `--callback-timeout N` (warn when nothing arrived after N seconds), `--listener-wait N` (how long to retry the tool's port, default 20), `--timeout N` (kill the command), `--url-timeout N`.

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

Handback ([gethandback.com](https://gethandback.com/)) is a polished paid app for the same problem: $7.99 for Mac, iPhone and iPad, with a free Engine binary for Linux and macOS boxes. It is closed source. Its Engine catches the sign-in link, the app shows it on your phone, and the app binds the callback port on your device and tunnels the redirect back to the box. A Tailscale tailnet is recommended; a trusted LAN or a TLS proxy also work. This table uses only what its public site, guides and support pages say.

| | Handback | oauth-bridge |
|---|---|---|
| Price | $7.99 app, free Engine | free |
| Source | closed | open, MIT, one file |
| Your device | iPhone, iPad, Mac app | any OS with Python 3.10+, any browser, or an agent's cloud browser |
| Automatic callback | yes, in the app | yes, with `catch` (any OS); or paste, web page, or file |
| Network | tailnet (recommended), LAN, or wss proxy | none for paste; SSH forward, LAN or tailnet for `catch` |
| Phone link | in-app, push when the app is open | QR code + one-time expiring page |
| Link history per machine | yes, on device | no |
| Queue while the phone is away | 24 hours | no |
| Service / default-browser shim | systemd, LaunchAgent, default browser | none: wraps one command, nothing installed |
| Agent / scripted use | not its focus | `--json` events, `--callback-file` |
| Callback safety | n/a | localhost only, port and `state` checked, link expiry and lockout |
| Tools that need a TTY | n/a | `--pty` |
| Tests | not public | 53 tests, CI on Linux and macOS |

Where Handback is better: it has a native phone app with a history, a queue, and a zero-setup pairing QR. If you live on Apple devices and want that, buy it. If you are on Linux or Windows, in a container, or the one signing in is an agent, this is free and works there.

## Safety

- It only ever sends to `127.0.0.1` on the port the tool announced. A pasted URL pointing at another host or port is refused, so a pasted link can't make it contact a third party.
- It checks the OAuth `state` against the one in the sign-in URL and refuses a mismatch.
- Sockets have timeouts and concurrency is capped (64), so slow or half-open clients get a 503 and do not take it down. Temp files live in a private directory (mode 0700, tested), removed on exit, SIGINT, SIGTERM and SIGHUP (tested). The authorization code is never printed (tested); a kill -9 can still leave the temp directory behind.
- It never reads, stores, or logs tokens. The tool does the token exchange itself, as it always did.
- The sign-in URL and callback pass through your terminal. Treat the callback URL like a password until it is used: the code is single use and short lived.

## Tested

`python -m unittest discover -s tests` runs 53 tests, including real end-to-end logins (OAuth 2.0 authorization code with PKCE) against a local test server and a stand-in CLI. They cover tools that call `xdg-open`, tools that use Python's `webbrowser`, tools that only print the URL, stdin paste, file hand-off, bare-code paste, a wrong `state`, a foreign host, a wrong port, device-code passthrough, exit codes, the `--web` page (including a wrong secret path and a bad paste), `--pty`, noisy pastes, the timeout warnings, `catch` finishing a real login by itself, one-time and expiring and locked links, and QR codes decoded by an independent reader. See `docs/demo.txt` for a recorded run.

Real-server checks (not in the unit suite, they need Dex and the CLIs installed): `oauth2c` against Dex finished a full login with the callback carried by the bridge; `kubelogin` did too. `kubelogin` opens a page on its own localhost listener that redirects to the real sign-in page, so the bridge follows that one loopback hop to find the link. A tampered `state` was refused in every case.

`python tests/stress.py` (17 checks) covers a 5 MB body, a 100 KB URL, path tricks, a wrong token, a wrong Host header, 200 half-open connections, 1000 requests at 50 concurrent, 1000 bad pastes (the link locks), expiry, SIGINT and a short soak. Python: 17/17. The Go build: 17/17.

Not tested yet: other real CLIs and providers. Issues with the name of the CLI and what happened are welcome.

Known gap: tools that use the device flow (for example `gh auth login --web`) print a code and a fixed URL and need no callback. The bridge passes that text through but does not yet treat it as a sign-in link.

## Using `--web` over a network: use an encrypted tunnel

By default the web page listens on localhost only. If you bind it to a network address (`--web-host 0.0.0.0`), the page, the one-time link and whatever you paste (it contains an authorization code) travel over plain HTTP. Anyone on that network path can read them, and anyone who gets the link before you can try it. The link is single-use, long and random, but it is not encrypted. Do not expose it on the internet or a shared network directly.

Recommended: keep it on localhost and reach it through an encrypted, access-restricted tunnel.

```bash
# 1. SSH local forward (simplest if you already SSH into the box):
ssh -L 8765:127.0.0.1:8765 you@the-box
#    on the box:  oauth-bridge --web 8765 -- <the login command>
#    on your laptop: open http://127.0.0.1:8765/<token> from the link the bridge prints

# 2. Tailscale: bind to the tailnet address only, reachable only by your devices.
oauth-bridge --web 8765 --web-host "$(tailscale ip -4)" -- <the login command>

# 3. Cloudflare Tunnel / any TLS reverse proxy: put access control (for example Cloudflare Access)
#    in front of it, and keep --link-ttl short.
```

Use `--link-ttl` and `--max-attempts` as well. These recipes are documented here but not tested end to end in this repo's CI.

## How this compares (from the other projects' own docs)

I read each project's README. I did not run these projects, and this is not a benchmark.

| | oauth-bridge | gclpr ([repo](https://github.com/rupor-github/gclpr)) |
|---|---|---|
| What it is | Wraps one login command, catches the sign-in link, replays the pasted localhost callback | Signed clipboard and browser-open service over localhost, meant to be used through an SSH port forward |
| Moves the OAuth callback for you | Yes, by paste, `--web` page, or `catch` | Its docs describe OAuth and browser tunnelling; setup is a key pair, a trusted-keys file and an SSH forward |
| Setup | None on the browser machine for the paste flow | Key pair on the client, trusted key on the server, SSH forwarding |
| Auth between machines | One-time random link (plain HTTP unless you tunnel it, see above) | Every request is signed with a private key |
| Windows | Not supported (CI run fails) | Documented, with a tray app |
| Where oauth-bridge is weaker | You copy and paste a URL; gclpr, once set up, is smoother and its transport is authenticated by keys | |

Other projects found since (read from their READMEs, not run by me):

| Project | What it does | Setup it needs | Compared with oauth-bridge |
|---|---|---|---|
| [Hitch](https://github.com/EngoDev/hitch) | Wraps a login command in a PTY and forwards the callback over an SSH reverse tunnel | SSH; Linux installer | Closest to this project. Smoother once set up. oauth-bridge needs no SSH for the paste path |
| [remdev](https://github.com/ricardoraposo/remdev) | Opens the browser locally and forwards random localhost ports over SSH | A Mac plus a Linux server; alpha | Also useful for dev servers. More setup |
| [Remote Loopback Auth Relay](https://github.com/tanmay-starslab/remote-loopback-auth-relay) | VS Code extension that relays loopback auth callbacks, asks for confirmation | VS Code Remote | Only inside the editor. oauth-bridge works for any CLI |
| [codex-remote-login](https://github.com/codertesla/codex-remote-login) | Temporary SSH tunnel for Codex login (port 1455) | SSH | Made for one tool |
| [oauth-redirect-relay](https://github.com/baileywickham/oauth-redirect-relay) | Shared redirect address through a relay, for apps you control | Integration, hosting, a key | Needs changes to the OAuth app; oauth-bridge does not |

Paste and `catch` are different paths: paste needs nothing on the browser machine but a copy and paste; `catch` finishes the login without a paste but needs a connection to the bridge.

## What "delivered" means

The bridge replays the callback to the tool's listener. A 2xx or 3xx answer means the request arrived and the tool accepted it. That is not proof the login finished: the tool still has to exchange the code and save its token. A 4xx or 5xx answer is reported as a failure (`callback_rejected` event, the web page and `catch` show the error) and the one-time link is not consumed. Watch the tool's own exit code for the real result.

## What is tested where

| Feature | Linux | macOS | Windows | Real provider |
|---|---|---|---|---|
| Catch sign-in link, paste, replay callback (Python) | tested | CI only (Python suite) | fails in CI | Dex via `oauth2c` and `kubelogin` only |
| Same in Go binary | tested | CI: vet and unit tests only | **untested** | Dex via `oauth2c` and `kubelogin` only |
| `--web` one-time link, `catch`, QR | tested | CI only (Python) | fails in CI | none |
| `--pty`, `--stdin-code` | tested (Python) | CI only | fails in CI | none |
| Device-flow tools (`gh auth login --web`) | not handled as a sign-in link | - | - | none |

No real third-party provider (Google, GitHub, Microsoft, and so on) has been tested. The tests run against a local test server and a local Dex instance. Do not read this as support for those providers until they are listed above.

## State check and `--allow-state-mismatch`

By default the bridge forwards a callback only if its `state` equals the one in the sign-in URL. A missing or different `state` is refused. `--allow-state-mismatch` turns that off. That is unsafe: a callback from another login, or one crafted by someone else, gets forwarded, which opens the door to login CSRF and session fixation. The bridge prints a warning when the flag is on and again each time a mismatch is skipped (also as a JSON `warning` event). If the sign-in URL carries no `state` at all, the bridge cannot check anything and warns. A bare code pasted on its own cannot be checked (the bridge would have to supply the state itself), so since this change it is **refused by default** when the sign-in URL has a state. Paste the full address of the failed page, or pass `--allow-bare-code` to accept a bare code without the check (it prints a warning).

## Limits

- The callback must arrive before the tool's listener times out (often 1 to 5 minutes).
- Tools that open a hard-coded absolute browser path instead of `xdg-open`/`$BROWSER` are still caught if they print the URL.
- It is a paste, not an automatic tunnel. That is the trade for working anywhere.
- The bridge never probes a tool's own callback address (a code-less hit makes oauth2c abort; found and fixed in review, tested).
- Single-use web links are checked, delivered and closed under one lock, so two simultaneous requests cannot both consume it (tested with 8 at once).
- Windows: not supported. The Go build and unit tests pass on a Windows CI runner, but the end-to-end suite fails there (it assumes POSIX tools, signals and file modes). `--pty` is Unix only.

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

## Changes since the last commit tested by the reviewer

- A pasted bare code is refused by default (`--allow-bare-code` restores the old behaviour with a warning). Python and Go.
- The web page sends `Referrer-Policy: no-referrer`, a restrictive CSP, `X-Frame-Options: DENY` and `nosniff`.
- Added `SECURITY.md`. Test and CI wording fixed. More comparable projects listed.
- New test: `catch` finishing a real login through a forwarded port (`socat` stands in for `ssh -L`; Python and Go). A real SSH tunnel is still not tested here: no SSH server was available.
- A callback that carries a provider error (`error=access_denied`, `error_description=...`) is now named for the user (event `provider_error`, and the message says the provider refused, with the description) instead of looking like a generic delivery. It is still forwarded so the tool can stop waiting and fail cleanly. Python only so far; the Go port skips that test.
