package main

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Args struct {
	CallbackURL, CallbackFile, WebHost, PublicHost             string
	Web                                                        int // -1 = off
	JSON, QR, ReusableLink, AllowState, AllowBare, ChildStdin  bool
	Timeout, URLTimeout, CallbackTimeout, LinkTTL, MaxAttempts int
	ListenerWait                                               float64
	Command                                                    []string
}

type Bridge struct {
	a         *Args
	mu        sync.Mutex
	seen      map[string]bool
	signin    *Target
	signinURL string
	delivered bool
	token     string
	webPort   int
	webMsg    string
	webClosed bool
	deliverMu sync.Mutex // check, deliver and close are one step
	bad       int
	expires   time.Time
	webSrv    *http.Server
}

func (b *Bridge) emit(event string, kv map[string]any) {
	if !b.a.JSON {
		return
	}
	kv["event"] = event
	j, _ := json.Marshal(kv)
	fmt.Println(string(j))
}

func (b *Bridge) warn(msg string) {
	b.emit("warning", map[string]any{"message": msg})
	fmt.Fprintln(os.Stderr, "oauth-bridge: "+msg) // always shown, even with --json
}

func (b *Bridge) say(s string) {
	if !b.a.JSON {
		fmt.Fprintln(os.Stderr, s)
	}
}

// resolveLocalStart handles tools (kubelogin) that open http://localhost:PORT/, a
// start page on their own listener that redirects to the real sign-in page.
// One loopback-only hop, no body read.
func isLocalStart(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Port() == "" {
		return false
	}
	h := u.Hostname()
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func resolveLocalStart(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Port() == "" {
		return ""
	}
	switch u.Hostname() {
	case "localhost", "127.0.0.1", "::1":
	default:
		return ""
	}
	c := &http.Client{Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(raw)
	if err != nil {
		return ""
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case 301, 302, 303, 307, 308:
		loc := resp.Header.Get("Location")
		if (strings.HasPrefix(loc, "http://") || strings.HasPrefix(loc, "https://")) && looksLikeSignin(loc) {
			return loc
		}
	}
	return ""
}

// mayBeStartPage: only probe http://localhost:PORT[/]. Never probe the tool's own callback
// address; a code-less hit there makes tools like oauth2c abort the login.
func (b *Bridge) mayBeStartPage(raw string) bool {
	if !isLocalStart(raw) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return false
	}
	port, _ := strconv.Atoi(u.Port())
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.signin == nil || b.signin.Port != port
}

func (b *Bridge) offerURL(raw string) {
	raw = strings.TrimRight(raw, ".,;")
	b.mu.Lock()
	seen := b.seen[raw]
	b.mu.Unlock()
	if !seen && !looksLikeSignin(raw) && b.mayBeStartPage(raw) {
		for i := 0; i < 10; i++ {
			if loc := resolveLocalStart(raw); loc != "" {
				b.mu.Lock()
				b.seen[raw] = true
				b.mu.Unlock()
				raw = loc
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
	}
	b.mu.Lock()
	if b.seen[raw] || !looksLikeSignin(raw) {
		b.mu.Unlock()
		return
	}
	b.seen[raw] = true
	t, perr := parseAuthURL(raw)
	if perr != nil {
		b.mu.Unlock()
		b.emit("error", map[string]any{"message": perr.Error()})
		b.say("oauth-bridge: ignoring a sign-in URL: " + perr.Error())
		return
	}
	if t == nil && b.signin != nil {
		b.mu.Unlock()
		return
	}
	b.signin, b.signinURL, b.delivered = t, raw, false
	b.mu.Unlock()
	b.announce()
}

func (b *Bridge) announce() {
	if b.signin != nil {
		port := b.signin.Port
		b.emit("signin_url", map[string]any{"url": b.signinURL, "callback_port": port})
		b.say("\noauth-bridge: open this URL in any browser, sign in and approve:\n\n  " + b.signinURL + "\n")
		b.say(fmt.Sprintf("The browser will end on http://localhost:%d/... and say it can't connect.", port))
		b.say("That is expected. Copy the full address of that page and paste it here.")
		if b.a.CallbackFile != "" {
			b.say("(Agents: write it to " + b.a.CallbackFile + ")")
		}
		if b.a.Web >= 0 {
			b.say("(Or open the bridge page: " + b.webURL() + ")")
		}
		b.say("")
	} else {
		b.emit("signin_url", map[string]any{"url": b.signinURL, "callback_port": nil})
		b.say("\noauth-bridge: sign-in link (no localhost callback needed, the tool carries on by itself):\n  " + b.signinURL + "\n")
	}
}

func (b *Bridge) deliver(pasted string) (bool, string) {
	b.mu.Lock()
	t := b.signin
	b.mu.Unlock()
	if t == nil {
		return false, "no sign-in URL has been seen yet"
	}
	u, err := buildCallback(pasted, t, b.a.AllowState, b.warn, b.a.AllowBare)
	var status int
	if err == nil {
		status, err = replay(u, time.Duration(b.a.ListenerWait*float64(time.Second)))
	}
	if err != nil {
		b.emit("error", map[string]any{"message": err.Error()})
		b.say("oauth-bridge: " + err.Error())
		return false, err.Error()
	}
	if status >= 400 {
		// the request arrived, but the tool refused it: not a delivery, the link stays usable
		msg := fmt.Sprintf("the tool's listener answered HTTP %d, so it did not accept this callback (expired or reused code, wrong path, or a tool error). Check the tool's own output", status)
		b.emit("callback_rejected", map[string]any{"status": status, "message": msg})
		b.say("oauth-bridge: " + msg)
		return false, msg
	}
	b.mu.Lock()
	b.delivered = true
	b.mu.Unlock()
	b.emit("callback_delivered", map[string]any{"status": status})
	b.say(fmt.Sprintf("oauth-bridge: callback sent and accepted by the tool (HTTP %d). That only means the request arrived; the login is done when the tool says so. Waiting for the tool to finish...", status))
	return true, fmt.Sprintf("callback accepted by the tool (HTTP %d); the login is finished only when the tool reports it", status)
}

func (b *Bridge) pump(r io.Reader, sink io.Writer) {
	buf := make([]byte, 4096)
	var acc []byte
	for {
		n, err := r.Read(buf)
		if n > 0 {
			sink.Write(buf[:n])
			acc = append(acc, buf[:n]...)
			for {
				i := strings.IndexByte(string(acc), '\n')
				if i < 0 {
					break
				}
				for _, m := range urlRE.FindAllString(string(acc[:i]), -1) {
					b.offerURL(m)
				}
				acc = acc[i+1:]
			}
		}
		if err != nil {
			break
		}
	}
	for _, m := range urlRE.FindAllString(string(acc), -1) {
		b.offerURL(m)
	}
}

func (b *Bridge) watchSpool(path string, stop <-chan struct{}) {
	pos := int64(0)
	for {
		select {
		case <-stop:
			return
		default:
		}
		if f, err := os.Open(path); err == nil {
			f.Seek(pos, 0)
			data, _ := io.ReadAll(f)
			pos += int64(len(data))
			f.Close()
			for _, l := range strings.Split(string(data), "\n") {
				l = strings.TrimSpace(l)
				if strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") {
					b.offerURL(l)
				}
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func (b *Bridge) webURL() string {
	host := b.a.PublicHost
	if host == "" {
		host = lanIPIfOpen(b.a.WebHost)
	}
	return fmt.Sprintf("http://%s:%d/%s", host, b.webPort, b.token)
}

func (b *Bridge) webState() (int, string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.webClosed {
		return 410, "this link was already used"
	}
	if !b.expires.IsZero() && time.Now().After(b.expires) {
		return 410, "this link has expired"
	}
	if b.a.MaxAttempts > 0 && b.bad >= b.a.MaxAttempts {
		return 429, "too many failed attempts, link disabled"
	}
	return 0, ""
}

const pageHTML = `<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>oauth-bridge</title>
<style>body{font:16px system-ui;max-width:42rem;margin:2rem auto;padding:0 1rem}
textarea{width:100%;height:6rem;font:14px monospace}button,a.b{font:inherit;padding:.5rem 1rem;display:inline-block}
code{word-break:break-all}.ok{color:#080}.err{color:#b00}</style>
<h1>oauth-bridge</h1>
<p><b>Step 1.</b> <a class=b href="__URL__" target=_blank rel="noopener noreferrer">Open the sign-in page</a> and approve.</p>
<p><b>Step 2.</b> The next page will say it cannot connect to <code>localhost:__PORT__</code>. That is expected.
Copy the full address of that page and paste it here:</p>
<form method=post><textarea name=cb placeholder="http://localhost:__PORT__/...?code=..." autofocus></textarea>
<p><button>Send to the tool</button></p></form>__MSG__`

func (b *Bridge) startWeb() error {
	base := "/" + b.token
	handler := func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimRight(r.URL.Path, "/")
		if p != base && p != base+"/info" && p != base+"/cb" {
			http.NotFound(w, r)
			return
		}
		if code, msg := b.webState(); code != 0 {
			http.Error(w, msg, code)
			return
		}
		sub := p[len(base):]
		page := func() {
			b.mu.Lock()
			t, su, msg := b.signin, b.signinURL, b.webMsg
			b.mu.Unlock()
			body := "<p>Waiting for the tool to show its sign-in link... reload in a moment.</p>"
			if t != nil {
				body = strings.NewReplacer("__URL__", html.EscapeString(su), "__PORT__", fmt.Sprint(t.Port), "__MSG__", msg).Replace(pageHTML)
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer") // the page URL contains the link token
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
			io.WriteString(w, body)
		}
		if r.Method == "GET" {
			switch sub {
			case "/info":
				b.mu.Lock()
				var port any
				if b.signin != nil {
					port = b.signin.Port
				}
				j, _ := json.Marshal(map[string]any{"port": port, "signin_url": b.signinURL})
				b.mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.Write(j)
			case "":
				page()
			default:
				http.Error(w, "method not allowed", 405)
			}
			return
		}
		if r.Method != "POST" {
			http.Error(w, "method not allowed", 405)
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 65536))
		pasted := string(raw)
		if sub != "/cb" || strings.HasPrefix(pasted, "cb=") {
			v, _ := url.ParseQuery(pasted)
			pasted = v.Get("cb")
		}
		b.deliverMu.Lock()
		if code, msg := b.webState(); code != 0 { // re-check under the lock: a simultaneous request may have used the link
			b.deliverMu.Unlock()
			http.Error(w, msg, code)
			return
		}
		ok, msg := b.deliver(pasted)
		b.mu.Lock()
		if ok {
			if !b.a.ReusableLink {
				b.webClosed = true
			}
		} else {
			b.bad++
		}
		b.mu.Unlock()
		b.deliverMu.Unlock()
		if sub == "/cb" {
			j, _ := json.Marshal(map[string]any{"ok": ok, "message": msg})
			w.Header().Set("Content-Type", "application/json")
			if !ok {
				w.WriteHeader(400)
			}
			w.Write(j)
			return
		}
		cls := "err"
		if ok {
			cls = "ok"
		}
		b.mu.Lock()
		b.webMsg = fmt.Sprintf("<p class=%s>%s</p>", cls, html.EscapeString(msg))
		b.mu.Unlock()
		page()
	}
	port := b.a.Web
	ln, err := net.Listen("tcp", net.JoinHostPort(b.a.WebHost, fmt.Sprint(port)))
	if err != nil {
		return err
	}
	b.webPort = ln.Addr().(*net.TCPAddr).Port
	b.webSrv = &http.Server{Handler: http.HandlerFunc(handler), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	go b.webSrv.Serve(ln)
	b.emit("web", map[string]any{"url": b.webURL()})
	b.say("oauth-bridge: callback page at " + b.webURL())
	if b.a.LinkTTL > 0 {
		b.say(fmt.Sprintf("(one-time link, expires in %d min; gives up after %d bad pastes)", b.a.LinkTTL/60, b.a.MaxAttempts))
	}
	if b.a.QR {
		if q, err := qrANSI(b.webURL()); err == nil {
			b.say(q)
		} else {
			b.say("oauth-bridge: no QR code: " + err.Error())
		}
	}
	if h := b.a.WebHost; h != "127.0.0.1" && h != "localhost" && h != "::1" {
		b.say("oauth-bridge: the page is reachable from your network; only share the link with yourself.")
	}
	b.say("On your laptop, finish automatically with:  oauth-bridge catch " + b.webURL())
	return nil
}

func (b *Bridge) makeShims(dir, spool string) (string, error) {
	if runtime.GOOS == "windows" {
		for _, n := range openerNames {
			body := "@echo off\r\n>>\"" + spool + "\" echo %~1\r\n"
			// last argument wins for tools that pass flags first
			body = "@echo off\r\nset last=%1\r\n:l\r\nif \"%~2\"==\"\" goto d\r\nshift\r\nset last=%1\r\ngoto l\r\n:d\r\n>>\"" + spool + "\" echo %last%\r\n"
			if err := os.WriteFile(filepath.Join(dir, n+".cmd"), []byte(body), 0o755); err != nil {
				return "", err
			}
		}
		return filepath.Join(dir, "xdg-open.cmd"), nil
	}
	script := "#!/bin/sh\nfor a in \"$@\"; do last=\"$a\"; done\nprintf '%s\\n' \"$last\" >> \"" + spool + "\"\nexit 0\n"
	for _, n := range openerNames {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(script), 0o755); err != nil {
			return "", err
		}
	}
	return filepath.Join(dir, "xdg-open"), nil
}

func (b *Bridge) readCallbacks(done <-chan struct{}, out chan<- string) {
	a := b.a
	defer close(out)
	if a.CallbackURL != "" {
		out <- a.CallbackURL
		return
	}
	if a.CallbackFile != "" {
		seen := ""
		for {
			select {
			case <-done:
				return
			default:
			}
			if d, err := os.ReadFile(a.CallbackFile); err == nil {
				t := strings.TrimSpace(string(d))
				if t != "" && t != seen {
					seen = t
					out <- t
				}
			}
			time.Sleep(300 * time.Millisecond)
		}
	}
	if a.Web >= 0 {
		if st, _ := os.Stdin.Stat(); st != nil && st.Mode()&os.ModeCharDevice == 0 {
			<-done
			return
		}
	}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			select {
			case out <- l:
			case <-done:
				return
			}
		}
	}
}

func run(a *Args) int {
	b := &Bridge{a: a, seen: map[string]bool{}}
	tok := make([]byte, 9)
	rand.Read(tok)
	b.token = base64.RawURLEncoding.EncodeToString(tok)
	if a.LinkTTL > 0 {
		b.expires = time.Now().Add(time.Duration(a.LinkTTL) * time.Second)
	}
	exe, err := exec.LookPath(a.Command[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "oauth-bridge: command not found: %s\n", a.Command[0])
		return 127
	}
	if a.AllowState {
		b.warn("WARNING: --allow-state-mismatch turns off the OAuth state check. A callback from a different login, or one crafted by someone else, will be forwarded to the tool.")
	}
	tmp, _ := os.MkdirTemp("", "oauth-bridge-")
	defer os.RemoveAll(tmp)
	spool := filepath.Join(tmp, "urls.txt")
	os.WriteFile(spool, nil, 0o600)
	shimdir := filepath.Join(tmp, "bin")
	os.Mkdir(shimdir, 0o755)
	browser, err := b.makeShims(shimdir, spool)
	if err != nil {
		fmt.Fprintln(os.Stderr, "oauth-bridge:", err)
		return 1
	}
	cmd := exec.Command(exe, a.Command[1:]...)
	pathSep := string(os.PathListSeparator)
	cmd.Env = append(os.Environ(), "BROWSER="+browser, "PATH="+shimdir+pathSep+os.Getenv("PATH"), "OAUTH_BRIDGE=1")
	if a.ChildStdin {
		cmd.Stdin = os.Stdin
	}
	pr, pw, _ := os.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "oauth-bridge: cannot execute: %s\n", a.Command[0])
		return 126
	}
	pw.Close()
	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		sg := <-sigc
		cmd.Process.Kill()
		os.RemoveAll(tmp)
		code := 130
		if sg == syscall.SIGTERM {
			code = 143
		} else if sg == syscall.SIGHUP {
			code = 129
		}
		os.Exit(code)
	}()
	if a.Web >= 0 {
		if err := b.startWeb(); err != nil {
			fmt.Fprintln(os.Stderr, "oauth-bridge: cannot start the web page:", err)
			cmd.Process.Kill()
			return 1
		}
	}
	var sink io.Writer = os.Stdout
	if a.JSON {
		sink = os.Stderr
	}
	pumpDone := make(chan struct{})
	go func() { b.pump(pr, sink); close(pumpDone) }()
	stop := make(chan struct{})
	go b.watchSpool(spool, stop)
	exited := make(chan struct{})
	go func() {
		deadline := time.Now().Add(time.Duration(a.URLTimeout) * time.Second)
		for time.Now().Before(deadline) {
			select {
			case <-exited:
				return
			default:
			}
			b.mu.Lock()
			have := b.signinURL != ""
			b.mu.Unlock()
			if have {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		b.mu.Lock()
		have := b.signinURL != ""
		b.mu.Unlock()
		if !have {
			b.say(fmt.Sprintf("oauth-bridge: no sign-in URL seen after %ds, waiting for the command to finish", a.URLTimeout))
			return
		}
		cbs := make(chan string)
		go b.readCallbacks(exited, cbs)
		for p := range cbs {
			ok, _ := b.deliver(p)
			if ok || a.CallbackURL != "" {
				return
			}
		}
	}()
	if a.CallbackTimeout > 0 {
		go func() {
			select {
			case <-exited:
			case <-time.After(time.Duration(a.CallbackTimeout) * time.Second):
				b.mu.Lock()
				warn := b.signin != nil && !b.delivered
				b.mu.Unlock()
				if warn {
					msg := fmt.Sprintf("no callback received after %ds; the tool may time out soon", a.CallbackTimeout)
					b.emit("warning", map[string]any{"message": msg})
					b.say("oauth-bridge: " + msg)
				}
			}
		}()
	}
	waitc := make(chan error, 1)
	go func() { waitc <- cmd.Wait() }()
	var werr error
	if a.Timeout > 0 {
		select {
		case werr = <-waitc:
		case <-time.After(time.Duration(a.Timeout) * time.Second):
			cmd.Process.Kill()
			<-waitc
			b.say(fmt.Sprintf("oauth-bridge: gave up after %ds", a.Timeout))
			b.finish(124, stop, exited)
			return 124
		}
	} else {
		werr = <-waitc
	}
	<-pumpDone
	rc := 0
	if werr != nil {
		if ee, ok := werr.(*exec.ExitError); ok {
			rc = ee.ExitCode()
		} else {
			rc = 1
		}
	}
	b.finish(rc, stop, exited)
	return rc
}

func (b *Bridge) finish(rc int, stop, exited chan struct{}) {
	close(stop)
	close(exited)
	time.Sleep(200 * time.Millisecond)
	b.mu.Lock()
	d := b.delivered
	b.mu.Unlock()
	b.emit("exit", map[string]any{"code": rc, "delivered": d})
	if b.webSrv != nil {
		b.webSrv.Close()
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "catch" {
		os.Exit(catch(os.Args[2:]))
	}
	a := &Args{Web: -1}
	fs := flag.NewFlagSet("oauth-bridge", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, "usage: oauth-bridge [options] -- COMMAND [ARGS...]\n       oauth-bridge catch BRIDGE_LINK\n\n")
		fs.PrintDefaults()
	}
	fs.StringVar(&a.CallbackURL, "callback-url", "", "callback URL to deliver (non-interactive)")
	fs.StringVar(&a.CallbackFile, "callback-file", "", "watch this file; write the callback URL into it")
	web := fs.Int("web", -1, "serve a page with the sign-in link and a paste box on PORT (0 = random)")
	fs.StringVar(&a.WebHost, "web-host", "127.0.0.1", "address for --web (0.0.0.0 to reach it from a phone)")
	fs.StringVar(&a.PublicHost, "public-host", "", "host to print in the --web link")
	fs.BoolVar(&a.QR, "qr", false, "print a QR code of the --web link")
	fs.IntVar(&a.LinkTTL, "link-ttl", 900, "seconds the --web link works (0 = no limit)")
	fs.IntVar(&a.MaxAttempts, "max-attempts", 5, "disable the --web link after N bad pastes (0 = no limit)")
	fs.BoolVar(&a.ReusableLink, "reusable-link", false, "keep the --web link open after a successful delivery")
	fs.BoolVar(&a.JSON, "json", false, "print JSON events to stdout instead of prompts")
	fs.IntVar(&a.Timeout, "timeout", 0, "kill the command after N seconds")
	fs.IntVar(&a.URLTimeout, "url-timeout", 60, "seconds to wait for a sign-in URL")
	fs.IntVar(&a.CallbackTimeout, "callback-timeout", 0, "warn if no callback arrives within N seconds")
	fs.Float64Var(&a.ListenerWait, "listener-wait", 20, "seconds to keep retrying the tool's listener")
	fs.BoolVar(&a.AllowState, "allow-state-mismatch", false, "skip the OAuth state check. UNSAFE: forged or stale callbacks get forwarded (a warning is printed)")
	fs.BoolVar(&a.AllowBare, "allow-bare-code", false, "accept a pasted bare code without the OAuth state check (by default the full callback address is required)")
	fs.BoolVar(&a.ChildStdin, "child-stdin", false, "pass our stdin to the command")
	ver := fs.Bool("version", false, "print version")
	fs.Parse(fixBareWeb(os.Args[1:]))
	if *ver {
		fmt.Println(version)
		return
	}
	a.Web = *web
	a.Command = fs.Args()
	if len(a.Command) == 0 {
		fmt.Fprintln(os.Stderr, "oauth-bridge: give the login command after --, e.g. oauth-bridge -- gh auth login --web")
		os.Exit(2)
	}
	os.Exit(run(a))
}

// fixBareWeb lets `--web` stand alone (random port), like the Python version.
func fixBareWeb(args []string) []string {
	out := make([]string, 0, len(args))
	for i, a := range args {
		if a == "--" {
			out = append(out, args[i:]...)
			break
		}
		if (a == "--web" || a == "-web") && (i+1 >= len(args) || strings.HasPrefix(args[i+1], "-")) {
			a = "--web=0"
		}
		out = append(out, a)
	}
	return out
}
