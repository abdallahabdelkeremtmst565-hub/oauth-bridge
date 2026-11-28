package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const version = "0.3.0"

var (
	urlRE      = regexp.MustCompile(`https?://[^\s"'<>\\)\]]+`)
	loopbackRE = regexp.MustCompile(`https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?[^\s"'<>]*`)
	anyURLRE   = regexp.MustCompile(`https?://[^\s"'<>]+`)
	schemeRE   = regexp.MustCompile(`(?i)^https?://`)
)

var openerNames = []string{"xdg-open", "open", "sensible-browser", "x-www-browser", "www-browser",
	"gnome-open", "kde-open", "kde-open5", "wslview", "firefox", "google-chrome", "chromium", "chromium-browser"}

type Target struct {
	Port        int
	Path        string
	State       string
	RedirectURI string
}

func isLoopback(h string) bool {
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// parseAuthURL returns (nil, nil) when the URL has no loopback redirect, and an error
// when it is malformed (bad port or unparsable), so callers never see a panic or port 0.
func parseAuthURL(raw string) (*Target, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("malformed sign-in URL: %v", err)
	}
	q := u.Query()
	redirect := q.Get("redirect_uri")
	if redirect == "" {
		redirect = q.Get("redirect_url")
	}
	if redirect == "" {
		return nil, nil
	}
	r, err := url.Parse(redirect)
	if err != nil {
		return nil, fmt.Errorf("malformed redirect_uri in the sign-in URL: %v", err)
	}
	if !isLoopback(r.Hostname()) || r.Port() == "" {
		return nil, nil
	}
	port, err := strconv.Atoi(r.Port())
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("malformed redirect_uri in the sign-in URL: bad port %q", r.Port())
	}
	p := r.Path
	if p == "" {
		p = "/"
	}
	return &Target{Port: port, Path: p, State: q.Get("state"), RedirectURI: redirect}, nil
}

func looksLikeSignin(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	q := u.Query()
	for _, k := range []string{"client_id", "response_type", "redirect_uri"} {
		if q.Has(k) {
			return true
		}
	}
	return false
}

func buildCallback(pasted string, t *Target, allowState bool, warn func(string), allowBare bool) (string, error) {
	pasted = strings.TrimSpace(pasted)
	if m := loopbackRE.FindString(pasted); m != "" {
		pasted = m
	} else if m := anyURLRE.FindString(pasted); m != "" {
		pasted = m
	}
	pasted = strings.Trim(strings.TrimSpace(pasted), "<>\"'")
	if pasted == "" {
		return "", errors.New("nothing pasted")
	}
	var path, query string
	switch {
	case schemeRE.MatchString(pasted):
		p, err := url.Parse(pasted)
		if err != nil {
			return "", fmt.Errorf("malformed callback URL: %v", err)
		}
		if !isLoopback(p.Hostname()) {
			return "", fmt.Errorf("refusing to forward to %q: the callback must point at localhost / 127.0.0.1 (copy the URL from the page that failed to load)", p.Hostname())
		}
		pp := 0
		if p.Port() != "" {
			var perr error
			pp, perr = strconv.Atoi(p.Port())
			if perr != nil || pp < 1 || pp > 65535 {
				return "", fmt.Errorf("malformed callback URL: bad port %q", p.Port())
			}
		}
		if pp != t.Port {
			return "", fmt.Errorf("callback port %d does not match the tool's listener on %d; make sure you pasted the URL from this login", pp, t.Port)
		}
		path, query = p.Path, p.RawQuery
		if path == "" {
			path = t.Path
		}
	case strings.HasPrefix(pasted, "/"):
		p, perr := url.Parse(pasted)
		if perr != nil {
			return "", fmt.Errorf("malformed callback: %v", perr)
		}
		path, query = p.Path, p.RawQuery
	case strings.Contains(pasted, "="):
		path, query = t.Path, strings.TrimLeft(pasted, "?")
	default:
		if t.State != "" && !allowBare && !allowState {
			return "", errors.New("a bare code cannot be checked against this login's state. Paste the full address of the failed page (http://localhost:PORT/...?code=...&state=...), or pass --allow-bare-code to accept the code without the check")
		}
		if warn != nil && t.State != "" {
			warn("WARNING: you pasted a bare code, so the state check cannot run (the bridge supplies the state itself).")
		}
		path = t.Path
		v := url.Values{"code": {pasted}}
		if t.State != "" {
			v.Set("state", t.State)
		}
		query = v.Encode()
	}
	qs, _ := url.ParseQuery(query)
	if !qs.Has("error") && !qs.Has("code") && !qs.Has("oauth_token") {
		return "", errors.New("that does not look like a callback: no code= or error= in it")
	}
	if t.State != "" && qs.Get("state") != t.State {
		if !allowState {
			return "", errors.New("state in the pasted URL does not match this login attempt (missing or different: stale tab or a different login). Start over or pass --allow-state-mismatch")
		}
		if warn != nil {
			what := "does not match"
			if qs.Get("state") == "" {
				what = "is missing"
			}
			warn("WARNING: --allow-state-mismatch is on and the callback's state " + what + "; forwarding it anyway, so a callback from another login or a forged one would be accepted")
		}
	} else if t.State == "" && warn != nil {
		warn("WARNING: the sign-in URL carried no state, so this callback cannot be checked against the login")
	}
	out := fmt.Sprintf("http://127.0.0.1:%d%s", t.Port, path)
	if query != "" {
		out += "?" + query
	}
	return out, nil
}

// replay GETs the callback on the tool's loopback listener, retrying for `wait`.
func replay(raw string, wait time.Duration) (int, error) {
	u, _ := url.Parse(raw)
	port := u.Port()
	client := &http.Client{Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	deadline := time.Now().Add(wait)
	var last error
	for {
		for _, h := range []string{"127.0.0.1", "localhost", "[::1]"} {
			uu := *u
			uu.Host = h + ":" + port
			req, _ := http.NewRequest("GET", uu.String(), nil)
			req.Header.Set("User-Agent", "oauth-bridge")
			resp, err := client.Do(req)
			if err == nil {
				resp.Body.Close()
				return resp.StatusCode, nil
			}
			last = err
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(400 * time.Millisecond)
	}
	return 0, fmt.Errorf("nothing is listening on port %s any more (%v). The tool most likely timed out waiting for the sign-in. Run the login again and be quicker, or raise the tool's timeout", port, last)
}

func lanIPIfOpen(host string) string {
	if host != "0.0.0.0" && host != "::" && host != "" {
		return host
	}
	c, err := net.Dial("udp", "10.255.255.255:1")
	if err != nil {
		return "127.0.0.1"
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP.String()
}
