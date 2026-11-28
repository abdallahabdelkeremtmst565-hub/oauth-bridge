package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// catch runs on the machine with the browser: it listens on the tool's callback port
// and carries whatever arrives to the bridge.
func catch(argv []string) int {
	fs := flag.NewFlagSet("oauth-bridge catch", flag.ExitOnError)
	timeout := fs.Int("timeout", 600, "stop after N seconds")
	listen := fs.Int("listen-port", 0, "listen here instead of the tool's port (testing)")
	fs.Parse(reorder(argv))
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: oauth-bridge catch [--timeout N] BRIDGE_LINK")
		return 2
	}
	base := strings.TrimRight(fs.Arg(0), "/")
	hc := &http.Client{Timeout: 60 * time.Second}
	resp, err := hc.Get(base + "/info")
	if err != nil {
		fmt.Fprintf(os.Stderr, "oauth-bridge catch: cannot reach the bridge: %v\n", err)
		return 2
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		fmt.Fprintf(os.Stderr, "oauth-bridge catch: the bridge answered %d %s\n", resp.StatusCode, http.StatusText(resp.StatusCode))
		return 2
	}
	var info struct {
		Port      *int   `json:"port"`
		SigninURL string `json:"signin_url"`
	}
	json.NewDecoder(resp.Body).Decode(&info)
	if info.Port == nil {
		fmt.Fprintln(os.Stderr, "oauth-bridge catch: the tool has no localhost sign-in yet (or it does not need one)")
		return 2
	}
	lport := *info.Port
	if *listen != 0 {
		lport = *listen
	}
	done := make(chan bool, 1)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/favicon") {
			http.NotFound(w, r)
			return
		}
		full := fmt.Sprintf("http://localhost:%d%s", *info.Port, r.URL.RequestURI())
		ok, msg := false, ""
		rp, err := hc.Post(base+"/cb", "text/plain", bytes.NewReader([]byte(full)))
		if err != nil {
			msg = err.Error()
		} else {
			var j struct {
				OK      bool   `json:"ok"`
				Message string `json:"message"`
			}
			b, _ := io.ReadAll(rp.Body)
			rp.Body.Close()
			json.Unmarshal(b, &j)
			ok, msg = j.OK, j.Message
			if msg == "" && !ok {
				msg = rp.Status
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if ok {
			io.WriteString(w, "<h2>Callback sent to the tool.</h2><p>"+html.EscapeString(msg)+"</p><p>Check the tool's own output to confirm the login finished.</p>")
			fmt.Fprintln(os.Stderr, "oauth-bridge catch: sent: "+msg)
			select {
			case done <- true:
			default:
			}
		} else {
			w.WriteHeader(502)
			fmt.Fprintf(w, "<h2>Could not finish the login</h2><p>%s</p>", html.EscapeString(msg))
			fmt.Fprintln(os.Stderr, "oauth-bridge catch: failed: "+msg)
		}
	})
	var servers []*http.Server
	for i, host := range []string{"127.0.0.1", "::1"} {
		ln, err := net.Listen("tcp", net.JoinHostPort(host, fmt.Sprint(lport)))
		if err != nil {
			if i == 0 {
				fmt.Fprintf(os.Stderr, "oauth-bridge catch: port %d on this machine is busy (%v). Close what uses it, or paste the address instead.\n", lport, err)
				return 3
			}
			continue
		}
		s := &http.Server{Handler: h}
		servers = append(servers, s)
		go s.Serve(ln)
	}
	fmt.Fprintf(os.Stderr, "oauth-bridge catch: listening on localhost:%d. Open the sign-in link here and approve:\n", lport)
	if info.SigninURL != "" {
		fmt.Fprintln(os.Stderr, "  "+info.SigninURL)
	}
	rc := 1
	select {
	case <-done:
		rc = 0
		time.Sleep(300 * time.Millisecond)
	case <-time.After(time.Duration(*timeout) * time.Second):
		fmt.Fprintln(os.Stderr, "oauth-bridge catch: nothing was delivered")
	}
	for _, s := range servers {
		s.Close()
	}
	return rc
}

// reorder lets flags come after the positional link, like the Python version.
func reorder(args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "-") {
			flags = append(flags, args[i])
			if !strings.Contains(args[i], "=") && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
		} else {
			pos = append(pos, args[i])
		}
	}
	return append(flags, pos...)
}
