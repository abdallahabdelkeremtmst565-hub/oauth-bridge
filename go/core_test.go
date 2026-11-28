package main

import (
	"strings"
	"testing"
)

var tgt = &Target{Port: 8085, Path: "/", State: "abc", RedirectURI: "http://localhost:8085/"}

func TestMalformedSigninURLIsAnError(t *testing.T) {
	for _, u := range []string{
		"https://a/b?redirect_uri=http%3A%2F%2Flocalhost%3Aabc%2F",
		"https://a/b?redirect_uri=http%3A%2F%2Flocalhost%3A99999%2F",
		"https://a/b?redirect_uri=http%3A%2F%2Flocalhost%3A0%2F",
	} {
		if tg, err := parseAuthURL(u); err == nil {
			t.Errorf("%s: want error, got %v", u, tg)
		}
	}
	if tg, err := parseAuthURL("https://a/b?redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fcb&state=s"); err != nil || tg.Port != 1455 {
		t.Errorf("valid url failed: %v %v", tg, err)
	}
}

func TestMalformedCallbackIsAnError(t *testing.T) {
	for _, p := range []string{"http://localhost:abc/?code=1&state=abc", "http://localhost:99999/?code=1&state=abc", "http://[::1/?code=1&state=abc"} {
		if _, err := buildCallback(p, tgt, false, nil); err == nil {
			t.Errorf("%s: want error", p)
		}
	}
}

func TestMissingStateRefusedAndFlagWarns(t *testing.T) {
	for _, p := range []string{"http://localhost:8085/?code=1", "http://localhost:8085/?code=1&state="} {
		if _, err := buildCallback(p, tgt, false, nil); err == nil {
			t.Errorf("%s: want refusal", p)
		}
	}
	var w []string
	out, err := buildCallback("http://localhost:8085/?code=1", tgt, true, func(s string) { w = append(w, s) })
	if err != nil || !strings.Contains(out, "code=1") || len(w) != 1 || !strings.Contains(w[0], "forwarding it anyway") {
		t.Errorf("flag path: %v %v %v", out, err, w)
	}
	w = nil
	buildCallback("http://localhost:8085/?code=1", &Target{Port: 8085, Path: "/"}, false, func(s string) { w = append(w, s) })
	if len(w) != 1 || !strings.Contains(w[0], "no state") {
		t.Errorf("no-state warning missing: %v", w)
	}
}
