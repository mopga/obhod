package main

import (
	"net/netip"
	"testing"
)

func TestPolicy(t *testing.T) {
	for _, s := range []string{"x.lan", "x.local", "localhost", "a;id.com", "-x.com", "a..com", "a.test", "1.2.3.4", "foo.home.arpa", "a.podkop.fyi", "x.com/", "aa.internal"} {
		if norm(s) != "" {
			t.Error(s)
		}
	}
	if norm("A.B.COM.") != "a.b.com" {
		t.Fatal("normalization")
	}
	for _, s := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "192.168.1.1", "198.18.1.1", "198.19.1.1", "::1", "100.65.0.1", "224.1.2.3", "255.255.255.255"} {
		if public(netip.MustParseAddr(s)) {
			t.Error(s)
		}
	}
}
func TestDecision(t *testing.T) {
	v1 := [3]string{"timeout", "ok", ""}
	v2 := [3]string{"connect/tls", "certificate", "ok"}
	direct := [3]string{"ok", "", ""}
	if decide(v1, v1) != 1 || decide(v2, v2) != 2 || decide(direct, direct) != 0 {
		t.Fatal("positive")
	}
	for _, s := range []string{"dns-error", "http-403", "http-404", "http-429", "http-500", "http-301", "challenge", "unclear", "protected", "ok"} {
		if decide(v1, [3]string{s, "ok", ""}) != -1 || decide(v2, [3]string{"timeout", s, "ok"}) != -1 {
			t.Error(s)
		}
	}
	all := [3]string{"timeout", "timeout", "timeout"}
	if decide(all, all) != -1 || decide([3]string{"timeout", "", ""}, direct) != -1 {
		t.Fatal("negative")
	}
}
