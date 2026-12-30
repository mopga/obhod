package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	dns "golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/proxy"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

var reserved = strings.Fields("0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3")

func public(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() {
		return false
	}
	for _, p := range reserved {
		if netip.MustParsePrefix(p).Contains(ip) {
			return false
		}
	}
	return true
}
func norm(n string) string {
	n = strings.TrimSuffix(strings.ToLower(n), ".")
	if len(n) > 253 || !strings.Contains(n, ".") {
		return ""
	}
	for _, s := range strings.Split(n, ".") {
		if len(s) < 1 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
			return ""
		}
		for _, c := range s {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return ""
			}
		}
	}
	t := n[strings.LastIndexByte(n, '.')+1:]
	if len(t) < 2 || t[0] < 'a' {
		return ""
	}
	for _, s := range strings.Fields("home lan arpa localhost local localdomain invalid test example onion internal corp alt intranet private router podkop.fyi use-application-dns.net dns.quad9.net") {
		if n == s || strings.HasSuffix(n, "."+s) {
			return ""
		}
	}
	return n
}
func answers(buf []byte) (string, []netip.Addr) {
	var m dns.Message
	if m.Unpack(buf) != nil || !m.Response || m.Truncated || m.RCode != 0 || len(m.Questions) != 1 || m.Questions[0].Type != dns.TypeA || m.Questions[0].Class != dns.ClassINET {
		return "", nil
	}
	n := norm(m.Questions[0].Name.String())
	var ips []netip.Addr
	for _, a := range m.Answers {
		switch b := a.Body.(type) {
		case *dns.AResource:
			ip := netip.AddrFrom4(b.A)
			if !public(ip) {
				return "", nil
			}
			ips = append(ips, ip)
		case *dns.CNAMEResource:
			if norm(b.CNAME.String()) == "" {
				return "", nil
			}
		}
	}
	return n, ips
}

// SO_MARK matches Podkop's bypass rule in mangle_output. SOCKS receives only
// validated numeric destinations. TLS always verifies the original DNS name.
func client(p int, ip string) *http.Client {
	d := &net.Dialer{Timeout: 4 * time.Second}
	var via proxy.ContextDialer = d
	if p == 0 {
		d.Control = func(_, _ string, rc syscall.RawConn) error {
			var e error
			if err := rc.Control(func(fd uintptr) { e = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, 0x200000) }); err != nil {
				return err
			}
			return e
		}
	} else {
		s, _ := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", 14530+p), nil, d)
		via = s.(proxy.ContextDialer)
	}
	return &http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{ForceAttemptHTTP2: true, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16384, TLSHandshakeTimeout: 4 * time.Second,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return via.DialContext(ctx, "tcp", ip+":443")
			}}}
}
func resolve(n string, p int) ([]netip.Addr, string) {
	q, e := dns.NewName(n + ".")
	if e != nil {
		return nil, "invalid"
	}
	m := dns.Message{Header: dns.Header{RecursionDesired: true}, Questions: []dns.Question{{Name: q, Type: dns.TypeA, Class: dns.ClassINET}}}
	b, e := m.Pack()
	if e != nil {
		return nil, "invalid"
	}
	req, _ := http.NewRequest("GET", "https://dns.quad9.net/dns-query?dns="+base64.RawURLEncoding.EncodeToString(b), nil)
	req.Header.Set("Accept", "application/dns-message")
	r, e := client(p, "9.9.9.9").Do(req)
	if e != nil {
		return nil, "dns-error"
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return nil, fmt.Sprintf("dns-http-%d", r.StatusCode)
	}
	b, e = io.ReadAll(io.LimitReader(r.Body, 8193))
	if e != nil || len(b) > 8192 {
		return nil, "dns-size"
	}
	host, ips := answers(b)
	if host != n || len(ips) == 0 {
		return nil, "dns-unsafe-or-empty"
	}
	for _, a := range ips {
		if blockedIP(a) {
			return nil, "protected"
		}
	}
	return ips, ""
}
func probe(n string, p, round int) string {
	ips, err := resolve(n, p)
	if err != "" {
		return err
	}
	r, e := client(p, ips[round%len(ips)].String()).Get("https://" + n + "/")
	if e != nil {
		var ce *tls.CertificateVerificationError
		var ne net.Error
		if errors.As(e, &ce) {
			return "certificate"
		}
		if errors.As(e, &ne) && ne.Timeout() {
			return "timeout"
		}
		return "connect/tls"
	}
	defer r.Body.Close()
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		return "certificate"
	}
	if r.StatusCode != 200 {
		return fmt.Sprintf("http-%d", r.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, 8192))
	if e != nil || len(b) < 8 || r.Header.Get("Content-Type") == "" || r.Header.Get("Content-Encoding") != "" {
		return "unclear"
	}
	s := strings.ToLower(string(b))
	for _, x := range []string{"captcha", "access denied", "just a moment", "challenge-platform", "unusual traffic", "robot check", "доступ ограничен", "заблокирован", "verify you are human", "request blocked"} {
		if strings.Contains(s, x) {
			return "challenge"
		}
	}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "text/html") && !strings.Contains(s, "<html") && !strings.Contains(s, "<!doctype") {
		return "unclear"
	}
	return "ok"
}
func healthy() bool { return control(0) }
func control(p int) bool {
	ips, e := resolve("www.gstatic.com", p)
	if e != "" {
		return false
	}
	r, err := client(p, ips[0].String()).Get("https://www.gstatic.com/generate_204")
	if err != nil {
		return false
	}
	r.Body.Close()
	return r.StatusCode == 204
}
func egress(p int) string {
	ips, e := resolve("checkip.amazonaws.com", p)
	if e != "" {
		return e
	}
	r, err := client(p, ips[0].String()).Get("https://checkip.amazonaws.com/")
	if err != nil {
		return "https-error"
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(r.Body, 64))
	a, err := netip.ParseAddr(strings.TrimSpace(string(b)))
	if err != nil || !public(a) {
		return "invalid"
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(a.String())))[:12]
}
