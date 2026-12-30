package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"golang.org/x/sys/unix"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const dir = "/tmp/obhod/"
const db = dir + "routes.json"
const saved = "/etc/obhod/routes.json"
const conf = "/etc/sing-box/config.json"
const manual = "/tmp/sing-box/rulesets/main-user-domains-ruleset.json"

type Rule struct {
	Path                   int
	Reason                 string
	Checked, Next, Expires int64
}
type Rules map[string]Rule

var local = map[string]bool{}

func blockedIP(ip netip.Addr) bool { return local[ip.String()] }
func read(p string) []byte         { b, _ := os.ReadFile(p); return b }
func must(e error) {
	if e != nil {
		log.Fatal(e)
	}
}
func atomic(p string, b []byte) {
	if bytes.Equal(read(p), b) {
		return
	}
	f, e := os.CreateTemp(filepath.Dir(p), ".write-")
	must(e)
	_, e = f.Write(b)
	must(e)
	must(f.Close())
	must(os.Rename(f.Name(), p))
}
func encode(x any) []byte { b, e := json.MarshalIndent(x, "", "  "); must(e); return append(b, '\n') }
func lock() func() {
	f, e := os.OpenFile(dir+"lock", os.O_CREATE|os.O_RDWR, 0600)
	must(e)
	must(unix.Flock(int(f.Fd()), unix.LOCK_EX))
	return func() { f.Close() }
}
func rules() Rules {
	b := read(db)
	if b == nil {
		b = read(saved)
	}
	r := Rules{}
	if json.Unmarshal(b, &r) != nil || r == nil || len(r) > 128 {
		return Rules{}
	}
	return r
}
func policy(n string) bool {
	if norm(n) != n || n == "" {
		return false
	}
	var cfg struct {
		Outbounds []struct {
			Tag, Server string
			TLS         struct{ Server_Name string }
		}
	}
	if json.Unmarshal(read(conf), &cfg) != nil || len(cfg.Outbounds) != 5 {
		return false
	}
	for _, o := range cfg.Outbounds {
		for _, s := range []string{o.Server, o.TLS.Server_Name} {
			if s != "" && (n == s || strings.HasSuffix(n, "."+s)) {
				return false
			}
		}
	}
	paths, _ := filepath.Glob("/tmp/sing-box/rulesets/*-user-domains-ruleset.json")
	if len(paths) == 0 {
		return false
	}
	for _, path := range paths {
		var list struct {
			Rules []struct{ Domain_suffix []string }
		}
		if json.Unmarshal(read(path), &list) != nil {
			return false
		}
		for _, r := range list.Rules {
			for _, d := range r.Domain_suffix {
				d = strings.TrimPrefix(strings.ToLower(d), ".")
				if n == d || strings.HasSuffix(n, "."+d) {
					return false
				}
			}
		}
	}
	return true
}
func active() bool { return bytes.Contains(read(conf), []byte("\"learn-1\"")) }
func commit(r Rules) {
	now := time.Now().Unix()
	for n, v := range r {
		if !policy(n) || v.Path < 1 || v.Path > 2 || v.Expires <= now || v.Expires-v.Checked > 172800 {
			delete(r, n)
		}
	}
	var staged [3]string
	for p := 1; p <= 2; p++ {
		ns := []string{"unused.invalid"}
		for n, v := range r {
			if v.Path == p {
				if r[n].Checked <= now+300 {
					ns = append(ns, n)
				}
			}
		}
		sort.Strings(ns)
		b := encode(map[string]any{"version": 3, "rules": []any{map[string]any{"domain": ns}}})
		file := fmt.Sprintf("%s%d.json", dir, p)
		if !bytes.Equal(b, read(file)) {
			tmp := file + ".new.json"
			atomic(tmp, b)
			must(exec.Command("sing-box", "rule-set", "compile", "-o", dir+"check.srs", tmp).Run())
			staged[p] = file
		}
	}
	for _, file := range staged {
		if file != "" {
			must(os.Rename(file+".new.json", file))
		}
	}
	atomic(db, encode(r))
}
func save() {
	if b := read(db); b != nil && !bytes.Equal(read(saved), b) {
		atomic(saved, b)
		event("checkpoint")
	}
}
func event(s string) {
	a := strings.Split(strings.TrimSpace(string(read(dir+"events"))), "\n")
	if len(a) > 79 {
		a = a[len(a)-79:]
	}
	atomic(dir+"events", []byte(strings.Join(a, "\n")+"\n"+time.Now().UTC().Format(time.RFC3339)+" "+s+"\n"))
}
func failed(s string) bool {
	return s == "timeout" || s == "connect/tls" || s == "certificate" || s == "vpn-down"
}
func decide(a, b [3]string) int {
	if a[0] == "ok" && b[0] == "ok" {
		return 0
	}
	if !failed(a[0]) || !failed(b[0]) {
		return -1
	}
	if a[1] == "ok" && b[1] == "ok" {
		return 1
	}
	if failed(a[1]) && failed(b[1]) && a[2] == "ok" && b[2] == "ok" {
		return 2
	}
	return -1
}
func round(n string, i int) (r [3]string) {
	for p := 0; p < 3; p++ {
		r[p] = probe(n, p, i)
		// A dead tunnel cannot reach its resolver either. Only count this
		// as VPN failure if the path also fails the independent control.
		if p > 0 && r[p] == "dns-error" && !control(p) {
			r[p] = "vpn-down"
		}
		if !failed(r[p]) {
			break
		}
	}
	return
}
func learn(n string) {
	if !active() || !policy(n) {
		return
	}
	old := rules()[n]
	event("check " + n)
	a := round(n, 0)
	if a[0] == "ok" && old.Path == 0 {
		event("direct " + n)
		return
	}
	if !failed(a[0]) && a[0] != "ok" {
		event("skip " + n + " " + a[0])
		if old.Path != 0 {
			defer lock()()
			r := rules()
			if r[n] == old && active() && policy(n) {
				old.Next = time.Now().Unix() + 1800
				r[n] = old
				commit(r)
			}
		}
		return
	}
	if !healthy() {
		event("pause WAN/DNS")
		time.Sleep(time.Minute)
		return
	}
	time.Sleep(8 * time.Second)
	b := round(n, 1)
	p := decide(a, b)
	reason := fmt.Sprintf("%v / %v", a, b)
	if !healthy() {
		event("pause WAN/DNS")
		time.Sleep(time.Minute)
		return
	}
	defer lock()()
	r := rules()
	if !active() || !policy(n) || old != r[n] {
		return
	}
	now := time.Now().Unix()
	switch {
	case p == 0:
		delete(r, n)
	case p > 0 && (len(r) < 128 || old.Path > 0):
		r[n] = Rule{p, reason, now, now + 7200, now + 172800}
	case old.Path > 0:
		old.Next = now + 1800
		r[n] = old
	default:
		p = -1
	}
	commit(r)
	event(fmt.Sprintf("result %s %d %s", n, p, reason))
}
func daemon() {
	ch := make(chan string, 48)
	go func() {
		for {
			if err := capture(ch); err != nil {
				log.Println("capture:", err)
			}
			time.Sleep(15 * time.Second)
		}
	}()
	nextSave := time.Now().Add(6 * time.Hour)
	nextHealth := time.Time{}
	nextSweep := time.Time{}
	for {
		if !active() || read(manual) == nil || time.Now().Unix() < 1704067200 {
			time.Sleep(10 * time.Second)
			continue
		}
		if time.Now().After(nextSweep) {
			release := lock()
			if read(manual) != nil {
				commit(rules())
			}
			if time.Now().After(nextSave) {
				save()
				nextSave = time.Now().Add(6 * time.Hour)
			}
			release()
			nextSweep = time.Now().Add(time.Minute)
		}
		var n string
		oldest := time.Now().Unix()
		for k, r := range rules() {
			if r.Next <= oldest {
				n = k
				oldest = r.Next
			}
		}
		if n == "" {
			select {
			case n = <-ch:
				if rules()[n].Path != 0 {
					continue
				}
			case <-time.After(5 * time.Second):
				continue
			}
		}
		if time.Now().After(nextHealth) {
			if !healthy() {
				event("pause WAN/DNS")
				time.Sleep(time.Minute)
				continue
			}
			nextHealth = time.Now().Add(2 * time.Minute)
		}
		learn(n)
		time.Sleep(6 * time.Second)
	}
}
func main() {
	unix.Umask(0077)
	must(os.MkdirAll(dir, 0700))
	for _, a := range mustAddrs() {
		ip, _, _ := net.ParseCIDR(a.String())
		local[ip.String()] = true
	}
	var cfg struct{ Outbounds []struct{ Server string } }
	json.Unmarshal(read(conf), &cfg)
	for _, o := range cfg.Outbounds {
		local[o.Server] = true
	}
	if len(os.Args) < 2 {
		log.Fatal("status | check NAME | list | events | forget NAME | revisit NAME | save")
	}
	var n string
	if len(os.Args) == 3 {
		n = norm(os.Args[2])
	}
	switch os.Args[1] {
	case "prepare":
		defer lock()()
		commit(rules())
	case "run":
		daemon()
	case "events":
		fmt.Print(string(read(dir + "events")))
	case "list":
		fmt.Print(string(encode(rules())))
	case "save":
		defer lock()()
		save()
	case "forget", "revisit":
		defer lock()()
		r := rules()
		v, ok := r[n]
		if !ok {
			log.Fatal("no rule")
		}
		if os.Args[1] == "forget" {
			delete(r, n)
		} else {
			v.Next = 0
			r[n] = v
		}
		commit(r)
		if os.Args[1] == "forget" {
			save()
		}
	case "check":
		if !active() || !policy(n) {
			log.Fatal("invalid, protected or inactive")
		}
		for i := 0; i <= 2; i++ {
			fmt.Println(i, probe(n, i, 0))
		}
	case "status":
		var api struct {
			Proxies map[string]struct {
				Now     string
				History []struct{ Delay int }
			}
		}
		b, _ := exec.Command("podkop", "clash_api", "get_proxies").Output()
		json.Unmarshal(b, &api)
		running := exec.Command("/etc/init.d/obhod", "running").Run() == nil
		fmt.Println("learner", running, "selector", api.Proxies["main-out"].Now, "current", api.Proxies["main-urltest-out"].Now, "hook", active(), "rules", len(rules()), "control", healthy())
		for i := 0; i <= 2; i++ {
			v := api.Proxies[fmt.Sprintf("main-%d-out", i)]
			delay := 0
			if len(v.History) > 0 {
				delay = v.History[len(v.History)-1].Delay
			}
			fmt.Println(i, "delay-ms", delay, "exit-hash", egress(i))
		}
	default:
		log.Fatal("unknown action")
	}
}
func mustAddrs() []net.Addr { a, e := net.InterfaceAddrs(); must(e); return a }
