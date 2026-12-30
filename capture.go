package main

import (
	"bytes"
	"encoding/binary"
	"golang.org/x/sys/unix"
	"net"
	"net/netip"
	"os/exec"
	"time"
)

// SOCK_DGRAM strips L2. Kernel filter: plain IPv4/v6, UDP source 53 only.
func capture(ch chan<- string) error {
	dev, e := net.InterfaceByName("br-lan")
	if e != nil {
		return e
	}
	fd, e := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	f := []unix.SockFilter{
		{Code: 0x30, K: 0}, {Code: 0x15, K: 0x45, Jf: 4},
		{Code: 0x30, K: 9}, {Code: 0x15, K: 17, Jf: 8},
		{Code: 0x28, K: 20}, {Code: 0x05, K: 4},
		{Code: 0x30, K: 6}, {Code: 0x15, K: 17, Jf: 4},
		{Code: 0x28, K: 40}, {Code: 0x05, K: 0},
		{Code: 0x15, K: 53, Jf: 1}, {Code: 0x06, K: 2048}, {Code: 0x06, K: 0}}
	if e = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}); e != nil {
		return e
	}
	if e = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: 0x0300, Ifindex: dev.Index}); e != nil {
		return e
	}
	var buf [2048]byte
	seen := map[string]int64{}
	var window int64
	var count int
	for {
		size, sa, e := unix.Recvfrom(fd, buf[:], 0)
		if e == unix.EINTR {
			continue
		}
		if e != nil {
			return e
		}
		if size < 40 || sa.(*unix.SockaddrLinklayer).Pkttype != unix.PACKET_OUTGOING {
			continue
		}
		off := 20
		src := buf[12:16]
		if buf[0]>>4 == 6 && size >= 60 {
			off = 40
			src = buf[8:24]
		} else if buf[0] != 0x45 {
			continue
		}
		if !local[net.IP(src).String()] || int(binary.BigEndian.Uint16(buf[off+4:off+6])) != size-off {
			continue
		}
		name, ips := answers(buf[off+8 : size])
		if name == "" || len(ips) == 0 {
			continue
		}
		now := time.Now().Unix()
		if seen[name] > now {
			continue
		}
		if len(seen) >= 1024 {
			for k, v := range seen {
				if v <= now {
					delete(seen, k)
				}
			}
			if len(seen) >= 1024 {
				continue
			}
		}
		if len(ch) == cap(ch) {
			continue
		}
		if now != window {
			window = now
			count = 0
		}
		if count >= 8 {
			continue
		}
		count++
		seen[name] = now + 600
		if len(ips) <= 12 && direct(ips) {
			select {
			case ch <- name:
			default:
			}
		}
	}
}

// A real A record can still match Podkop's independent nft subnet lists.
func direct(ips []netip.Addr) bool {
	for _, ip := range ips {
		if blockedIP(ip) {
			return false
		}
		out, err := exec.Command("nft", "get", "element", "inet", "PodkopTable", "podkop_subnets", "{", ip.String(), "}").CombinedOutput()
		if err == nil || !bytes.Contains(out, []byte("No such file or directory")) {
			return false
		}
	}
	return true
}
