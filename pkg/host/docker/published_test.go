package docker_test

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/docker"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

// The tables as ubuntu26-vm printed them (docker.io 29.1.3, 2026-12-10), with
// -p 8080, a swarm host-mode publish on 8081 and an ingress service on 8082.
const (
	nat4 = "-P PREROUTING ACCEPT\n-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n-P POSTROUTING ACCEPT\n-N DOCKER\n-N DOCKER-INGRESS\n" +
		"-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER-INGRESS\n-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n" +
		"-A OUTPUT -m addrtype --dst-type LOCAL -j DOCKER-INGRESS\n-A OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j DOCKER\n" +
		"-A POSTROUTING -o docker_gwbridge -m addrtype --src-type LOCAL -j MASQUERADE\n-A POSTROUTING -s 172.18.0.0/16 ! -o docker_gwbridge -j MASQUERADE\n" +
		"-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE\n" +
		"-A DOCKER ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 172.17.0.2:80\n" +
		"-A DOCKER ! -i docker0 -p tcp -m tcp --dport 8081 -j DNAT --to-destination 172.17.0.3:80\n" +
		"-A DOCKER-INGRESS -p tcp -m tcp --dport 8082 -j DNAT --to-destination 172.18.0.2:8082\n-A DOCKER-INGRESS -j RETURN\n"
	nat6 = "-P PREROUTING ACCEPT\n-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n-P POSTROUTING ACCEPT\n-N DOCKER\n" +
		"-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n-A OUTPUT ! -d ::1/128 -m addrtype --dst-type LOCAL -j DOCKER\n"
	filter4 = "-P INPUT DROP\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n-N DOCKER\n-N DOCKER-USER\n-A FORWARD -j DOCKER-USER\n-A FORWARD -j DOCKER-FORWARD\n" +
		"-A DOCKER -d 172.17.0.2/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 80 -j ACCEPT\n" +
		"-A DOCKER-INGRESS -p tcp -m tcp --dport 8082 -j ACCEPT\n"
)

// TestParseNat: the DNAT rules of DOCKER and DOCKER-INGRESS, for tcp and
// udp, a port or a range; a rule of another chain, a jump that isn't DNAT and
// a port that can't be read name nothing; -s or -i without "!" restricts.
func TestParseNat(t *testing.T) {
	got := docker.ParseNat(docker.IPv4, []byte(nat4+
		"-A DOCKER ! -i docker0 -p udp -m udp --dport 5000:5010 -j DNAT --to-destination 172.17.0.4:5000-5010\n"+
		"-A DOCKER -s 192.0.2.0/24 ! -i docker0 -p tcp -m tcp --dport 9000 -j DNAT --to-destination 172.17.0.5:9000\n"+
		"-A DOCKER -i eth1 -p tcp -m tcp --dport 9001 -j DNAT --to-destination 172.17.0.5:9001\n"+
		"-A DOCKER -d 192.0.2.10/32 ! -i docker0 -p tcp -m tcp --dport 9002 -j DNAT --to-destination 172.17.0.5:9002\n"+
		"-A DOCKER ! -i docker0 -p sctp -m sctp --dport 9003 -j DNAT --to-destination 172.17.0.5:9003\n"+
		"-A DOCKER ! -i docker0 -p tcp -m tcp --dport 0 -j DNAT --to-destination 172.17.0.5:9004\n"+
		"-A DOCKER ! -i docker0 -p tcp -m tcp --dport 9010:9005 -j DNAT --to-destination 172.17.0.5:9005\n"+
		"-A OTHER ! -i docker0 -p tcp -m tcp --dport 9006 -j DNAT --to-destination 172.17.0.5:9006\n"+
		"-A DOCKER -p tcp -m tcp --dport 9007 -j ACCEPT\n"))
	want := []docker.Forward{
		{Proto: "tcp", Lo: 8080, Hi: 8080}, {Proto: "tcp", Lo: 8081, Hi: 8081}, {Proto: "tcp", Lo: 8082, Hi: 8082},
		{Proto: "udp", Lo: 5000, Hi: 5010}, {Proto: "tcp", Lo: 9000, Hi: 9000, Restricted: true},
		{Proto: "tcp", Lo: 9001, Hi: 9001, Restricted: true}, {Proto: "tcp", Lo: 9002, Hi: 9002, Dest: netip.MustParsePrefix("192.0.2.10/32")},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseNat:\n got %+v\nwant %+v", got, want)
	}
	if got := docker.ParseNat(docker.IPv6, []byte(nat6)); len(got) != 0 {
		t.Errorf("ip6tables with no DNAT: %+v", got)
	}
	if !docker.HasChain([]byte(nat4)) || !docker.HasChain([]byte(nat6)) || docker.HasChain([]byte("-P PREROUTING ACCEPT\n-N DOCKER-INGRESS\n")) {
		t.Error("HasChain")
	}
}

// TestForwardedDest: a rule for one host address reaches a socket on that
// address or on every address, and not one on another.
func TestForwardedDest(t *testing.T) {
	p := docker.Published{Forwards: docker.ParseNat(docker.IPv4, []byte("-A DOCKER -d 192.0.2.10/32 ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 172.17.0.2:80\n"))}
	for addr, want := range map[string]bool{"192.0.2.10": true, "0.0.0.0": true, "192.0.2.11": false} {
		if _, ok := p.Forwarded(docker.IPv4, "tcp", 8080, netip.MustParseAddr(addr)); ok != want {
			t.Errorf("%s: forwarded %v, want %v", addr, ok, want)
		}
	}
}

// TestParseUserRules: DOCKER-USER empty, or a bare RETURN, holds no rule.
func TestParseUserRules(t *testing.T) {
	for out, want := range map[string]bool{
		filter4:                                false,
		filter4 + "-A DOCKER-USER -j RETURN\n": false,
		filter4 + "-A DOCKER-USER -s 192.0.2.0/24 -j DROP\n":                   true,
		filter4 + "-A DOCKER-USER -i eth0 -j DROP\n-A DOCKER-USER -j RETURN\n": true,
	} {
		if got := docker.ParseUserRules([]byte(out)); got != want {
			t.Errorf("%q: %v, want %v", out, got, want)
		}
	}
}

// TestRead: both families read; a missing ip6tables, or one that fails, leaves
// IPv6 not read and IPv4 as it was; iptables missing reads neither; a family
// not asked for runs nothing.
func TestRead(t *testing.T) {
	for name, tc := range map[string]struct {
		v6   hostfake.Response
		v4   bool
		read [2]bool
		fams [2]bool // asked for; the zero value is both
	}{
		"IPv4 alone asked": {v6: hostfake.Response{Stderr: "not to be run\n", ExitCode: 9}, v4: true, read: [2]bool{true, false}, fams: [2]bool{true, false}},
		"both":             {v6: hostfake.Response{Stdout: nat6}, v4: true, read: [2]bool{true, true}},
		"no ip6tables":     {v6: hostfake.Response{Err: fmt.Errorf("host: run ip6tables: %w", host.ErrNotFound)}, v4: true, read: [2]bool{true, false}},
		"ip6tables fails":  {v6: hostfake.Response{Stderr: "ip6tables: Table does not exist\n", ExitCode: 3}, v4: true, read: [2]bool{true, false}},
		"no iptables":      {v6: hostfake.Response{Err: fmt.Errorf("host: run ip6tables: %w", host.ErrNotFound)}, read: [2]bool{}},
	} {
		t.Run(name, func(t *testing.T) {
			h := hostfake.New(host.Options{})
			h.Handler = func(argv []string, _ []byte) hostfake.Response {
				switch {
				case argv[0] == "iptables" && !tc.v4:
					return hostfake.Response{Err: fmt.Errorf("host: run iptables: %w", host.ErrNotFound)}
				case reflect.DeepEqual(argv, docker.NatArgv[docker.IPv4]):
					return hostfake.Response{Stdout: nat4}
				case reflect.DeepEqual(argv, docker.FilterArgv[docker.IPv4]):
					return hostfake.Response{Stdout: filter4}
				case argv[0] == "ip6tables":
					if tc.v6.Err != nil || tc.v6.ExitCode != 0 {
						return tc.v6
					}
					return hostfake.Response{Stdout: "-N DOCKER-USER\n"}
				}
				t.Errorf("unexpected %q", argv)
				return hostfake.Response{Err: hostfake.ErrUnscripted}
			}
			fams := tc.fams
			if fams == ([2]bool{}) {
				fams = [2]bool{true, true}
			}
			p := docker.Read(context.Background(), h, fams)
			if !fams[docker.IPv6] && slices.ContainsFunc(h.Calls(), func(c hostfake.Call) bool { return len(c.Argv) > 0 && c.Argv[0] == "ip6tables" }) {
				t.Error("ran ip6tables, not asked for")
			}
			if p.Read != tc.read {
				t.Errorf("Read = %v, want %v", p.Read, tc.read)
			}
			_, ok := p.Forwarded(docker.IPv4, "tcp", 8082, netip.IPv4Unspecified())
			if ok != tc.v4 {
				t.Errorf("8082/tcp forwarded over IPv4: %v", ok)
			}
			if _, ok := p.Forwarded(docker.IPv6, "tcp", 8080, netip.IPv6Unspecified()); ok {
				t.Error("8080/tcp forwarded over IPv6")
			}
		})
	}
}
