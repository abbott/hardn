// Package docker reads the ports Docker forwards to its containers ahead of
// the host's firewall. A port Docker publishes (docker run -p, a swarm
// service's --publish in host or ingress mode) gets a DNAT rule in iptables'
// nat table, in the DOCKER chain or, for swarm's ingress, DOCKER-INGRESS. A
// connection to it is rewritten in PREROUTING and forwarded to the container,
// so it never reaches the INPUT chain where ufw's rules are, and ufw neither
// blocks it nor needs to allow it. Rules in the DOCKER-USER chain, which
// Docker runs first in FORWARD, may still filter it; hardn does not read them.
//
// Read on ubuntu26-vm (Ubuntu 26.04, docker.io 29.1.3, iptables 1.8.11
// nf_tables), 2026-12-10: the nat rules
//
//	-A DOCKER ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 172.17.0.2:80
//	-A DOCKER-INGRESS -p tcp -m tcp --dport 8082 -j DNAT --to-destination 172.18.0.2:8082
//
// for -p 8080 and an ingress service on 8082, a swarm host-mode publish as the
// first; ip6tables' nat table had no DNAT rule (the default bridge has no
// IPv6), so a connection over IPv6 reached docker-proxy's [::] socket through
// INPUT. Each port answered from another machine under ufw's deny policy with
// no rule for it. Docker's nftables backend (firewall-backend: nftables) is
// not read: its tables have no DOCKER chain (Chain), which the caller takes as
// Docker's rules not established.
package docker

import (
	"context"
	"net/netip"
	"strconv"
	"strings"

	"github.com/abbott/hardn/pkg/host"
)

// Family is an IP version: iptables' tables are IPv4's, ip6tables' IPv6's.
type Family uint8

const (
	IPv4 Family = iota
	IPv6
)

// Forward is one port, or a range, Docker forwards for one family and
// protocol.
type Forward struct {
	Family Family
	Proto  string // "tcp" or "udp"
	Lo, Hi uint16
	// Restricted: the rule matches some sources or interfaces only (-s, or
	// -i without "!"), which Docker does not write but a person may.
	Restricted bool
	// Dest is the host address the rule forwards for (-d without "!"), as
	// Docker writes it for a port published on one address
	// (-p 192.0.2.10:8080:80); not valid where it has none.
	Dest netip.Prefix
}

// Published is what Read found.
type Published struct {
	// Read is, for each family, whether its nat and filter tables were read:
	// not asked for, or the command is missing or failed, where it is false.
	Read [2]bool
	// Chain is, for each family read, whether its nat table has Docker's
	// DOCKER chain: without it Docker's rules are elsewhere (its nftables
	// backend, or iptables-legacy beside iptables-nft) or not written.
	Chain [2]bool
	// Forwards are the DNAT rules of the DOCKER and DOCKER-INGRESS chains.
	Forwards []Forward
	// UserRules is, for each family, whether DOCKER-USER holds a rule other
	// than RETURN: it may filter a forwarded port.
	UserRules [2]bool
}

// Forwarded is the rule Docker forwards port of proto by for family, to a
// socket bound to addr, if any: a rule for one host address reaches a socket
// bound to that address or to every address (unspecified), and no other.
func (p Published) Forwarded(f Family, proto string, port uint16, addr netip.Addr) (Forward, bool) {
	for _, fw := range p.Forwards {
		if fw.Family == f && fw.Proto == proto && port >= fw.Lo && port <= fw.Hi &&
			(!fw.Dest.IsValid() || addr.IsUnspecified() || fw.Dest.Contains(addr)) {
			return fw, true
		}
	}
	return Forward{}, false
}

// The commands Read runs, for each family: the nat table's rules and the
// filter table's, -w 5 waiting at most 5 seconds for xtables' lock where
// another program holds it (iptables-legacy; iptables-nft takes none).
var (
	NatArgv    = [2][]string{{"iptables", "-w", "5", "-t", "nat", "-S"}, {"ip6tables", "-w", "5", "-t", "nat", "-S"}}
	FilterArgv = [2][]string{{"iptables", "-w", "5", "-S"}, {"ip6tables", "-w", "5", "-S"}}
)

// Read reads the nat and filter tables of each family asked for (fams,
// indexed by Family), and runs nothing for another: on iptables-legacy,
// reading ip6tables' nat table loads its kernel module. It only reads; a
// family whose command is missing or fails is not Read, and nothing of it is
// kept.
func Read(ctx context.Context, sys host.System, fams [2]bool) Published {
	var p Published
	for _, f := range []Family{IPv4, IPv6} {
		if !fams[f] {
			continue
		}
		nat, err := sys.Run(ctx, NatArgv[f][0], NatArgv[f][1:]...)
		if err != nil {
			continue
		}
		filter, err := sys.Run(ctx, FilterArgv[f][0], FilterArgv[f][1:]...)
		if err != nil {
			continue
		}
		p.Read[f], p.Chain[f] = true, HasChain(nat.Stdout)
		p.Forwards = append(p.Forwards, ParseNat(f, nat.Stdout)...)
		p.UserRules[f] = ParseUserRules(filter.Stdout)
	}
	return p
}

// HasChain reports whether iptables -S's lines of the nat table declare
// Docker's DOCKER chain ("-N DOCKER").
func HasChain(out []byte) bool {
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) == "-N DOCKER" {
			return true
		}
	}
	return false
}

// ParseNat reads iptables -S's lines of the nat table for family f: each
// rule appended to DOCKER or DOCKER-INGRESS that jumps to DNAT, for tcp or
// udp, with its --dport (a port, or lo:hi) and its -d. A line it cannot read
// is skipped: it names no port.
func ParseNat(f Family, out []byte) []Forward {
	var fws []Forward
	for _, line := range strings.Split(string(out), "\n") {
		w := strings.Fields(line)
		if len(w) < 2 || w[0] != "-A" || (w[1] != "DOCKER" && w[1] != "DOCKER-INGRESS") {
			continue
		}
		fw, dnat, port := Forward{Family: f}, false, ""
		for i := 2; i < len(w); i++ {
			not := w[i-1] == "!"
			next := ""
			if i+1 < len(w) {
				next = w[i+1]
			}
			switch w[i] {
			case "-j":
				dnat = next == "DNAT"
			case "-p":
				fw.Proto = next
			case "--dport":
				port = next
			case "-s", "-i":
				fw.Restricted = fw.Restricted || !not
			case "-d":
				if d, err := netip.ParsePrefix(next); err == nil && !not {
					fw.Dest = d.Masked()
				}
			}
		}
		if !dnat || (fw.Proto != "tcp" && fw.Proto != "udp") {
			continue
		}
		lo, hi, ok := portRange(port)
		if !ok {
			continue
		}
		fw.Lo, fw.Hi = lo, hi
		fws = append(fws, fw)
	}
	return fws
}

// ParseUserRules reports whether iptables -S's lines of the filter table
// append to DOCKER-USER a rule other than a bare RETURN, which older Docker
// releases wrote there.
func ParseUserRules(out []byte) bool {
	for _, line := range strings.Split(string(out), "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "-A DOCKER-USER ")
		if ok && strings.TrimSpace(rest) != "-j RETURN" {
			return true
		}
	}
	return false
}

// portRange reads "8080" or "8000:8010".
func portRange(s string) (lo, hi uint16, ok bool) {
	a, b, ranged := strings.Cut(s, ":")
	l, err := strconv.ParseUint(a, 10, 16)
	if err != nil || l == 0 {
		return 0, 0, false
	}
	h := l
	if ranged {
		if h, err = strconv.ParseUint(b, 10, 16); err != nil || h < l {
			return 0, 0, false
		}
	}
	return uint16(l), uint16(h), true
}
