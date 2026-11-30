package config

import (
	"errors"
	"fmt"
	"net/netip"

	"go.yaml.in/yaml/v3"
)

// ListenAddresses is hardn.yml's sshListenAddress: the addresses sshd
// listens on, hardn's ListenAddress lines in 00-hardn.conf
// (_internal/docs/engineering/engine/design-ssh-listen-address.md, adopted 2026-11-30). One
// address or a list of them, IPv4 or IPv6, each as netip writes it. The
// key was retired from slice 6 until then, and is used again. None, the
// default: nothing asked, sshd's addresses stay as they are. "0.0.0.0" is
// IPv4 only, as sshd reads it (decision 3 (a)). Not written when unset.
type ListenAddresses []string

// ListenAddressKey is the key's name in hardn.yml.
const ListenAddressKey = "sshListenAddress"

// ErrListenAddress: a value of sshListenAddress is no bare IPv4 or IPv6
// address, or one is listed twice, or beside 0.0.0.0 or :: which holds it.
var ErrListenAddress = errors.New("not an address sshListenAddress takes")

// ParseListenAddress reads one entry of sshListenAddress: a bare IPv4 or
// IPv6 address (netip.ParseAddr). Refused with ErrListenAddress, saying
// why: a port (the port is sshPort's), a host name, a routing domain, a
// zone, an IPv4 address written as IPv6 (::ffff:192.0.2.10), and an IPv6
// link-local address, which sshd cannot bind without a zone.
func ParseListenAddress(s string) (netip.Addr, error) {
	a, why := listenAddr(s)
	if why != "" {
		return netip.Addr{}, fmt.Errorf("%q %s: %w", s, why, ErrListenAddress)
	}
	return a, nil
}

// listenAddr is ParseListenAddress's reading of s: the address, or why s
// is none, as the words after it ("has a port, which is sshPort's").
func listenAddr(s string) (netip.Addr, string) {
	if _, err := netip.ParseAddrPort(s); err == nil {
		return netip.Addr{}, "has a port, which is sshPort's"
	}
	a, err := netip.ParseAddr(s)
	switch {
	case err != nil:
		return netip.Addr{}, "is not an IPv4 or IPv6 address"
	case a.Zone() != "":
		return netip.Addr{}, "has a zone"
	case a.Is4In6():
		return netip.Addr{}, "is an IPv4 address written as IPv6"
	case a.Is6() && a.IsLinkLocalUnicast():
		return netip.Addr{}, "is a link-local address, which needs a zone"
	}
	return a, ""
}

// listedTwice is why addr can't join have, the entries before it: "is
// listed twice", or, where one of the two is 0.0.0.0 or :: and the other
// an address of that family, "is one of 0.0.0.0's already", either way
// round. sshd binds each line in turn, and an address can't be bound
// beside every address of its family on one port (from memory, not run
// on a host: _internal/docs/engineering/engine/design-ssh-listen-address.md §8), so such a list
// would leave sshd on whichever came first. "" where it can.
func listedTwice(have []string, addr netip.Addr) string {
	for _, h := range have {
		o, err := netip.ParseAddr(h)
		switch {
		case err != nil || o.Is4() != addr.Is4():
		case o == addr:
			return "is listed twice"
		case o.IsUnspecified():
			return "is one of " + o.String() + "'s already"
		case addr.IsUnspecified():
			return "holds " + o.String() + " already"
		}
	}
	return ""
}

// UnmarshalYAML reads the key: one address, or a list of them, each as
// ParseListenAddress reads it, none twice and none beside the 0.0.0.0 or
// :: that holds it (listedTwice); a null is none. Any other
// value stops hardn.yml loading, with the key and the value's line
// (design §5: a file that loaded with a warning while the key was retired
// now says the line).
func (a *ListenAddresses) UnmarshalYAML(n *yaml.Node) error {
	for n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	bad := func(at *yaml.Node, why string) error {
		return &yaml.TypeError{Errors: []string{fmt.Sprintf("line %d: %s: %s", at.Line, ListenAddressKey, why)}}
	}
	var entries []*yaml.Node
	switch {
	case n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null":
		*a = nil
		return nil
	case n.Kind == yaml.ScalarNode:
		entries = []*yaml.Node{n}
	case n.Kind == yaml.SequenceNode:
		entries = n.Content
	default:
		return bad(n, "write one address, or a list of addresses")
	}
	out := make(ListenAddresses, 0, len(entries))
	for _, e := range entries {
		for e.Kind == yaml.AliasNode && e.Alias != nil {
			e = e.Alias
		}
		if e.Kind != yaml.ScalarNode || e.ShortTag() == "!!null" {
			return bad(e, "write one address, or a list of addresses")
		}
		addr, why := listenAddr(e.Value)
		if why == "" {
			why = listedTwice(out, addr)
		}
		if why != "" {
			return bad(e, fmt.Sprintf("%q %s", e.Value, why))
		}
		out = append(out, addr.String())
	}
	*a = out
	return nil
}

// Addrs are a's addresses, in order; an entry ParseListenAddress refuses,
// which only a caller's own value can be, is left out.
func (a ListenAddresses) Addrs() []netip.Addr {
	var out []netip.Addr
	for _, s := range a {
		if addr, err := ParseListenAddress(s); err == nil {
			out = append(out, addr)
		}
	}
	return out
}

// ListenAsked is what hardn.yml asks sshd to listen on, as Run All reads
// it: sshListenAddress's addresses. ok is false where the file has no
// line, or the line names none: nothing asked.
func (c *Config) ListenAsked() (addrs []netip.Addr, ok bool) {
	if c == nil {
		return nil, false
	}
	addrs = c.SshListenAddress.Addrs()
	return addrs, len(addrs) > 0
}

// SetListen sets sshListenAddress to addrs, each as netip writes it; none
// empties it. An address ParseListenAddress refuses, one twice, or one
// beside the 0.0.0.0 or :: that holds it, is ErrListenAddress, and nothing
// is set.
func (c *Config) SetListen(addrs []netip.Addr) error {
	out := make(ListenAddresses, 0, len(addrs))
	for _, a := range addrs {
		if _, err := ParseListenAddress(a.String()); err != nil {
			return fmt.Errorf("config: %s: %w", ListenAddressKey, err)
		}
		if why := listedTwice(out, a); why != "" {
			return fmt.Errorf("config: %s: %q %s: %w", ListenAddressKey, a.String(), why, ErrListenAddress)
		}
		out = append(out, a.String())
	}
	c.SshListenAddress = out
	return nil
}
