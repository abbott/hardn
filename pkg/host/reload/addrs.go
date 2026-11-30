package reload

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/abbott/hardn/pkg/host"
)

// addrArgv is how ReadAddrs lists the host's addresses: every interface's,
// one per line (-o).
var addrArgv = []string{"ip", "-o", "addr", "show"}

// ReadAddrs lists the addresses the host's interfaces have now, IPv4 and
// IPv6, each once, in the order ip prints them: what sshd can bind a
// ListenAddress to (_internal/docs/engineering/engine/design-ssh-listen-address.md, decision 1
// (a): an address not on the host is refused before anything changes).
// It runs ip -o addr show and changes nothing. ip missing is
// host.ErrNotFound. An IPv6 address still tentative, or one whose
// duplicate check failed, cannot be bound yet and is left out.
//
// The lines are read in iproute2's layout (ipaddress.c, print_addrinfo:
// "<index>: <name>    inet 192.0.2.10/24 brd ... scope global <label>\"),
// and Alpine's busybox ip is written to print the same with -o. Neither
// was captured from a host: not verified on Debian, Ubuntu, Rocky Linux
// or Alpine. A line it cannot read is in bad, for the caller to refuse on.
func ReadAddrs(ctx context.Context, sys host.System) (addrs []netip.Addr, bad []string, err error) {
	res, err := sys.Run(ctx, addrArgv[0], addrArgv[1:]...)
	if err != nil {
		return nil, nil, fmt.Errorf("reload: %s: %w", host.FormatArgv(addrArgv), err)
	}
	addrs, bad = ParseAddrs(res.Stdout)
	return addrs, bad, nil
}

// ParseAddrs reads ip -o addr show's lines: after the index and the
// interface's name, "inet" or "inet6", then the address with its prefix
// length ("192.0.2.10/24"; a point-to-point address is "192.0.2.10 peer
// 192.0.2.1/32", the local one first). A line with neither word (a
// link-layer line, where ip prints one) is skipped; one whose address it
// cannot read is in bad. An address flagged tentative or dadfailed is
// left out. A link-local IPv6 address loses its zone, which ip does not
// print.
func ParseAddrs(out []byte) (addrs []netip.Addr, bad []string) {
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(strings.ReplaceAll(line, "\\", " "))
		i := slices.IndexFunc(f, func(w string) bool { return w == "inet" || w == "inet6" })
		if i < 0 {
			continue
		}
		if i+1 >= len(f) {
			bad = append(bad, strings.TrimSpace(line))
			continue
		}
		text, _, _ := strings.Cut(f[i+1], "/")
		a, err := netip.ParseAddr(text)
		if err != nil || a.Is4() != (f[i] == "inet") {
			bad = append(bad, strings.TrimSpace(line))
			continue
		}
		if slices.Contains(f[i+2:], "tentative") || slices.Contains(f[i+2:], "dadfailed") {
			continue
		}
		if a = a.WithZone(""); !slices.Contains(addrs, a) {
			addrs = append(addrs, a)
		}
	}
	return addrs, bad
}
