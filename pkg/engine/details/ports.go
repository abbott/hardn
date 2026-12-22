package details

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strconv"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/reload"
	"github.com/abbott/hardn/pkg/host/service"
)

// SourceSS is ss, as Ports' Unread names it.
const SourceSS = "ss"

// Ports is the Listening Ports section (_internal/docs/engineering/engine/screen-ports.md): every
// listening socket, as ss lists it (reload.ReadListening: ss -Htlnp, then ss
// -Hulnp), in port order, TCP before UDP on one port, a port's sockets in
// ss's order. It is in the text report alone: hardn's JSON document does not
// carry it.
type Ports struct {
	// List are the sockets; a socket's Process is as ss printed it, the
	// host's word, "" where ss named none.
	List []reload.Socket
	// Services are List by what holds each socket (service.Read), in the
	// order of their first port, where hardn runs as root and so ss names
	// every program; nil as another user.
	Services []Listening
	// NoSS: ss is not installed. Nothing is listed, and Unread is empty.
	NoSS bool
	// Partial: ss printed lines that were not read, so List may lack
	// sockets.
	Partial bool
	// Root is whether hardn's effective uid is 0 (Users.Root): to another
	// user ss names that user's programs alone.
	Root detect.Tri
	// Unread is ss, where it ran and failed.
	Unread []Unread
}

// Listening is what one service, or one program no service is known for,
// listens on in one place.
type Listening struct {
	// Holder is the service or program; its Name is "" for a socket ss names
	// no program for, as one of the kernel's.
	service.Holder
	// Ports are the ports it has open there, in List's order.
	Ports []Port
	// All: on every address, of one IP version at least. Local: on loopback
	// alone. Else Addresses are the sockets' addresses as ss writes them,
	// without the interface of one that names a single address.
	All, Local bool
	Addresses  []string
}

// Port is a port and its protocol, "tcp" or "udp".
type Port struct {
	Number uint16
	Proto  string
}

func (p Port) String() string { return strconv.Itoa(int(p.Number)) + "/" + p.Proto }

// services are socks, in port order, by what holds each: held is
// service.Read's answer for them.
func services(socks []reload.Socket, held [][]service.Holder) []Listening {
	type open struct {
		service.Holder
		Port
		addrs []reload.Bound
	}
	var opens []*open
	for i, s := range socks {
		hs := held[i]
		if len(hs) == 0 {
			hs = []service.Holder{{}}
		}
		for _, h := range hs {
			port := Port{s.Port, s.Proto}
			j := slices.IndexFunc(opens, func(o *open) bool { return o.Holder == h && o.Port == port })
			if j < 0 {
				j, opens = len(opens), append(opens, &open{Holder: h, Port: port})
			}
			opens[j].addrs = append(opens[j].addrs, s.Bound)
		}
	}
	var out []Listening
	for _, o := range opens {
		l := place(o.addrs)
		l.Holder = o.Holder
		i := slices.IndexFunc(out, func(x Listening) bool {
			return l.Name != "" && x.Holder == l.Holder && x.All == l.All && x.Local == l.Local && slices.Equal(x.Addresses, l.Addresses)
		})
		if i < 0 {
			i, out = len(out), append(out, l)
		}
		out[i].Ports = append(out[i].Ports, o.Port)
	}
	return out
}

// place is where a port's sockets listen.
func place(addrs []reload.Bound) Listening {
	l := Listening{Local: true}
	for _, a := range addrs {
		l.All = l.All || a.Addr.IsUnspecified() && a.Device == ""
		l.Local = l.Local && (a.Addr.Unmap().IsLoopback() || a.Device == "lo")
		if !a.Addr.IsUnspecified() {
			a.Device = ""
		}
		if s := a.Address(); !slices.Contains(l.Addresses, s) {
			l.Addresses = append(l.Addresses, s)
		}
	}
	if l.All || l.Local {
		l.Addresses = nil
	}
	return l
}

// ReadPorts reads the listening sockets, and as root what holds each; root
// is whether hardn runs as root, in the host's init system. Read calls it,
// each run under its bound; the gallery's mocks do too.
func ReadPorts(ctx context.Context, sys host.System, in detect.Init, root detect.Tri) Ports {
	p := Ports{Root: root}
	socks, bad, err := reload.ReadListening(ctx, sys)
	switch {
	case errors.Is(err, host.ErrNotFound):
		p.NoSS = true
	case err != nil:
		p.Unread = []Unread{{Source: SourceSS, Err: err}}
	default:
		slices.SortStableFunc(socks, func(a, b reload.Socket) int {
			return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.Proto, b.Proto))
		})
		p.List, p.Partial = socks, len(bad) > 0
		if root == detect.Yes {
			p.Services = services(socks, service.Read(ctx, sys, in, socks))
		}
	}
	return p
}
