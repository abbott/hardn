package firewall

import (
	"context"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/docker"
	"github.com/abbott/hardn/pkg/host/reload"
	"github.com/abbott/hardn/pkg/host/ufw"
)

// The programs that hold Docker's published ports, as ss names them:
// docker-proxy, Docker's userland proxy, for docker run -p and a swarm
// service published in host mode; dockerd for a swarm service published
// through the ingress network, and for swarm's own ports (2377, 7946),
// which ufw does filter. Read on ubuntu26-vm, docker.io 29.1.3, 2026-12-10.
const (
	dockerProxy = "docker-proxy"
	dockerd     = "dockerd"
)

// readDocker reads the ports Docker forwards (docker.Read) for each family
// a socket of docker-proxy's or dockerd's is on: IPv4 for an IPv4 or
// dual-stack socket, IPv6 for an IPv6 one. nil, with no command run, where
// there is none.
func readDocker(ctx context.Context, sys host.System, socks []reload.Socket) *docker.Published {
	var fams [2]bool
	for _, s := range socks {
		if s.Process != dockerProxy && s.Process != dockerd || local(s) {
			continue
		}
		v6 := s.Addr.Unmap().Is6()
		fams[docker.IPv4] = fams[docker.IPv4] || !v6 || s.Dual
		fams[docker.IPv6] = fams[docker.IPv6] || v6
	}
	if !fams[docker.IPv4] && !fams[docker.IPv6] {
		return nil
	}
	p := docker.Read(ctx, sys, fams)
	return &p
}

// dockerReach is how a socket's need stands where Docker decides it: ok
// false where ufw's rules alone do, and ufwToo where they decide it beside
// Docker. Docker's tables read for the need's family:
//   - a port Docker forwards to the socket's address is Forwarded; Unknown
//     where DOCKER-USER holds rules hardn does not read; Some for a rule of
//     some sources or interfaces only, the others reaching the socket
//     through INPUT, where ufw decides too (ufwToo);
//   - docker-proxy's port where the table has no DOCKER chain is Unknown:
//     Docker's rules are where hardn doesn't read them (its nftables
//     backend);
//   - any other port reaches the socket through INPUT, as docker-proxy's
//     IPv6 socket does where Docker writes no IPv6 DNAT, and ufw decides.
//
// Not read: docker-proxy's port is Unknown, and any other is ufw's.
func dockerReach(pub *docker.Published, s reload.Socket, n ufw.Need) (v Reach, ok, ufwToo bool) {
	fam := docker.IPv4
	if n.Family == ufw.IPv6 {
		fam = docker.IPv6
	}
	if pub == nil || !pub.Read[fam] {
		return ReachUnknown, s.Process == dockerProxy, false
	}
	fw, forwarded := pub.Forwarded(fam, n.Proto, n.Port, n.Addr)
	switch {
	case !forwarded:
		return ReachUnknown, s.Process == dockerProxy && !pub.Chain[fam], false
	case pub.UserRules[fam]:
		return ReachUnknown, true, false
	case fw.Restricted:
		return ReachSome, true, true
	}
	return ReachForwarded, true, false
}
