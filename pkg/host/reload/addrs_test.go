package reload_test

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"slices"
	"testing"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/reload"
	"github.com/abbott/hardn/pkg/host/sshd"
)

// ipAddrs is ip -o addr show as iproute2 writes it (ipaddress.c), not
// captured from a host.
const ipAddrs = `1: lo    inet 127.0.0.1/8 scope host lo\       valid_lft forever preferred_lft forever
1: lo    inet6 ::1/128 scope host noprefixroute \       valid_lft forever preferred_lft forever
2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global dynamic eth0\       valid_lft 86389sec preferred_lft 86389sec
2: eth0    inet 192.0.2.11/24 scope global secondary eth0:1\       valid_lft forever preferred_lft forever
2: eth0    inet6 2001:db8::10/64 scope global \       valid_lft forever preferred_lft forever
2: eth0    inet6 2001:db8::99/64 scope global tentative \       valid_lft forever preferred_lft forever
2: eth0    inet6 2001:db8::98/64 scope global dadfailed tentative \       valid_lft forever preferred_lft forever
2: eth0    inet6 fe80::5054:ff:fe12:3456/64 scope link \       valid_lft forever preferred_lft forever
3: wg0    inet 10.8.0.2 peer 10.8.0.1/32 scope global wg0\       valid_lft forever preferred_lft forever
`

func TestParseAddrs(t *testing.T) {
	want := []string{"127.0.0.1", "::1", "192.0.2.10", "192.0.2.11", "2001:db8::10", "fe80::5054:ff:fe12:3456", "10.8.0.2"}
	addrs, bad := reload.ParseAddrs([]byte(ipAddrs))
	var got []string
	for _, a := range addrs {
		got = append(got, a.String())
	}
	if !slices.Equal(got, want) || len(bad) != 0 {
		t.Errorf("addrs %q, bad %q; want %q", got, bad, want)
	}
	// busybox's layout, as its ipaddress.c writes it: the same words, one
	// space apart.
	addrs, bad = reload.ParseAddrs([]byte("2: eth0 inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\\ valid_lft forever preferred_lft forever\n" +
		"2: eth0 inet 192.0.2.10/24 scope global eth0\n"))
	if !slices.Equal(addrs, []netip.Addr{netip.MustParseAddr("192.0.2.10")}) || len(bad) != 0 {
		t.Errorf("busybox: %v, bad %q", addrs, bad)
	}
	for _, line := range []string{"2: eth0    inet", "2: eth0    inet x/24 scope global", "2: eth0    inet 2001:db8::1/64 scope global", "2: eth0    inet6 192.0.2.10/24 scope global"} {
		if addrs, bad := reload.ParseAddrs([]byte(line + "\n")); len(addrs) != 0 || len(bad) != 1 {
			t.Errorf("%q: addrs %v, bad %q", line, addrs, bad)
		}
	}
	if addrs, bad := reload.ParseAddrs([]byte("2: eth0: <UP> mtu 1500\\    link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff\n\n")); len(addrs) != 0 || len(bad) != 0 {
		t.Errorf("a link line: %v, %q", addrs, bad)
	}
}

func TestReadAddrs(t *testing.T) {
	h := hostfake.New(host.Options{})
	h.Respond(hostfake.Response{Stdout: ipAddrs}, "ip", "-o", "addr", "show")
	addrs, bad, err := reload.ReadAddrs(context.Background(), h)
	if err != nil || len(bad) != 0 || len(addrs) != 7 {
		t.Errorf("%v, %q, %v", addrs, bad, err)
	}
	h = hostfake.New(host.Options{})
	h.Respond(hostfake.Response{Err: host.ErrNotFound}, "ip", "-o", "addr", "show")
	if _, _, err := reload.ReadAddrs(context.Background(), h); !errors.Is(err, host.ErrNotFound) {
		t.Errorf("ip missing: %v", err)
	}
}

// TestDropAddresses: the one exception to the hold (reload.md §2.5,
// 2026-11-30): a ListenAddress change that says so may drop listeners
// unconfirmed, on the ports it had; every other change keeps the hold.
func TestDropAddresses(t *testing.T) {
	one := []sshd.Listener{l("192.0.2.10", 22)}
	addr := func(before, after []sshd.Listener, kws ...string) reload.Change {
		return reload.Change{Keywords: append([]string{"ListenAddress"}, kws...), Before: known(before), After: after, DropAddresses: true}
	}
	for _, tc := range []struct {
		name              string
		ssh               detect.SSH
		c                 reload.Change
		steps             []string
		hold, drops, adds []sshd.Listener
	}{
		{"debian, narrowed to one address", debian, addr(at22, one), []string{reloadService}, nil, at22, nil},
		{"debian, IPv4 only", debian, addr(at22, at22[:1]), []string{reloadService}, at22[:1], at22[1:], nil},
		{"alpine, another address", alpine, addr(one, []sshd.Listener{l("192.0.2.11", 22)}), []string{reloadOpenRC}, nil, one, []sshd.Listener{l("192.0.2.11", 22)}},
		{"ubuntu, narrowed: the socket restarts", ubuntu2604, addr(at22, one), []string{daemonReload, checkSocket, restartSocket}, nil, at22, nil},
		{"widened: nothing dropped, the hold as ever", debian, addr(one, at22), []string{reloadService}, one, nil, at22},
		{"with settings that move no listener", debian, addr(at22, one, "PermitRootLogin", "AllowUsers"), []string{reloadService}, nil, at22, nil},
		{"two ports, each kept", debian, addr(both, []sshd.Listener{l("192.0.2.10", 22), l("192.0.2.10", 2020)}), []string{reloadService}, nil, both, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := reload.PlanFor(reload.Input{SSH: tc.ssh, Change: tc.c, DropIns: none})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(steps(p), tc.steps) || !slices.Equal(p.Verify, tc.c.After) || !slices.Equal(p.Hold, tc.hold) ||
				!slices.Equal(p.Drops, tc.drops) || !slices.Equal(p.Adds, tc.adds) || !p.Listen {
				t.Errorf("steps %q, verify %v, hold %v, drops %v, adds %v", steps(p), p.Verify, p.Hold, p.Drops, p.Adds)
			}
		})
	}
	for _, tc := range []struct {
		name string
		c    reload.Change
		want error
	}{
		{"not said: the hold", reload.Change{Keywords: []string{"ListenAddress"}, Before: known(at22), After: one}, reload.ErrDropsListener},
		{"with Port", addr(at22, one, "Port"), reload.ErrNotAddresses},
		{"with AddressFamily", addr(at22, at22[:1], "addressfamily"), reload.ErrNotAddresses},
		{"a port moved", addr(at22, []sshd.Listener{l("192.0.2.10", 2020)}), reload.ErrNotAddresses},
		{"a port added", addr(at22, []sshd.Listener{l("192.0.2.10", 22), l("192.0.2.10", 2020)}), reload.ErrNotAddresses},
		{"a port dropped", addr(both, one), reload.ErrNotAddresses},
		{"Port alone", reload.Change{Keywords: []string{"Port"}, Before: known(at22), After: at2020, DropAddresses: true}, reload.ErrNotAddresses},
		{"confirmed", reload.Change{Keywords: []string{"ListenAddress"}, Before: known(at22), After: one, DropAddresses: true, Confirmed: true}, fs.ErrInvalid},
		{"a rollback", reload.Change{Keywords: []string{"ListenAddress"}, After: one, DropAddresses: true, Rollback: true}, fs.ErrInvalid},
		{"a binary", reload.Change{DropAddresses: true, Binary: true}, fs.ErrInvalid},
		{"listeners not known", reload.Change{Keywords: []string{"ListenAddress"}, Before: sshd.Listeners{All: at22}, After: one, DropAddresses: true}, reload.ErrListenersUnknown},
	} {
		t.Run("refused: "+tc.name, func(t *testing.T) {
			p, err := reload.PlanFor(reload.Input{SSH: debian, Change: tc.c})
			if !errors.Is(err, tc.want) || p.Steps != nil || p.Verify != nil || p.Drops != nil {
				t.Errorf("%+v, %v; want %v", p, err, tc.want)
			}
		})
	}
}

// TestExecuteDropsOwnListener: the socket of a listener the change drops
// is sshd's own, so the address it adds on that port is not taken for
// another program's, and the rollback's plan, the old listeners, verifies
// them bound again.
func TestExecuteDropsOwnListener(t *testing.T) {
	h := hostfake.New(host.Options{})
	respond(h, hostfake.Response{Stdout: "LISTEN 0 128 192.0.2.10:22 0.0.0.0:*\n"}, ssArgv...)
	respond(h, hostfake.Response{Stdout: "LISTEN 0 128 [::]:22 [::]:*\n"}, ssArgv...)
	respond(h, active, isActive("ssh.service")...)
	respond(h, ok, "systemctl", "reload", "ssh.service")
	in := reload.Input{SSH: debian, Change: reload.Change{Keywords: []string{"ListenAddress"}, DropAddresses: true,
		Before: known([]sshd.Listener{l("192.0.2.10", 22)}), After: []sshd.Listener{l("::", 22)}}}
	if rep, err := reload.Execute(context.Background(), h, plan(t, in), reload.Options{}); err != nil || !rep.Verified {
		t.Fatalf("Execute = %+v, %v", rep, err)
	}
	// Another program on the port is still refused.
	h = hostfake.New(host.Options{})
	respond(h, hostfake.Response{Stdout: "LISTEN 0 128 192.0.2.10:22 0.0.0.0:*\nLISTEN 0 128 192.0.2.11:22 0.0.0.0:*\n"}, ssArgv...)
	in.Change.After = []sshd.Listener{l("192.0.2.11", 22)}
	if _, err := reload.Execute(context.Background(), h, plan(t, in), reload.Options{}); !errors.Is(err, reload.ErrInUse) {
		t.Errorf("192.0.2.11:22 bound by another program: %v", err)
	}
	// The narrowed address not bound after the reload: not verified.
	h = hostfake.New(host.Options{})
	respond(h, active, isActive("ssh.service")...)
	respond(h, ok, "systemctl", "reload", "ssh.service")
	n := 0
	in.Change.Before, in.Change.After = known(at22), []sshd.Listener{l("192.0.2.10", 22)}
	respond(h, hostfake.Response{Stdout: "LISTEN 0 128 127.0.0.1:22 0.0.0.0:*\n"}, ssArgv...)
	if _, err := reload.Execute(context.Background(), h, plan(t, in), noWait(&n)); !errors.Is(err, reload.ErrNotBound) {
		t.Errorf("192.0.2.10:22 not bound: %v", err)
	}
}
