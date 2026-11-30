package steps

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"slices"
	"testing"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/revert"
	"github.com/abbott/hardn/pkg/host/sshd"
	"github.com/abbott/hardn/pkg/host/sshd/migrate"
)

// sshd's listen address in 00-hardn.conf
// (_internal/docs/engineering/engine/design-ssh-listen-address.md): bare ListenAddress lines in
// place of hardn's own, the check after the reload as a set, the words,
// and the guards of the one change that may drop a listener unconfirmed.

func addrs(ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func listenLines(ss ...string) []migrate.Directive {
	var out []migrate.Directive
	for _, s := range ss {
		out = append(out, migrate.Directive{Keyword: "ListenAddress", Args: []string{s}})
	}
	return out
}

func TestSetDirectivesListenAddress(t *testing.T) {
	const head = dropInHeader + setMarker + "\n"
	for _, tc := range []struct {
		name, old string
		set       []migrate.Directive
		want      string
	}{
		{"a new file", "", listenLines("192.0.2.10"), head + "ListenAddress 192.0.2.10\n"},
		{"IPv6, bare", head + "PermitRootLogin no\n", listenLines("192.0.2.10", "2001:db8::10"),
			head + "ListenAddress 192.0.2.10\nListenAddress 2001:db8::10\nPermitRootLogin no\n"},
		{"hardn's own lines replaced, every one", head + "ListenAddress 192.0.2.10\nPort 22\nlistenaddress 192.0.2.11\n", listenLines("0.0.0.0", "::"),
			head + "ListenAddress 0.0.0.0\nListenAddress ::\nPort 22\n"},
		{"a migrated line with its own port is replaced too: the reload refuses a moved port",
			"# Managed by hardn.\n# From hardn.conf:\nPort 2020\nListenAddress 0.0.0.0:2020\n", listenLines("192.0.2.10"),
			"# Managed by hardn.\n" + setMarker + "\nListenAddress 192.0.2.10\n# From hardn.conf:\nPort 2020\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var old []byte
			if tc.old != "" {
				old = []byte(tc.old)
			}
			got, err := setDirectives(old, tc.set)
			if err != nil || string(got) != tc.want {
				t.Fatalf("%v\n%s\nwant\n%s", err, got, tc.want)
			}
			if again, err := setDirectives(got, tc.set); err != nil || string(again) != tc.want {
				t.Errorf("a second edit changes it: %v\n%s", err, again)
			}
			if !saysAlready(got, tc.set) {
				t.Errorf("saysAlready is false for the file just written")
			}
		})
	}
}

// TestWantedListenAddress: after the reload sshd -T's listeners must be
// each address asked at each port in effect, as a set.
func TestWantedListenAddress(t *testing.T) {
	shows := func(known bool, ports []string, ls ...string) sshd.Effective {
		return sshd.Effective{Port: sshd.Set{Values: ports, Known: true}, Listeners: sshd.Listeners{SSHD: listeners(ls...), Known: known}}
	}
	p22 := []string{"22"}
	for _, tc := range []struct {
		name  string
		after sshd.Effective
		set   []migrate.Directive
		ok    bool
	}{
		{"the address", shows(true, p22, "192.0.2.10:22"), listenLines("192.0.2.10"), true},
		{"two, in another order", shows(true, p22, "[2001:db8::10]:22", "192.0.2.10:22"), listenLines("192.0.2.10", "2001:db8::10"), true},
		{"all", shows(true, p22, "[::]:22", "0.0.0.0:22"), listenLines("0.0.0.0", "::"), true},
		{"each port in effect", shows(true, []string{"22", "2020"}, "192.0.2.10:22", "192.0.2.10:2020"), listenLines("192.0.2.10"), true},
		{"with another setting", shows(true, p22, "192.0.2.10:22"), append(listenLines("192.0.2.10"), migrate.Directive{Keyword: "Port", Args: []string{"22"}}), true},
		{"an address more: another file's line", shows(true, p22, "192.0.2.10:22", "198.51.100.7:22"), listenLines("192.0.2.10"), false},
		{"an address less", shows(true, p22, "192.0.2.10:22"), listenLines("192.0.2.10", "2001:db8::10"), false},
		{"still all", shows(true, p22, "0.0.0.0:22", "[::]:22"), listenLines("192.0.2.10"), false},
		{"IPv4 only asked, IPv6 still there", shows(true, p22, "0.0.0.0:22", "[::]:22"), listenLines("0.0.0.0"), false},
		{"a port missing", shows(true, []string{"22", "2020"}, "192.0.2.10:22"), listenLines("192.0.2.10"), false},
		{"another port: a line with its own", shows(true, p22, "192.0.2.10:2020"), listenLines("192.0.2.10"), false},
		{"not known is not a pass", shows(false, p22, "192.0.2.10:22"), listenLines("192.0.2.10"), false},
		{"no port read", shows(true, nil, "192.0.2.10:22"), listenLines("192.0.2.10"), false},
		{"a line hardn does not write", shows(true, p22, "192.0.2.10:22"), listenLines("192.0.2.10:22"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := wanted(tc.after, tc.set, nil, nil)
			if (err == nil) != tc.ok || err != nil && !errors.Is(err, ErrNotInEffect) {
				t.Errorf("wanted: %v, want ok %v", err, tc.ok)
			}
		})
	}
	rd := shows(true, p22, "192.0.2.10:22")
	rd.Listeners.SSHD[0].RDomain = "mgmt"
	if err := wanted(rd, listenLines("192.0.2.10"), nil, nil); !errors.Is(err, ErrNotInEffect) {
		t.Errorf("a routing domain: %v", err)
	}
}

func TestListenWords(t *testing.T) {
	for _, tc := range []struct {
		addrs               []netip.Addr
		words, title, check string
		notice              bool
	}{
		{addrs("192.0.2.10"), "192.0.2.10 alone", "Listen on 192.0.2.10 alone", "sshd listens on 192.0.2.10 alone", true},
		{addrs("0.0.0.0", "::"), "all addresses", "Listen on all addresses", "sshd listens on all addresses", false},
		{addrs("::", "0.0.0.0"), "all addresses", "Listen on all addresses", "sshd listens on all addresses", false},
		{addrs("0.0.0.0"), "0.0.0.0 alone", "Listen on 0.0.0.0 alone", "sshd listens on 0.0.0.0 alone", false},
		{addrs("192.0.2.10", "2001:db8::10"), "192.0.2.10, 2001:db8::10", "Listen on 192.0.2.10, 2001:db8::10", "sshd listens on 192.0.2.10, 2001:db8::10", true},
		{addrs("0.0.0.0", "2001:db8::10"), "0.0.0.0, 2001:db8::10", "Listen on 0.0.0.0, 2001:db8::10", "sshd listens on 0.0.0.0, 2001:db8::10", true},
		{addrs("2001:db8:1234:5678:9abc:def0:1234:5678", "2001:db8:1234:5678:9abc:def0:1234:5679"),
			"2001:db8:1234:5678:9abc:def0:1234:5678, 2001:db8:1234:5678:9abc:def0:1234:5679", "Listen on 2 addresses", "", true},
	} {
		var set []migrate.Directive
		for _, a := range tc.addrs {
			set = append(set, migrate.Directive{Keyword: "ListenAddress", Args: []string{a.String()}})
		}
		check := engine.FitTitle(checkTitle(set, nil), "")
		if w, ti := ListenWords(tc.addrs), listenTitle(tc.addrs, 0); w != tc.words || ti != tc.title || check != tc.check || (ListenNotice(tc.addrs) != "") != tc.notice {
			t.Errorf("%v: words %q, title %q, check %q, notice %q", tc.addrs, w, ti, check, ListenNotice(tc.addrs))
		}
	}
	if got := listenTitle(addrs("192.0.2.10"), 2); got != "Listen on 192.0.2.10 alone and 2 more" {
		t.Errorf("with two more settings: %q", got)
	}
	if got := ListenNotice(addrs("192.0.2.10")); got != "If this address comes up late at boot, sshd may not start." {
		t.Errorf("the notice: %q", got)
	}
	if ListenWords(nil) != "" || ListenAll(addrs("0.0.0.0")) || ListenAll(addrs("0.0.0.0", "::", "192.0.2.10")) {
		t.Errorf("none: %q; all: %v, %v", ListenWords(nil), ListenAll(addrs("0.0.0.0")), ListenAll(addrs("0.0.0.0", "::", "192.0.2.10")))
	}
}

func TestListenSession(t *testing.T) {
	remote := func(server string) revert.Session {
		return revert.Session{Remote: true, Conn: "198.51.100.7 51234 " + server + " 22", SSHD: revert.ProcStart{PID: 4242, Start: 99}}
	}
	for _, tc := range []struct {
		name  string
		sess  revert.Session
		addrs []netip.Addr
		at    string // the address refused; "" for none, "?" for not read
	}{
		{"a console", revert.Session{}, addrs("192.0.2.10"), ""},
		{"its own address", remote("192.0.2.10"), addrs("192.0.2.10"), ""},
		{"among several", remote("192.0.2.10"), addrs("2001:db8::10", "192.0.2.10"), ""},
		{"0.0.0.0 covers IPv4", remote("192.0.2.10"), addrs("0.0.0.0"), ""},
		{":: covers IPv6", remote("2001:db8::10"), addrs("::"), ""},
		{"an IPv4 session as sshd on :: shows it", remote("::ffff:192.0.2.10"), addrs("192.0.2.10"), ""},
		{"another address", remote("192.0.2.10"), addrs("192.0.2.11"), "192.0.2.10"},
		{":: does not cover IPv4", remote("192.0.2.10"), addrs("::"), "192.0.2.10"},
		{"0.0.0.0 does not cover IPv6: a v0.3.x file from an IPv6 session", remote("2001:db8::10"), addrs("0.0.0.0"), "2001:db8::10"},
		{"remote, not read", revert.Session{Remote: true}, addrs("0.0.0.0", "::"), "?"},
		{"remote, garbled", revert.Session{Remote: true, Conn: "tmux", SSHD: revert.ProcStart{PID: 4242, Start: 99}}, addrs("192.0.2.10"), "?"},
		// A tmux pane opened over 192.0.2.10 and reattached over another
		// address still says 192.0.2.10: no sshd ancestor, so not read.
		{"under tmux, an SSH_CONNECTION with no sshd ancestor", revert.Session{Remote: true, Conn: "198.51.100.7 51234 192.0.2.10 22"}, addrs("192.0.2.10"), "?"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ListenSession(tc.sess, tc.addrs)
			var sa *SessionAddr
			switch {
			case tc.at == "" && err != nil:
				t.Errorf("refused: %v", err)
			case tc.at == "?" && (!errors.Is(err, ErrListenSession) || !errors.As(err, &sa) || sa.Addr.IsValid()):
				t.Errorf("%v; want ErrListenSession, no address", err)
			case tc.at != "" && tc.at != "?" && (!errors.Is(err, ErrListenSession) || !errors.As(err, &sa) || sa.Addr != netip.MustParseAddr(tc.at)):
				t.Errorf("%v; want ErrListenSession at %s", err, tc.at)
			}
		})
	}
}

func TestListenOnHost(t *testing.T) {
	const ip = "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n" +
		"2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\\       valid_lft forever preferred_lft forever\n" +
		"2: eth0    inet6 2001:db8::10/64 scope global \\       valid_lft forever preferred_lft forever\n"
	on := func(r hostfake.Response) *hostfake.System {
		h := hostfake.New(host.Options{})
		h.Respond(r, "ip", "-o", "addr", "show")
		return h
	}
	ctx := context.Background()
	for _, tc := range []struct {
		name    string
		sys     *hostfake.System
		addrs   []netip.Addr
		missing []netip.Addr
		refused bool
	}{
		{"on the host", on(hostfake.Response{Stdout: ip}), addrs("192.0.2.10", "2001:db8::10"), nil, false},
		{"with all of a family", on(hostfake.Response{Stdout: ip}), addrs("0.0.0.0", "2001:db8::10"), nil, false},
		{"not on the host", on(hostfake.Response{Stdout: ip}), addrs("192.0.2.10", "198.51.100.7", "2001:db8::11"), addrs("198.51.100.7", "2001:db8::11"), true},
		{"ip missing", on(hostfake.Response{Err: host.ErrNotFound}), addrs("192.0.2.10"), nil, true},
		{"ip failing", on(hostfake.Response{ExitCode: 1}), addrs("192.0.2.10"), nil, true},
		{"a line not read", on(hostfake.Response{Stdout: ip + "3: wg0    inet garbled\n"}), addrs("192.0.2.10"), nil, true},
		{"no address at all", on(hostfake.Response{}), addrs("192.0.2.10"), addrs("192.0.2.10"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ListenOnHost(ctx, tc.sys, tc.addrs)
			var nh *NotOnHost
			if (err != nil) != tc.refused || err != nil && (!errors.Is(err, ErrListenNotOnHost) || !errors.As(err, &nh) || !slices.Equal(nh.Missing, tc.missing)) {
				t.Errorf("%v; want refused %v, missing %v", err, tc.refused, tc.missing)
			}
		})
	}
	// 0.0.0.0 and :: need no address of the host's: nothing is read.
	h := hostfake.New(host.Options{})
	if err := ListenOnHost(ctx, h, addrs("0.0.0.0", "::")); err != nil || len(h.Runs()) != 0 {
		t.Errorf("all addresses: %v, ran %v", err, h.Runs())
	}
}

// TestCheckListen: what PlanSSH refuses of an SSH's Listen before it reads
// anything.
func TestCheckListen(t *testing.T) {
	zone := netip.MustParseAddr("fe80::1%eth0")
	for name, s := range map[string]SSH{
		"with a port change":       {Listen: addrs("192.0.2.10"), Port: 2020},
		"with Widens":              {Listen: addrs("192.0.2.10"), Widens: true},
		"twice":                    {Listen: addrs("192.0.2.10", "192.0.2.10")},
		"beside 0.0.0.0":           {Listen: addrs("0.0.0.0", "192.0.2.10")},
		"before ::":                {Listen: addrs("2001:db8::10", "::")},
		"a zone":                   {Listen: []netip.Addr{zone}},
		"no address":               {Listen: []netip.Addr{{}}},
		"IPv4 as IPv6":             {Listen: addrs("::ffff:192.0.2.10")},
		"ListenAddress in Set":     {Set: listenLines("192.0.2.10")},
		"ListenAddress in Unset":   {Unset: []string{"listenaddress"}},
		"in Set beside Listen too": {Listen: addrs("192.0.2.10"), Set: listenLines("192.0.2.11")},
	} {
		if err := s.checkListen(); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
		if cs, err := PlanSSH(context.Background(), hostfake.New(host.Options{}), engine.Input{}, s); !errors.Is(err, fs.ErrInvalid) || cs != nil {
			t.Errorf("%s: PlanSSH %v, %v", name, cs, err)
		}
	}
	for name, s := range map[string]SSH{
		"none":                {},
		"one":                 {Listen: addrs("192.0.2.10")},
		"all":                 {Listen: addrs("0.0.0.0", "::")},
		"with other settings": {Listen: addrs("192.0.2.10"), Set: []migrate.Directive{{Keyword: "PermitRootLogin", Args: []string{"no"}}}},
	} {
		if err := s.checkListen(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
