package sshchange_test

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/sshchange"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/reload"
	"github.com/abbott/hardn/pkg/host/revert"
	"github.com/abbott/hardn/pkg/host/revert/plans"
	"github.com/abbott/hardn/pkg/host/sshd"
	"github.com/abbott/hardn/pkg/output"
	"github.com/abbott/hardn/pkg/screens/screenkit"
)

// sshd's listen address (_internal/docs/engineering/engine/design-ssh-listen-address.md §7):
// the refusals of decision 1 (a), each with its own code, per init system;
// the address read back from sshd -T, as a set; a migrated line with its
// own port; AddressFamily; and the rollback. The session came in through
// 192.0.2.20 (applyConn), one of the host's addresses (hostAddrs).

const (
	here  = "192.0.2.20" // the session's own
	other = "192.0.2.21" // another of the host's
	six   = "2001:db8::20"
)

func addrs(ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

// listen is the SSH screen's change to ss.
func listen(ss ...string) sshchange.Listen { return sshchange.Listen{To: addrs(ss...)} }

// narrow is Run All's.
func narrow(ss ...string) sshchange.Listen {
	return sshchange.Listen{To: addrs(ss...), OnlyNarrows: true}
}

// ubuntuVM is the Ubuntu 26.04 VM: ssh.socket from the generator.
func ubuntuVM(t *testing.T) *vm {
	v := newVM(t, ubuntu2604(), true, george, alice)
	v.socket = true
	v.f.AddFile(detect.SocketGenerator, []byte("ELF"), 0o755, 0, 0)
	v.boot()
	return v
}

// alpineVM is an Alpine host as far as the SSH changes read it: Debian
// 13's files and accounts, sshd OpenRC's, no ufw.
func alpineVM(t *testing.T) *vm {
	f := alpineFacts()
	f.Elevation = debian13().Elevation
	v := newVM(t, f, true, george, alice)
	v.openRC, v.noUFW = true, true
	v.f.AddFile(reload.BinarySSHD, []byte("ELF"), 0o755, 0, 0)
	v.f.AddFile("/etc/init.d/sshd", []byte("#!/sbin/openrc-run\n"), 0o755, 0, 0)
	_ = v.f.RemoveAll(context.Background(), detect.SystemdRunDir) // the rollback detects the init system again
	v.f.AddDir(detect.OpenRCRunDir, 0o755, 0, 0)
	v.f.AddDir(detect.OpenRCStarted, 0o755, 0, 0)
	v.f.AddSymlink(detect.OpenRCStarted+"/sshd", "/etc/init.d/sshd")
	return v
}

var listenHosts = []struct {
	name string
	host func(*testing.T) *vm
	unit string
}{{"ssh.service", debianVM, "systemctl reload ssh.service"}, {"ssh.socket", ubuntuVM, "systemctl restart ssh.socket"}, {"OpenRC", alpineVM, "rc-service sshd reload"}}

// TestListenRefusals: each refusal, before anything is written, in its
// words and with its code, on each init system.
func TestListenRefusals(t *testing.T) {
	site := sshd.DropInDir + "/10-site.conf"
	for _, tt := range []struct {
		name  string
		host  func(*vm) *vm
		c     sshchange.Listen
		code  string
		is    []error
		words string
	}{
		{"the session's own address is not in the list", func(v *vm) *vm { return v }, listen(other),
			"SSH_LISTEN_SESSION_ADDRESS", []error{steps.ErrListenSession},
			"You are logged in through 192.0.2.20, which is not in the list."},
		{"an IPv4 session, IPv6 only asked", func(v *vm) *vm { return v }, listen("::"),
			"SSH_LISTEN_SESSION_ADDRESS", []error{steps.ErrListenSession},
			"You are logged in through 192.0.2.20, which is not in the list."},
		{"a remote session whose address is not read", func(v *vm) *vm {
			v.session = revert.Session{Remote: true, Source: "an sshd ancestor"}
			return v
		}, listen(here), "SSH_LISTEN_SESSION_UNREAD", []error{sshchange.ErrListenSessionUnread, steps.ErrListenSession},
			"hardn can't tell which address you are logged in through. Run hardn from a console."},
		{"nobody logged in, as at a first boot", func(v *vm) *vm {
			v.session = revert.Session{Remote: true, Source: revert.SourceNoLogin}
			return v
		}, listen(here), "NO_LOGIN", []error{revert.ErrNoLogin}, "nobody is logged in to confirm it."},
		{"under tmux: an SSH_CONNECTION through the address asked, with no sshd ancestor", func(v *vm) *vm {
			v.session = revert.Session{Remote: true, Conn: applyConn, Source: "/proc/4990/environ"}
			return v
		}, listen(here), "SSH_LISTEN_SESSION_UNREAD", []error{sshchange.ErrListenSessionUnread, steps.ErrListenSession},
			"hardn can't tell which address you are logged in through. Run hardn from a console."},
		{"an address that is not on the host", func(v *vm) *vm { return v }, listen(here, "198.51.100.7"),
			"SSH_LISTEN_NOT_ON_HOST", []error{steps.ErrListenNotOnHost}, "198.51.100.7 is not an address of this host."},
		{"two that are not", func(v *vm) *vm { return v.console() }, listen("198.51.100.7", "2001:db8::99"),
			"SSH_LISTEN_NOT_ON_HOST", []error{steps.ErrListenNotOnHost}, "198.51.100.7, 2001:db8::99 are not addresses of this host."},
		{"ip is not installed", func(v *vm) *vm { v.noIP = true; return v }, listen(here),
			"SSH_LISTEN_ADDRESSES_UNREAD", []error{sshchange.ErrListenAddrsUnread, steps.ErrListenNotOnHost},
			"hardn can't read this host's addresses (ip -o addr show). The listen address can't change until it can."},
		{"a line of ip's not read", func(v *vm) *vm { v.addrs = hostAddrs + "3: wg0    inet garbled\n"; return v }, listen(here),
			"SSH_LISTEN_ADDRESSES_UNREAD", []error{sshchange.ErrListenAddrsUnread},
			"hardn can't read this host's addresses (ip -o addr show). The listen address can't change until it can."},
		{"sshd_config sets ListenAddress too", func(v *vm) *vm {
			return v.file(sshd.MainConfig, debianMain+"ListenAddress 192.0.2.20\nListenAddress 192.0.2.21\n")
		}, listen(here), "SSH_LISTEN_SET_ELSEWHERE", []error{sshchange.ErrListenElsewhere},
			"/etc/ssh/sshd_config:6 sets ListenAddress too: remove that line first."},
		{"another drop-in sets it", func(v *vm) *vm { return v.file(site, "# site\nListenAddress 0.0.0.0\n") }, listen(here),
			"SSH_LISTEN_SET_ELSEWHERE", []error{sshchange.ErrListenElsewhere},
			"/etc/ssh/sshd_config.d/10-site.conf:2 sets ListenAddress too: remove that line first."},
		{"hardn's own line with a port, the Port lines another", func(v *vm) *vm {
			return v.file(sshd.HardnDropIn, hardnHead+"ListenAddress 0.0.0.0:22\nPort 2020\n")
		}, listen(here), "SSH_LISTEN_OWN_PORT", []error{sshchange.ErrListenOwnPort},
			"/etc/ssh/sshd_config.d/00-hardn.conf:3 sets ListenAddress with a port of its own, so replacing it would change the ports sshd listens on: remove that line first."},
		{"an IPv6 address under AddressFamily inet", func(v *vm) *vm { return v.file(site, "AddressFamily inet\n") }, listen(here, six),
			"SSH_LISTEN_ADDRESS_FAMILY", []error{sshchange.ErrListenFamily},
			"2001:db8::20 is an IPv6 address, and sshd is set to IPv4 alone (AddressFamily inet)."},
		{"an IPv4 address under AddressFamily inet6", func(v *vm) *vm { return v.file(site, "AddressFamily inet6\n").console() }, listen(here, six),
			"SSH_LISTEN_ADDRESS_FAMILY", []error{sshchange.ErrListenFamily},
			"192.0.2.20 is an IPv4 address, and sshd is set to IPv6 alone (AddressFamily inet6)."},
	} {
		for _, h := range listenHosts {
			t.Run(tt.name+", "+h.name, func(t *testing.T) {
				v := tt.host(h.host(t))
				before := snapshot(v)
				_, p := planOn(t, v, tt.c)
				rf := refusalOf(t, p)
				if words := screenkit.RefusalWords(rf); words != tt.words {
					t.Errorf("words %q\nwant  %q", words, tt.words)
				}
				if rf.Code != tt.code || output.CodeOf(p.Items[0].Err) != tt.code {
					t.Errorf("code %s, registry's %s, want %s", rf.Code, output.CodeOf(p.Items[0].Err), tt.code)
				}
				for _, is := range tt.is {
					if !errors.Is(rf, is) {
						t.Errorf("%v: not %v", rf, is)
					}
				}
				if after := snapshot(v); !sameFiles(before, after) {
					t.Errorf("a refusal wrote: %v", after)
				}
				for _, c := range v.f.Calls() {
					if c.Op == "run" && (strings.Join(c.Argv, " ") == h.unit || c.Argv[0] == "ufw" && c.Argv[1] != "status") {
						t.Errorf("ran %v before refusing", c.Argv)
					}
				}
			})
		}
	}
}

func sameFiles(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// TestListenUnknown: sshd's addresses not established refuse, with the
// listeners' own code before the reload's.
func TestListenUnknown(t *testing.T) {
	v := debianVM(t)
	r := read(t, v, nil)
	r.Effective.Listeners.Known = false
	err := r.ListenRefusal()
	var rf *steps.Refusal
	if !errors.As(err, &rf) || rf.Code != "SSH_LISTENERS_UNKNOWN" || output.CodeOf(err) != "SSH_LISTENERS_UNKNOWN" ||
		!errors.Is(err, sshchange.ErrListenUnknown) || !errors.Is(err, reload.ErrListenersUnknown) ||
		screenkit.RefusalWords(err) != "hardn can't tell which addresses sshd listens on. The listen address can't change until it can." {
		t.Errorf("%v (%q)", err, screenkit.RefusalWords(err))
	}
	if _, err := r.ListenNext(context.Background(), v.sys(), listen(here)); !errors.Is(err, sshchange.ErrListenUnknown) {
		t.Errorf("ListenNext: %v", err)
	}
	if err := read(t, debianVM(t), nil).ListenRefusal(); err != nil {
		t.Errorf("a stock host: %v", err)
	}
	// The files read, should sshd's own reading ever pass them: another
	// Include, and an address no line read gives.
	r = read(t, debianVM(t), nil)
	r.Found.Main = append(r.Found.Main, "Include /etc/ssh/extra/*.conf\n"...)
	err = r.ListenRefusal()
	if got, want := screenkit.RefusalWords(err), `sshd_config has "Include /etc/ssh/extra/*.conf", a file hardn doesn't read. The listen address can't change until that line is gone.`; got != want ||
		!errors.Is(err, sshchange.ErrNotRead) {
		t.Errorf("another Include: %q, %v", got, err)
	}
	r = read(t, debianVM(t), nil)
	r.Effective.Listeners.SSHD = []sshd.Listener{{Addr: netip.MustParseAddr(here), Port: 22}}
	err = r.ListenRefusal()
	if got, want := screenkit.RefusalWords(err), "sshd -T shows ListenAddress 192.0.2.20, which hardn can't find in sshd's files. The listen address can't change until it can."; got != want ||
		!errors.Is(err, sshchange.ErrNotRead) {
		t.Errorf("an address no line gives: %q, %v", got, err)
	}
	// A line in a Match block, were sshd to take one.
	r = read(t, debianVM(t), nil)
	r.Found.Main = append(r.Found.Main, "Match User george\n  ListenAddress 192.0.2.20\n"...)
	if got, want := screenkit.RefusalWords(r.ListenRefusal()), "/etc/ssh/sshd_config:7 sets ListenAddress in a Match block: remove that line first."; got != want {
		t.Errorf("in a Match block: %q", got)
	}
}

// TestListenProxmox: on Proxmox VE the address is never changed (decision
// 4 (a)): the SSH screen's change is refused, before its field too; Run
// All's is left as it is, nothing planned and nothing refused.
func TestListenProxmox(t *testing.T) {
	const words = "The listen address is not changed on Proxmox VE: the cluster's nodes reach each other over SSH."
	v := pveVM(t)
	_, p := planOn(t, v, listen(here))
	rf := refusalOf(t, p)
	if rf.Code != "SSH_PVE_LISTEN_KEPT" || output.CodeOf(p.Items[0].Err) != "SSH_PVE_LISTEN_KEPT" || !errors.Is(rf, steps.ErrListenProxmox) || screenkit.RefusalWords(rf) != words {
		t.Errorf("the screen's: %s, %q", rf.Code, screenkit.RefusalWords(rf))
	}
	r := read(t, v, nil)
	if err := r.ListenRefusal(); !errors.Is(err, steps.ErrListenProxmox) {
		t.Errorf("before the field: %v", err)
	}
	u, err := r.ListenNext(context.Background(), v.sys(), narrow(here))
	if err != nil || !u.Left || !u.Same() || sshchange.ListenWords(u.Now) != "all addresses" {
		t.Errorf("Run All's: %+v, %v", u, err)
	}
	if _, p := planOn(t, pveVM(t), narrow(here)); p.Err() != nil || !p.Empty() {
		t.Errorf("Run All's plan: %v, %d changes", p.Err(), len(p.Changes))
	}
	// The planner holds the guard too.
	if _, err := steps.PlanSSH(context.Background(), v.sys(), engine.Input{Facts: v.facts, Session: v.session, RunDir: "/run/hardn/x"},
		steps.SSH{Prefix: "ssh.listen", Listen: addrs(here)}); !errors.Is(err, steps.ErrListenProxmox) {
		t.Errorf("steps.PlanSSH on Proxmox VE: %v", err)
	}
}

// TestListenNext: what a change would do, as Run All's row and the SSH
// screen read it, with nothing planned.
func TestListenNext(t *testing.T) {
	own := func(lines ...string) func(*testing.T) *vm {
		return func(t *testing.T) *vm {
			return debianVM(t).file(sshd.HardnDropIn, hardnHead+"ListenAddress "+strings.Join(lines, "\nListenAddress ")+"\n")
		}
	}
	for _, tt := range []struct {
		name        string
		host        func(*testing.T) *vm
		c           sshchange.Listen
		now         string
		drops, adds []netip.Addr
		same, left  bool
	}{
		{"all, narrowed to one", debianVM, narrow(here), "all addresses", addrs("::", "0.0.0.0"), nil, false, false},
		{"all, IPv4 only asked: a v0.3.x file's 0.0.0.0", debianVM, narrow("0.0.0.0"), "all addresses", addrs("::"), nil, false, false},
		{"already the list", own(here), narrow(here), "192.0.2.20 alone", nil, nil, true, false},
		{"already the list, in another order", own(six, here), narrow(here, six), "2001:db8::20, 192.0.2.20", nil, nil, true, false},
		{"all asked, all already, with no line", debianVM, listen("0.0.0.0", "::"), "all addresses", nil, nil, true, false},
		{"fewer than the list: Run All leaves it", own(here), narrow(here, other), "192.0.2.20 alone", nil, addrs(other), true, true},
		{"one, all asked: Run All leaves it", own(here), narrow("0.0.0.0", "::"), "192.0.2.20 alone", nil, addrs("0.0.0.0", "::"), true, true},
		{"one, IPv4 asked: Run All leaves it", own(here), narrow("0.0.0.0"), "192.0.2.20 alone", nil, addrs("0.0.0.0"), true, true},
		{"fewer than the list: the screen widens", own(here), listen(here, other), "192.0.2.20 alone", nil, addrs(other), false, false},
		{"one, all asked: the screen widens", own(here), listen("0.0.0.0", "::"), "192.0.2.20 alone", nil, addrs("0.0.0.0", "::"), false, false},
		{"one outside the list, one of it missing: Run All leaves it", own(here, other), narrow(here, six), "192.0.2.20, 192.0.2.21", addrs(other), addrs(six), true, true},
		{"two, a v0.3.x file's 0.0.0.0: Run All leaves it", own(here, six), narrow("0.0.0.0"), "192.0.2.20, 2001:db8::20", addrs(six), addrs("0.0.0.0"), true, true},
		{"another address asked: Run All leaves it", own(other), narrow(here), "192.0.2.21 alone", addrs(other), addrs(here), true, true},
		{"one outside the list, one of it missing: the screen writes the list", own(here, other), listen(here, six), "192.0.2.20, 192.0.2.21", addrs(other), addrs(six), false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := tt.host(t)
			u, err := read(t, v, nil).ListenNext(context.Background(), v.sys(), tt.c)
			if err != nil {
				t.Fatal(err)
			}
			if sshchange.ListenWords(u.Now) != tt.now || !slices.Equal(u.Drops, tt.drops) || !slices.Equal(u.Adds, tt.adds) || u.Same() != tt.same || u.Left != tt.left {
				t.Errorf("now %q, drops %v, adds %v, same %v, left %v", sshchange.ListenWords(u.Now), u.Drops, u.Adds, u.Same(), u.Left)
			}
			_, p := planOn(t, tt.host(t), tt.c)
			if err := p.Err(); err != nil || p.Empty() != tt.same {
				t.Errorf("the plan: %v, %d changes, want none %v", err, len(p.Changes), tt.same)
			}
		})
	}
	v := debianVM(t)
	r := read(t, v, nil)
	for name, c := range map[string]sshchange.Listen{"none": {}, "twice": listen(here, here), "beside 0.0.0.0": listen("0.0.0.0", here),
		"a zone": {To: []netip.Addr{netip.MustParseAddr("fe80::1%eth0")}}, "link-local": listen("fe80::1")} {
		if _, err := r.ListenNext(context.Background(), v.sys(), c); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if (sshchange.Listen{}).ID() != sshchange.ListenID || (sshchange.Listen{}).Title() != "Listen Address" || sshchange.ListenID != "ssh.listen" {
		t.Error("id or title")
	}
	if _, err := (sshchange.Listen{}).Plan(context.Background(), v.sys(), engine.Input{}); !errors.Is(err, engine.ErrNotMigrated) {
		t.Errorf("the zero value: %v", err)
	}
	if !sshchange.ListenAll(addrs("::", "0.0.0.0")) || sshchange.ListenAll(addrs("0.0.0.0")) {
		t.Error("ListenAll")
	}
}

// TestListenApply: the address narrowed, on each init system: one write of
// bare lines, the unit's reload, sshd -T read back as a set; a
// confirmation must come through an address in the list; a second plan is
// empty; and the rollback puts the old file back, sshd on the old
// addresses.
func TestListenApply(t *testing.T) {
	ctx := context.Background()
	for _, h := range listenHosts {
		t.Run(h.name, func(t *testing.T) {
			v := h.host(t)
			before, bound := snapshot(v), slices.Clone(v.bound)
			e, p := planOn(t, v, listen(here, six))
			if err := p.Err(); err != nil || p.Risk != engine.RiskLockout {
				t.Fatalf("plan: %v, risk %v", err, p.Risk)
			}
			if got, want := ids(p), []string{"ssh.listen/files", "ssh.listen/reload", "ssh.listen/verify"}; !slices.Equal(got, want) {
				t.Fatalf("changes %q, want %q", got, want)
			}
			files := change(t, p, "ssh.listen/files")
			if files.Title != "Listen on 192.0.2.20, 2001:db8::20" || !strings.Contains(files.Diff, "+ListenAddress 192.0.2.20\n+ListenAddress 2001:db8::20\n") {
				t.Errorf("the write %q:\n%s", files.Title, files.Diff)
			}
			var notices []string
			for _, c := range p.Changes {
				for _, f := range c.Findings {
					if f.Code == steps.CodeListenLate {
						notices = append(notices, f.Detail)
					}
				}
			}
			if !slices.Equal(notices, []string{"If this address comes up late at boot, sshd may not start."}) {
				t.Errorf("the notice, once: %q", notices)
			}
			if via := change(t, p, "ssh.listen/reload").ConfirmVia; len(via) != 2 || via[0].String() != "192.0.2.20:22" || via[1].String() != "[2001:db8::20]:22" {
				t.Errorf("ConfirmVia %v, want the two addresses", via)
			}
			if title := change(t, p, "ssh.listen/verify").Title; title != "sshd listens on 192.0.2.20, 2001:db8::20" {
				t.Errorf("the check's title %q", title)
			}
			res, err := e.Apply(ctx, p)
			if err != nil {
				t.Fatal(err)
			}
			if want := []string{"192.0.2.20:22", "[2001:db8::20]:22"}; !slices.Equal(v.bound, want) || !slices.Equal(v.listening(), want) {
				t.Errorf("applied: bound %v, configured %v, want %v", v.bound, v.listening(), want)
			}
			if !slices.ContainsFunc(v.f.Runs(), func(r []string) bool { return strings.Join(r, " ") == h.unit }) {
				t.Errorf("%s not run", h.unit)
			}
			// The confirmation: a new connection through an address of the
			// list, not through one sshd no longer listens on.
			st, err := revert.ReadState(ctx, v.sys(), revert.Options{Now: func() time.Time { return now }, Hardn: hardnBinary})
			if err != nil || st.Pending == nil || st.Pending.ID != res.ID {
				t.Fatalf("the journal: %+v, %v", st, err)
			}
			j := *st.Pending
			conn := func(server string) revert.Session {
				return revert.Session{Remote: true, Conn: "192.0.2.10 50999 " + server + " 22", Source: "SSH_CONNECTION", SSHD: revert.ProcStart{PID: 4242, Start: 99}}
			}
			if _, err := revert.CheckConfirm(j, conn(other)); !errors.Is(err, revert.ErrWrongListener) {
				t.Errorf("a connection through %s confirms: %v", other, err)
			}
			if _, err := revert.CheckConfirm(j, conn(here)); err != nil {
				t.Errorf("a connection through %s: %v", here, err)
			}
			if _, again := planOn(t, v, listen(here, six)); again.Err() != nil || !again.Empty() {
				t.Errorf("a second plan: %v, %d changes", again.Err(), len(again.Changes))
			}
			opts := revert.Options{Now: func() time.Time { return now.Add(time.Minute) }, Hardn: hardnBinary, Reason: revert.ReasonTimeout, Plans: plans.Registry()}
			if _, err := revert.Rollback(ctx, v.sys(), res.ID, opts); err != nil {
				t.Fatal(err)
			}
			if after := snapshot(v); !sameFiles(before, after) {
				t.Errorf("rolled back:\n%v\nwas\n%v", after, before)
			}
			if !slices.Equal(v.bound, bound) {
				t.Errorf("after the rollback sshd on %v, was %v", v.bound, bound)
			}
		})
	}
}

// TestListenOwnLines: hardn's own lines are replaced, never added to; a
// migrated line with its own port is replaced where the ports stay; and
// widening back to all, which drops no listener, is confirmed through any
// address.
func TestListenOwnLines(t *testing.T) {
	ctx := context.Background()
	v := debianVM(t).file(sshd.HardnDropIn, hardnHead+"ListenAddress 192.0.2.20\nPermitRootLogin no\n")
	e, p := planOn(t, v, listen(here, other))
	if err := p.Err(); err != nil {
		t.Fatal(err)
	}
	if d := change(t, p, "ssh.listen/files").Diff; !strings.Contains(d, " ListenAddress 192.0.2.20\n+ListenAddress 192.0.2.21\n PermitRootLogin no") {
		t.Errorf("one more address:\n%s", d)
	}
	if via := change(t, p, "ssh.listen/reload").ConfirmVia; len(via) != 1 || via[0].String() != "192.0.2.21:22" {
		t.Errorf("nothing dropped: ConfirmVia %v, want the address added", via)
	}
	if _, err := e.Apply(ctx, p); err != nil {
		t.Fatal(err)
	}
	if want := []string{"192.0.2.20:22", "192.0.2.21:22"}; !slices.Equal(v.bound, want) {
		t.Errorf("bound %v, want %v", v.bound, want)
	}

	// Back to all: 0.0.0.0 and ::.
	v = debianVM(t).file(sshd.HardnDropIn, hardnHead+"ListenAddress 192.0.2.20\nListenAddress 192.0.2.21\nPermitRootLogin no\n")
	_, p = planOn(t, v, listen("0.0.0.0", "::"))
	files := change(t, p, "ssh.listen/files")
	if err := p.Err(); err != nil || files.Title != "Listen on all addresses" || strings.Contains(files.Diff, " ListenAddress 192.0.2.2") {
		t.Errorf("widened to all: %v, %q\n%s", err, files.Title, files.Diff)
	}
	for _, c := range p.Changes {
		for _, f := range c.Findings {
			if f.Code == steps.CodeListenLate {
				t.Errorf("0.0.0.0 and :: carry the notice: %v", f)
			}
		}
	}

	// v0.3.x's migrated line: the port it carries is the Port line's too,
	// so a bare line in its place moves no port.
	v = debianVM(t).file(sshd.HardnDropIn, "# Managed by hardn.\n# From hardn.conf:\nPort 22\nListenAddress 0.0.0.0:22\n")
	e, p = planOn(t, v, listen(here))
	if err := p.Err(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(ctx, p); err != nil {
		t.Fatal(err)
	}
	if want := []string{"192.0.2.20:22"}; !slices.Equal(v.bound, want) {
		t.Errorf("the migrated line replaced: bound %v, want %v", v.bound, want)
	}

	// From a console no session address is weighed: any address of the
	// host's.
	if _, p := planOn(t, debianVM(t).console(), listen(other)); p.Err() != nil || p.Empty() {
		t.Errorf("from a console: %v, %d changes", p.Err(), len(p.Changes))
	}
}

// TestListenSaves: the SSH screen's change saves hardn.yml's
// sshListenAddress after the check; Run All's saves nothing.
func TestListenSaves(t *testing.T) {
	v := debianVM(t)
	cfg := loadYML(t, v, "sshPort: 22\n")
	c := listen(here)
	c.Save = cfg
	e := v.engine()
	p, err := e.Plan(context.Background(), []engine.Control{c}, cfg)
	if err != nil || p.Err() != nil {
		t.Fatal(err, p.Err())
	}
	save := change(t, p, "ssh.listen/save")
	if save.Stage != engine.StageVerify || !strings.Contains(save.Diff, "+sshListenAddress:\n+  - 192.0.2.20\n") {
		t.Errorf("the save, stage %v:\n%s", save.Stage, save.Diff)
	}
	if _, err := e.Apply(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	data, _ := v.f.Entry(ymlPath)
	saved, err := config.Read(context.Background(), v.sys(), ymlPath)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := saved.ListenAsked(); !ok || !slices.Equal(got, addrs(here)) {
		t.Errorf("saved %v, %v:\n%s", got, ok, data.Data)
	}
	c.Save = &config.Config{}
	if _, p := planOn(t, debianVM(t), c); refusalOf(t, p).Code != "CONFIG_NOT_LOADED" {
		t.Errorf("no hardn.yml: %v", p.Err())
	}
}

// TestListenSavesAlone: where sshd listens on the addresses typed already
// and hardn.yml's sshListenAddress names others (a v0.3.x file's 0.0.0.0
// on a host listening on all), the item saves the key and changes nothing
// of sshd's, so Run All stops planning the narrowing. No line, or the
// same one, plans nothing.
func TestListenSavesAlone(t *testing.T) {
	ctx := context.Background()
	v := debianVM(t)
	cfg := loadYML(t, v, "sshPort: 22\nsshListenAddress: 0.0.0.0\n")
	c := listen("0.0.0.0", "::")
	c.Save = cfg
	e := v.engine()
	p, err := e.Plan(ctx, []engine.Control{c}, cfg)
	if err != nil || p.Err() != nil {
		t.Fatal(err, p.Err())
	}
	if got, want := ids(p), []string{"ssh.listen/save"}; !slices.Equal(got, want) || p.Risk == engine.RiskLockout {
		t.Fatalf("changes %q, risk %v; want %q, not of lockout risk", got, p.Risk, want)
	}
	if _, err := e.Apply(ctx, p); err != nil {
		t.Fatal(err)
	}
	saved, err := config.Read(ctx, v.sys(), ymlPath)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := saved.ListenAsked(); !ok || !slices.Equal(got, addrs("0.0.0.0", "::")) {
		t.Errorf("saved %v, %v", got, ok)
	}
	if _, has := v.f.Entry(sshd.HardnDropIn); has {
		t.Errorf("%s written", sshd.HardnDropIn)
	}
	for name, yml := range map[string]string{"no line": "sshPort: 22\n", "the same line": "sshListenAddress: [\"::\", 0.0.0.0]\n"} {
		v := debianVM(t)
		cfg := loadYML(t, v, yml)
		c.Save = cfg
		if p, err := v.engine().Plan(ctx, []engine.Control{c}, cfg); err != nil || p.Err() != nil || !p.Empty() {
			t.Errorf("%s: %v, %v, %d changes", name, err, p.Err(), len(p.Changes))
		}
	}
}

// TestListenOneWrite: Run All's listen address beside root login off and
// the allowed users is two controls refused as one plan, and one write as
// sshchange.OneWrite: one reload, one check, under the first row's id.
func TestListenOneWrite(t *testing.T) {
	ctx := context.Background()
	two := []engine.Control{sshchange.Disallow{Root: disallow}, narrow(here)}
	p, err := debianVM(t).engine().Plan(ctx, two, &config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Err(); !errors.Is(err, engine.ErrConflict) {
		t.Fatalf("two controls in one plan: %v, want engine.ErrConflict", err)
	}

	d, u, l := sshchange.Disallow{Root: disallow}, include("george"), narrow(here)
	v := debianVM(t)
	e, p := planOn(t, v, sshchange.OneWrite{Disallow: &d, Users: &u, Listen: &l})
	if err := p.Err(); err != nil || p.Risk != engine.RiskLockout {
		t.Fatalf("all three: %v, risk %v", err, p.Risk)
	}
	if got, want := ids(p), []string{"ssh.login/files", "ssh.login/reload", "ssh.login/verify"}; !slices.Equal(got, want) {
		t.Errorf("changes %q, want %q", got, want)
	}
	files := change(t, p, "ssh.login/files")
	for _, line := range []string{"+AllowUsers george", "+PermitRootLogin no", "+ListenAddress 192.0.2.20"} {
		if !strings.Contains(files.Diff, line) {
			t.Errorf("the write lacks %q:\n%s", line, files.Diff)
		}
	}
	if files.Title != "Set allowed users, root login, listen address" && files.Title != "Set the SSH settings" {
		t.Errorf("the title %q", files.Title)
	}
	if len([]rune(files.Title)) > engine.TitleMax || files.Title == "" {
		t.Errorf("the title %q does not fit", files.Title)
	}
	if via := change(t, p, "ssh.login/reload").ConfirmVia; len(via) != 1 || via[0].String() != "192.0.2.20:22" {
		t.Errorf("ConfirmVia %v", via)
	}
	if _, err := e.Apply(ctx, p); err != nil {
		t.Fatal(err)
	}
	out := v.sshd([]string{"sshd", "-T", "-f", sshd.MainConfig}).Stdout
	for _, line := range []string{"allowusers george\n", "permitrootlogin no\n", "listenaddress 192.0.2.20:22\n"} {
		if !strings.Contains(out, line) {
			t.Errorf("sshd -T after lacks %q:\n%s", line, out)
		}
	}
	if _, again := planOn(t, v, sshchange.OneWrite{Disallow: &d, Users: &u, Listen: &l}); again.Err() != nil || !again.Empty() {
		t.Errorf("a second plan: %v, %d changes", again.Err(), len(again.Changes))
	}

	// Each pair, and each alone, under the first row's id and with words
	// that fit.
	for _, tt := range []struct {
		name  string
		c     sshchange.OneWrite
		id    string
		title string
	}{
		{"root login and the address", sshchange.OneWrite{Disallow: &d, Listen: &l}, "ssh.login", "Set root login, listen address"},
		{"the users and the address", sshchange.OneWrite{Users: &u, Listen: &l}, "ssh.users", "Allow george alone, listen on 192.0.2.20 alone"},
		{"the address alone", sshchange.OneWrite{Listen: &l}, "ssh.listen", "Listen on 192.0.2.20 alone"},
		{"root login alone", sshchange.OneWrite{Disallow: &d}, "ssh.login", "Disallow root login"},
		{"the users alone", sshchange.OneWrite{Users: &u}, "ssh.users", "Allow george alone"},
		{"root login and the users, as LoginUsers", sshchange.OneWrite{Disallow: &d, Users: &u}, "ssh.login", "Allow george alone, root login off"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.c.ID() != tt.id {
				t.Errorf("id %q, want %q", tt.c.ID(), tt.id)
			}
			_, p := planOn(t, debianVM(t), tt.c)
			if err := p.Err(); err != nil {
				t.Fatal(err)
			}
			title := change(t, p, tt.id+"/files").Title
			if len([]rune(tt.title)) > engine.TitleMax {
				t.Logf("%q is %d cells: the short title", tt.title, len([]rune(tt.title)))
			} else if title != tt.title {
				t.Errorf("title %q, want %q", title, tt.title)
			}
			if title == "" || len([]rune(title)) > engine.TitleMax {
				t.Errorf("title %q does not fit", title)
			}
		})
	}

	// A part with nothing to change is left out; a part that refuses
	// refuses the write.
	own := debianVM(t).file(sshd.HardnDropIn, hardnHead+"ListenAddress 192.0.2.20\n")
	_, p = planOn(t, own, sshchange.OneWrite{Disallow: &d, Listen: &l})
	if f := change(t, p, "ssh.login/files"); p.Err() != nil || f.Title != "Disallow root login" || strings.Contains(f.Diff, "+ListenAddress") {
		t.Errorf("the address there already: %v, %q\n%s", p.Err(), f.Title, f.Diff)
	}
	far := narrow(other)
	_, p = planOn(t, debianVM(t), sshchange.OneWrite{Disallow: &d, Listen: &far})
	if rf := refusalOf(t, p); rf.Code != "SSH_LISTEN_SESSION_ADDRESS" {
		t.Errorf("the session's address left out: %s", rf.Code)
	}
	if _, err := (sshchange.OneWrite{}).Plan(ctx, v.sys(), engine.Input{}); !errors.Is(err, engine.ErrNotMigrated) || (sshchange.OneWrite{}).ID() != sshchange.ListenID {
		t.Errorf("holding none: %v", err)
	}
}

// TestListenGuards: steps.PlanSSH holds the guards whoever calls it: the
// session's own address, an address not on the host, a port moved.
func TestListenGuards(t *testing.T) {
	ctx := context.Background()
	in := func(v *vm) engine.Input {
		return engine.Input{Facts: v.facts, Session: v.session, RunDir: "/run/hardn/guards"}
	}
	plan := func(v *vm, ss ...string) error {
		v.f.AddDir("/run/hardn", 0o700, 0, 0)
		v.f.AddDir("/run/hardn/guards", 0o700, 0, 0)
		_, err := steps.PlanSSH(ctx, v.sys(), in(v), steps.SSH{Prefix: "ssh.listen", Listen: addrs(ss...)})
		return err
	}
	if err := plan(debianVM(t), other); !errors.Is(err, steps.ErrListenSession) {
		t.Errorf("the session's address: %v", err)
	}
	if err := plan(debianVM(t).console(), "198.51.100.7"); !errors.Is(err, steps.ErrListenNotOnHost) {
		t.Errorf("not on the host: %v", err)
	}
	moved := debianVM(t).file(sshd.HardnDropIn, hardnHead+"ListenAddress 0.0.0.0:22\nPort 2020\n")
	if err := plan(moved, here); !errors.Is(err, reload.ErrNotAddresses) {
		t.Errorf("a port moved: %v", err)
	}
	elsewhere := debianVM(t).file(sshd.MainConfig, debianMain+"ListenAddress 192.0.2.21\n")
	if err := plan(elsewhere, here); err != nil {
		// Another file's line stays in force: the reload keeps it, and the
		// check after the reload would fail on it. The control refuses it
		// first (SSH_LISTEN_SET_ELSEWHERE).
		t.Logf("another file's line: %v", err)
	}
}
