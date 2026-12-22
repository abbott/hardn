package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	planner "github.com/abbott/hardn/pkg/engine/runall"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	hostdns "github.com/abbott/hardn/pkg/host/dns"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/output"
	"github.com/abbott/hardn/pkg/screens/mainmenu"
	runallscreen "github.com/abbott/hardn/pkg/screens/runall"
	"github.com/abbott/hardn/pkg/ui/nav"
	"github.com/abbott/hardn/pkg/ui/prompt"
	"github.com/abbott/hardn/pkg/ui/term"
)

// The Run All item's and -r's tests: the SSH Login host (newSSHHost:
// Debian 13, george in sudo logging in by key over SSH, root by key, no
// ufw), hardn.yml asking Run All for root login off and the nameservers
// (runAllYML). Synthetic values only: george, web-01, 192.0.2.x.

// runAllTestVersion is hardn's version in these tests.
const runAllTestVersion = "0.4.0"

// runAllYML is hardn.yml asking Run All for root login off, the
// nameservers and the firewall (which the host, without ufw, refuses):
// one lockout-risk plan of root login off and the nameservers, the
// firewall skipped.
const runAllYML = "permitRootLogin: \"no\"\nenableUfwSshPolicy: true\nconfigureDns: true\nnameservers:\n  - 192.0.2.53\n  - 192.0.2.54\n"

// newRunAllHost is newSSHHost's host name with hardn.yml yml, as hardn
// reads it there, and the commands Auto Updates' check runs on Debian
// answered as on a host without unattended-upgrades and its timers off
// (runAllUpdates): the row's state, which nothing here asks to change.
func newRunAllHost(t *testing.T, name, yml string) (*sshTestHost, *config.Config) {
	t.Helper()
	h, _ := newSSHHost(t, name)
	ssh := h.Handler
	h.Handler = func(argv []string, in []byte) hostfake.Response {
		if r, ok := runAllUpdates(argv); ok {
			return r
		}
		return ssh(argv, in)
	}
	h.AddFile(dnsTestYML, []byte(yml), 0o644, 0, 0)
	cfg, err := config.Read(context.Background(), h, dnsTestYML)
	if err != nil {
		t.Fatal(err)
	}
	return h, cfg
}

// onDNSHost points the engine's seams at the DNS tests' Debian 13 host
// (useDNSHost), for a test that runs -r past hardn.yml's load: Run All
// reads it there, its rows skipped where the host has nothing to read.
func onDNSHost(t *testing.T) {
	t.Helper()
	h, _ := newDNSHost(t, "debian13", nil)
	useDNSHost(t, h)
}

// runAllUpdates answers Auto Updates' check on Debian: unattended-upgrades
// not installed, apt's periodic settings empty, apt's timers off; false
// for any other command.
func runAllUpdates(argv []string) (hostfake.Response, bool) {
	switch {
	case argv[0] == "apt-config":
		return hostfake.Response{}, true
	case argv[0] == "dpkg-query" && argv[len(argv)-1] == "unattended-upgrades":
		return hostfake.Response{Stderr: "dpkg-query: no packages found matching unattended-upgrades\n", ExitCode: 1}, true
	case len(argv) == 3 && argv[0] == "systemctl" && argv[1] == "is-active" && strings.HasPrefix(argv[2], "apt-daily"):
		return hostfake.Response{Stdout: "inactive\n", ExitCode: 3}, true
	case len(argv) == 3 && argv[0] == "systemctl" && argv[1] == "is-enabled" && strings.HasPrefix(argv[2], "apt-daily"):
		return hostfake.Response{Stdout: "disabled\n", ExitCode: 1}, true
	}
	return hostfake.Response{}, false
}

// TestRunAllScreen: the main menu's Run All item runs the Run All screen
// on the host hardn builds, through the planner and the engine with
// engineOptions, its session the engine's (george's over SSH) and hardn's
// environment read for the session user (os.Getenv: george, through
// sudo): the rows (root login off, the nameservers, the firewall refused);
// Apply all says the firewall skipped, then "Apply this plan?" above the
// hostname typed, the apply writing PermitRootLogin no and the
// nameservers and arming the revert timer, sudo hardn confirm said after;
// under plan only it stops at its plan, nothing written or armed; 0 goes
// back (nil), q quits (nav.ErrQuit), the end of the input aborts
// (prompt.ErrAborted). The signals are registered for the apply alone.
// No change saves hardn.yml.
func TestRunAllScreen(t *testing.T) {
	for _, tc := range []struct {
		name    string
		dryRun  bool
		lines   []string
		want    error
		applied bool
		said    []string
	}{
		{"back", false, []string{"0"}, nil, false, []string{"Run All", "Controls", "SSH Login", "Root login off", "Firewall", "Refused:", "DNS", "Set 2 nameservers", "1) Apply all"}},
		{"Apply all", false, []string{"1", "web-01", "0"}, nil, true,
			[]string{"Firewall skipped:", "Apply this plan?", "Type the hostname", "Operation Successful", "sudo hardn confirm", "Change pending"}},
		{"Apply all under plan only", true, []string{"1", "0"}, nil, false, []string{"Firewall skipped:", "No actual changes were made to your system."}},
		{"quit", false, []string{"q"}, nav.ErrQuit, false, nil},
		{"the end of the input", false, nil, prompt.ErrAborted, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantDNS := tc.applied
			if !config.DNSSupport { // DNS support is off: no DNS row, and the nameservers are not written
				wantDNS = false
				tc.said = slices.DeleteFunc(slices.Clone(tc.said), func(w string) bool { return w == "DNS" || w == "Set 2 nameservers" })
			}
			h, cfg := newRunAllHost(t, "debian13", runAllYML)
			yml, conf := h.content(dnsTestYML), h.content(hostdns.ResolvConf)
			s := useSSHHost(t, h, tc.lines...)
			t.Setenv("SUDO_USER", "george")
			cfg.DryRun = tc.dryRun
			err := runRunAllScreen(context.Background(), cfg, runAllTestVersion)
			if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("runRunAllScreen = %v, want %v; screen:\n%s", err, tc.want, s.out.String())
			}
			out := stripANSI(s.out.String())
			if w := inOrder(out, tc.said...); w != "" {
				t.Errorf("the screen lacks %q:\n%s", w, out)
			}
			dns := strings.Contains(h.content(hostdns.ResolvConf), "nameserver 192.0.2.53\n")
			if got := h.rootLogin(); (got == "no") != tc.applied || h.armed() != tc.applied || dns != wantDNS ||
				!tc.applied && (len(h.sshdWrites()) > 0 || h.content(hostdns.ResolvConf) != conf) {
				t.Errorf("PermitRootLogin %s, armed %t, nameservers %t, wrote %q; want applied %t", got, h.armed(), dns, h.sshdWrites(), tc.applied)
			}
			if want := map[bool]int{true: 1}[tc.applied]; s.applies != want || s.live != 0 || s.atPrompt != 0 {
				t.Errorf("signals registered %d times (want %d), %d left, %d prompts read under them", s.applies, want, s.live, s.atPrompt)
			}
			if got := h.content(dnsTestYML); got != yml {
				t.Errorf("hardn.yml saved:\n%s", got)
			}
		})
	}
}

// sessionProbe is a control that records the session the engine plans it
// with (engine.Input.Session) and plans nothing.
type sessionProbe struct{ got *[]any }

func (sessionProbe) ID() string                          { return "test.session-probe" }
func (sessionProbe) Title() string                       { return "Session probe" }
func (sessionProbe) Applies(detect.Facts) (bool, string) { return true, "" }
func (sessionProbe) Check(context.Context, host.System, detect.Facts) (engine.Status, error) {
	return engine.Status{}, nil
}
func (p sessionProbe) Plan(_ context.Context, _ host.System, in engine.Input) ([]engine.Change, error) {
	*p.got = append(*p.got, in.Session)
	return nil, nil
}

// TestRunAllScreenOptions: runRunAllScreen gives the screen the session
// engineOptions read (george's over SSH, from sshd's log) as the planner's
// Session, and the engines it builds plan with that same session; the
// main menu's configuration, hardn's version, os.Getenv, the screens'
// apply context and hardn's log; DryRun as the configuration says when
// the item is chosen.
func TestRunAllScreenOptions(t *testing.T) {
	for _, dryRun := range []bool{false, true} {
		h, cfg := newRunAllHost(t, "debian13", runAllYML)
		useSSHHost(t, h)
		var got runallscreen.Options
		was := runAllRun
		t.Cleanup(func() { runAllRun = was })
		runAllRun = func(_ context.Context, o runallscreen.Options) error { got = o; return nil }
		cfg.DryRun = dryRun
		if err := runRunAllScreen(context.Background(), cfg, runAllTestVersion); err != nil {
			t.Fatal(err)
		}
		if !got.Session.Remote || got.Session.Source == "" {
			t.Errorf("the planner's session %+v, want george's over SSH", got.Session)
		}
		var planned []any
		if _, err := got.NewEngine(nil).Plan(context.Background(), []engine.Control{sessionProbe{&planned}}, cfg); err != nil {
			t.Fatal(err)
		}
		if len(planned) != 1 || !reflect.DeepEqual(planned[0], got.Session) {
			t.Errorf("the engine planned with the session %+v, the planner's is %+v", planned, got.Session)
		}
		if got.Config != cfg || got.Version != runAllTestVersion || got.DryRun != dryRun || got.Getenv == nil || got.ApplyContext == nil ||
			got.System == nil || got.Prompter.In == nil || got.Prompter.Out == nil || got.LogPath != output.LegacyLogPath || got.Now == nil {
			t.Errorf("the screen's options: %+v", got)
		}
	}
}

// TestRunAllHook: withRunAllScreen sets the Run All item's screen on the
// configuration main gives it, plan only set after the hook stopping
// Apply all at its plan; the screen's Options.Config is that pointer.
func TestRunAllHook(t *testing.T) {
	h, cfg := newRunAllHost(t, "debian13", runAllYML)
	s := useSSHHost(t, h, "1", "0")
	t.Setenv("SUDO_USER", "george")
	set := withRunAllScreen(mainmenu.Options{}, cfg, runAllTestVersion)
	if set.RunAll == nil {
		t.Fatal("withRunAllScreen did not set the Run All item on the menu given")
	}
	cfg.DryRun = true
	if err := set.RunAll(); err != nil {
		t.Fatalf("the Run All item = %v; screen:\n%s", err, s.out.String())
	}
	if got := h.sshdWrites(); len(got) > 0 || !strings.Contains(s.out.String(), "No actual changes were made to your system.") || s.applies != 0 {
		t.Errorf("wrote %q, %d applies; screen:\n%s", got, s.applies, s.out.String())
	}
	// The item runs the screen on the main menu's own configuration, not a copy.
	var got runallscreen.Options
	was := runAllRun
	t.Cleanup(func() { runAllRun = was })
	runAllRun = func(_ context.Context, o runallscreen.Options) error { got = o; return nil }
	if err := set.RunAll(); err != nil {
		t.Fatal(err)
	}
	if got.Config != cfg {
		t.Errorf("the screen's configuration %p, the main menu's is %p", got.Config, cfg)
	}
}

// rRefusalWords are -r's refusal off a terminal (gallery-runall.md §6), as
// output.Human says it.
const rRefusalWords = "hardn -r asks you to type the hostname, and this isn't a terminal (PLAN_REFUSED)"

// rSkipped is what -r says on stderr of the firewall on the SSH Login
// host, which has no ufw.
const rSkipped = "Firewall skipped: "

// runAllDNSYML asks Run All for the nameservers alone: a plain plan.
const runAllDNSYML = "configureDns: true\nnameservers:\n  - 192.0.2.53\n  - 192.0.2.54\n"

// TestRunAllFlag: -r plans with Run All's planner and applies its one
// plan through the engine (refactor plan slice 8, unit (d);
// gallery-runall.md §5, decision 8 (a), adopted): the firewall, refused
// on a host without ufw, said skipped on stderr before anything else; on
// a terminal the plan, "Apply this plan?" above the hostname typed,
// never y/N, the apply, PermitRootLogin no and the nameservers written
// and the revert timer armed, then sudo hardn confirm, 0; a plain plan
// (the nameservers alone) asked the same, applied, nothing armed, 0; 0
// and q declining, nothing written, 3. Off a terminal a lockout-risk
// plan refused, PLAN_REFUSED in §6's words, nothing written or armed, 1,
// --yes or not; a plain plan shown, nothing written, CONFIRMATION_REQUIRED,
// 2 (stdin a terminal and stdout not too), and with --yes applied, no
// hostname asked, 0 (decision 8 (a) as
// amended 2026-11-04). On a terminal the hostname typed, --yes or not, a
// plain plan's too (decision 6 (a)). -n the
// plan alone, no question, nothing written, 3, on a terminal or off; nothing asked (no username either), nothing to
// change, 0, under -n too. -u names Run All's user (Create carol). Nothing
// goes through the legacy provider; hardn.yml is never saved. A run's one
// audit record names the firewall skipped in errors[], the hostname
// typed's too.
func TestRunAllFlag(t *testing.T) {
	for _, tc := range []struct {
		name, yml   string
		tty, dryRun bool
		env         func() term.Env // in place of tty's
		args        []string        // after -r (and -n)
		lines       []string
		code        int      // the exit status; 0: hardn did not exit
		said        []string // in order, on stdout
		unsaid      []string
		skipped     bool // the firewall said skipped on stderr
		applied     bool // root login off and the nameservers written
		armed       bool
		dns         bool // the nameservers written
	}{
		{name: "on a terminal", yml: runAllYML, tty: true, lines: []string{"web-01"}, skipped: true, applied: true, armed: true, dns: true,
			said: []string{"Lockout risk", "Apply this plan?", "Type the hostname [web-01, 0 or q]", "Operation Successful", "sudo hardn confirm"}},
		{name: "0 declines", yml: runAllYML, tty: true, lines: []string{"0"}, code: 3, skipped: true, said: []string{"Type the hostname", "Operation Canceled"}},
		{name: "q declines", yml: runAllYML, tty: true, lines: []string{"q"}, code: 3, skipped: true, said: []string{"Type the hostname"}},
		{name: "off a terminal", yml: runAllYML, code: 1, skipped: true,
			said:   []string{"Lockout risk", "No actual changes were made to your system.", rRefusalWords, "To go on: run hardn -r from a terminal."},
			unsaid: []string{"Type the hostname"}},
		{name: "a plain plan on a terminal", yml: runAllDNSYML, tty: true, lines: []string{"web-01"}, dns: true,
			said: []string{"Apply this plan?", "Type the hostname", "Operation Successful"}, unsaid: []string{"Lockout risk", "sudo hardn confirm"}},
		{name: "a plain plan off a terminal", yml: runAllDNSYML, code: 2,
			said: []string{"No actual changes were made to your system.", confirmationWords}, unsaid: []string{"Type the hostname", rRefusalWords}},
		{name: "a plain plan off a terminal, --yes", yml: runAllDNSYML, args: []string{"--yes"}, dns: true,
			said: []string{"Operation Successful"}, unsaid: []string{"Type the hostname", "Lockout risk", "sudo hardn confirm", rRefusalWords, "CONFIRMATION_REQUIRED"}},
		{name: "a plain plan, stdin a terminal, stdout not", yml: runAllDNSYML, env: func() term.Env { return ttyEnv(false, true) }, code: 2,
			said: []string{"No actual changes were made to your system.", confirmationWords}, unsaid: []string{"Type the hostname", rRefusalWords}},
		{name: "a plain plan on a terminal, --yes", yml: runAllDNSYML, tty: true, args: []string{"--yes"}, lines: []string{"web-01"}, dns: true,
			said: []string{"Apply this plan?", "Type the hostname", "Operation Successful"}, unsaid: []string{"Lockout risk", "sudo hardn confirm"}},
		{name: "a plain plan on a terminal, --yes, 0 declines", yml: runAllDNSYML, tty: true, args: []string{"--yes"}, lines: []string{"0"}, code: 3,
			said: []string{"Type the hostname", "Operation Canceled"}},
		{name: "off a terminal, --yes", yml: runAllYML, args: []string{"--yes"}, code: 1, skipped: true,
			said:   []string{"Lockout risk", "No actual changes were made to your system.", rRefusalWords},
			unsaid: []string{"Type the hostname", "CONFIRMATION_REQUIRED"}},
		{name: "on a terminal, --yes", yml: runAllYML, tty: true, args: []string{"--yes"}, lines: []string{"web-01"}, skipped: true, applied: true, armed: true, dns: true,
			said: []string{"Lockout risk", "Apply this plan?", "Type the hostname", "Operation Successful", "sudo hardn confirm"}},
		{name: "-n off a terminal, --yes", yml: runAllYML, args: []string{"--yes"}, dryRun: true, code: 3, skipped: true,
			said: []string{"Lockout risk", "No actual changes were made to your system."}, unsaid: []string{rRefusalWords, "CONFIRMATION_REQUIRED"}},
		{name: "-n on a terminal", yml: runAllYML, tty: true, dryRun: true, code: 3, skipped: true,
			said: []string{"Lockout risk", "No actual changes were made to your system."}, unsaid: []string{"Type the hostname", rRefusalWords}},
		{name: "-n off a terminal", yml: runAllYML, dryRun: true, code: 3, skipped: true,
			said: []string{"Lockout risk", "No actual changes were made to your system."}, unsaid: []string{rRefusalWords}},
		{name: "nothing asked", yml: "", tty: true, said: []string{"Nothing needs changing."}, unsaid: []string{"Type the hostname"}},
		{name: "nothing asked off a terminal", yml: "", said: []string{"Nothing needs changing."}, unsaid: []string{rRefusalWords}},
		{name: "nothing asked, -n", yml: "", dryRun: true, said: []string{"Nothing needs changing."}},
		// -u is -c's alone: Run All creates hardn.yml's users, never -u's
		// (design-users-list.md, decision 4 (a)).
		{name: "-u names no user", yml: "", dryRun: true, args: []string{"-u", "carol"}, said: []string{"Nothing needs changing."}, unsaid: []string{"carol"}},
		{name: "two users listed", yml: "users:\n  - name: carol\n    sshKeys:\n      - \"" + usrTestKey(5, "carol@laptop") + "\"\n  - name: dave\n", dryRun: true, args: []string{"-u", "bob"}, code: 3,
			said: []string{"Create user carol", "Let carol use sudo", "Add carol's key", "Create user dave", "Let dave use sudo", "No actual changes were made to your system."}, unsaid: []string{"bob"}},
	} {
		args := append([]string{"-r"}, tc.args...)
		if tc.dryRun {
			args = append([]string{"-n"}, args...)
		}
		t.Run(tc.name, func(t *testing.T) {
			if !config.DNSSupport {
				if tc.yml == runAllDNSYML {
					t.Skip("DNS support is off") // the plain plan is DNS's
				}
				tc.dns = false
			}
			h, cfg := newRunAllHost(t, "debian13", tc.yml)
			yml, conf, was := h.content(dnsTestYML), h.content(hostdns.ResolvConf), h.rootLogin()
			env := tc.env
			if tc.tty {
				env = onTTY
			}
			log := hostfake.New(host.Options{}) // the audit log's host
			log.AddDir("/var/log", 0o755, 0, 0)
			auditWas := auditHost
			t.Cleanup(func() { auditHost = auditWas })
			auditHost = func(host.System) host.System { return log }
			r, s := runD(t, h, cfg, env, tc.lines, nil, args...)
			out := stripANSI(s.out.String())
			if got := map[bool]int{true: r.code}[r.ended]; got != tc.code {
				t.Fatalf("exit status %d (ended %v), want %d; report:\n%s\nstderr:\n%s", r.code, r.ended, tc.code, out, r.stderr)
			}
			if w := inOrder(out, tc.said...); w != "" {
				t.Errorf("the report lacks %q after the text before it:\n%s", w, out)
			}
			for _, w := range append([]string{"y/N", "[SUCCESS]", "[ERROR]", "System hardening", rSkipped}, tc.unsaid...) {
				if strings.Contains(out+r.stdout, w) {
					t.Errorf("printed %q on stdout:\n%s%s", w, out, r.stdout)
				}
			}
			if strings.Contains(r.stderr, rSkipped+"ufw isn't installed") != tc.skipped {
				t.Errorf("the firewall said skipped %t, want %t; stderr:\n%s", !tc.skipped, tc.skipped, r.stderr)
			}
			// the row skipped is in the audit record's errors[], the hostname
			// typed's run (runTyped) too
			if recs := auditRecords(t, log); tc.skipped {
				named := false
				for _, rec := range recs {
					for _, e := range rec.Errors {
						named = named || e.Control == "firewall.incoming"
					}
				}
				if len(recs) != 1 || !named {
					t.Errorf("%d audit records, the last's errors[] naming firewall.incoming %t; want one that does", len(recs), named)
				}
			}
			if got := h.rootLogin(); tc.applied != (got == "no") || !tc.applied && (got != was || len(h.sshdWrites()) > 0) {
				t.Errorf("PermitRootLogin %s (was %s), wrote %q; want applied %t", got, was, h.sshdWrites(), tc.applied)
			}
			if dns := h.content(hostdns.ResolvConf) != conf; dns != tc.dns || h.armed() != tc.armed {
				t.Errorf("the nameservers written %t (want %t), armed %t (want %t)", dns, tc.dns, h.armed(), tc.armed)
			}
			if got := h.content(dnsTestYML); got != yml {
				t.Errorf("hardn.yml saved:\n%s", got)
			}
		})
	}
}

// TestRunAllFlagPending: -r after an applied lockout-risk plan not yet
// confirmed says the change pending on stderr, in the planner's words,
// and plans nothing, 1, under -n too.
func TestRunAllFlagPending(t *testing.T) {
	h, cfg := newRunAllHost(t, "debian13", runAllYML)
	if r, s := runD(t, h, cfg, onTTY, []string{"web-01"}, nil, "-r"); r.ended || !h.armed() {
		t.Fatalf("the first -r: ended %v with %d, armed %t; report:\n%s\nstderr:\n%s", r.ended, r.code, h.armed(), s.out.String(), r.stderr)
	}
	for _, args := range [][]string{{"-r"}, {"-n", "-r"}} {
		before := len(h.writes())
		r, s := runD(t, h, cfg, onTTY, []string{"web-01"}, nil, args...)
		if !r.ended || r.code != 1 || !strings.Contains(r.stderr, planner.PendingWords) || strings.Contains(s.out.String(), "Type the hostname") || len(h.writes()) != before {
			t.Errorf("%q: ended %v with %d, wrote %q; report:\n%s\nstderr:\n%s", args, r.ended, r.code, h.writes()[before:], s.out.String(), r.stderr)
		}
	}
}

// TestRunAllFlagPlanOnlyFromFile: hardn.yml's dryRun: true makes -r the
// plan alone, as -n does, on a terminal too: no question, nothing written
// or armed, 3; --dry-run=false over it asks and applies as live.
func TestRunAllFlagPlanOnlyFromFile(t *testing.T) {
	for _, tc := range []struct {
		args  []string
		lines []string
		code  int
	}{
		{[]string{"-r"}, nil, 3},
		{[]string{"--dry-run=false", "-r"}, []string{"web-01"}, 0},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			h, cfg := newRunAllHost(t, "debian13", runAllYML+"dryRun: true\n")
			r, s := runD(t, h, cfg, onTTY, tc.lines, nil, tc.args...)
			out := stripANSI(s.out.String())
			if got := map[bool]int{true: r.code}[r.ended]; got != tc.code {
				t.Fatalf("exit status %d (ended %v), want %d; report:\n%s\nstderr:\n%s", r.code, r.ended, tc.code, out, r.stderr)
			}
			live := tc.code == 0
			if strings.Contains(out, "Type the hostname") != live || strings.Contains(out, "No actual changes were made to your system.") == live {
				t.Errorf("asked %t, want %t; report:\n%s", !live, live, out)
			}
			if h.armed() != live || (h.rootLogin() == "no") != live {
				t.Errorf("armed %t, PermitRootLogin %s; want applied %t", h.armed(), h.rootLogin(), live)
			}
		})
	}
}

// TestRunAllFlagAlone: -r with -c, -d, -w or -g, under -n too, is a
// usage error in §6's words, 2, before the root check, nothing run
// (slice 9's defect 10, where -r -e ran -r alone).
func TestRunAllFlagAlone(t *testing.T) {
	for _, args := range [][]string{{"-r", "-c"}, {"-r", "-d"}, {"-r", "-w"}, {"-r", "-g"},
		{"-n", "-r", "-g"}, {"-d", "-p", "-n", "-r", "-w", "-g", "-c"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			r := runHardn(t, hostUnreachable, args...)
			if !r.ended || r.code != output.ExitUsage || len(r.reached) != 0 ||
				strings.TrimSpace(r.stderr) != errRunAllAlone.Error() {
				t.Errorf("ended %v with %d after %v; stderr:\n%s", r.ended, r.code, r.reached, r.stderr)
			}
		})
	}
}

// TestRunAllFlagPrintLogs: -r -p is not a usage error: -p prints the log
// after -r's run, as after -c, -d, -w and -g, hardn's exit status -r's
// (runStatus): nothing to change, 0; -n with changes, 3.
func TestRunAllFlagPrintLogs(t *testing.T) {
	for _, tc := range []struct {
		name, yml string
		args      []string
		code      int // 0: hardn did not exit
		said      string
	}{
		{"nothing to change", "", []string{"-r", "-p"}, 0, "Nothing needs changing."},
		{"-n with changes", runAllYML, []string{"-n", "-r", "-p"}, 3, "No actual changes were made to your system."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, cfg := newRunAllHost(t, "debian13", tc.yml)
			r, s := runD(t, h, cfg, nil, nil, func(*dnsSeams) {
				was := readerHost
				t.Cleanup(func() { readerHost = was })
				readerHost = func() host.System { return logHost(readerLog) }
			}, tc.args...)
			out := stripANSI(s.out.String())
			if got := map[bool]int{true: r.code}[r.ended]; got != tc.code {
				t.Fatalf("exit status %d (ended %v), want %d; stdout:\n%s\nstderr:\n%s", r.code, r.ended, tc.code, out, r.stderr)
			}
			if w := inOrder(out, tc.said, readerLogLine); w != "" {
				t.Errorf("stdout lacks %q after the text before it, -r's report then the log:\n%s", w, out)
			}
		})
	}
}

// TestRunAllFlagVersion: -r gives the planner hardn's version (Auto
// Updates' record carries it), as the Run All screen is given it, and the
// session engineOptions read (george's over SSH), the one its engines plan
// with, as TestRunAllScreenOptions holds for the screen.
func TestRunAllFlagVersion(t *testing.T) {
	h, cfg := newRunAllHost(t, "debian13", "")
	var got planner.Input
	was := runAllRead
	t.Cleanup(func() { runAllRead = was })
	runAllRead = func(ctx context.Context, in planner.Input) (planner.Reading, error) { got = in; return was(ctx, in) }
	wasVersion := Version
	t.Cleanup(func() { Version = wasVersion })
	Version = runAllTestVersion
	if r, s := runD(t, h, cfg, nil, nil, nil, "-r"); r.ended {
		t.Fatalf("ended with %d; stdout:\n%s\nstderr:\n%s", r.code, s.out.String(), r.stderr)
	}
	if got.Version != runAllTestVersion {
		t.Errorf("the planner's version %q, want %q", got.Version, runAllTestVersion)
	}
	if !got.Session.Remote || got.Session.Source == "" {
		t.Errorf("the planner's session %+v, want george's over SSH", got.Session)
	}
	var planned []any
	if _, err := got.NewEngine(nil).Plan(context.Background(), []engine.Control{sessionProbe{&planned}}, cfg); err != nil {
		t.Fatal(err)
	}
	if len(planned) != 1 || !reflect.DeepEqual(planned[0], got.Session) {
		t.Errorf("the engine planned with the session %+v, the planner's is %+v", planned, got.Session)
	}
}

// TestRunAllFlagWaiting: -r says on stderr each row left to the next Run
// All, with its words (the maintainer, 2026-11-28): on a new host run as
// root the list waits for the user, and nothing else said so. The run is
// incomplete, 3, and ends by saying to run it again (2026-12-22).
func TestRunAllFlagWaiting(t *testing.T) {
	h, cfg := newRunAllHost(t, "debian13", "")
	was := runAllRead
	t.Cleanup(func() { runAllRead = was })
	runAllRead = func(ctx context.Context, in planner.Input) (planner.Reading, error) {
		r, err := was(ctx, in)
		r.Rows = append(r.Rows, planner.Row{ID: "ssh.users", Title: "Allowed Users", Kind: planner.Later, Words: planner.WordsAfterUser})
		return r, err
	}
	r, s := runD(t, h, cfg, nil, nil, nil, "-r")
	if r.code != output.ExitChanges {
		t.Fatalf("ended with %d, want 3; stdout:\n%s\nstderr:\n%s", r.code, s.out.String(), r.stderr)
	}
	if want := "Allowed Users: After the user: run Run All again\n"; !strings.Contains(r.stderr, want) {
		t.Errorf("stderr lacks %q:\n%s", want, r.stderr)
	}
	if want := "Not applied: Allowed Users. Run `sudo hardn -r` again."; !strings.Contains(flat(strings.ReplaceAll(s.out.String(), "\n# ", " ")), want) {
		t.Errorf("the report lacks %q:\n%s", want, s.out.String())
	}
}

// TestRunAllFlagNoLogin: with nobody logged in, as at a first boot or from
// cron, -r skips what someone has to confirm, saying so, and ends
// incomplete, 3, with what to do; the document has the outcome and each
// row's NO_LOGIN (the maintainer, 2026-12-22: "Approve as drafted").
func TestRunAllFlagNoLogin(t *testing.T) {
	const yml = "permitRootLogin: \"no\"\nsshAllowedUsers: [george]\n"
	nobody := func(h *sshTestHost) func(*dnsSeams) {
		h.AddFile(fmt.Sprintf("/proc/%d/environ", dnsTestPID), nil, 0o400, 0, 0)
		h.AddFile(fmt.Sprintf("/proc/%d/stat", dnsTestPID), []byte(fmt.Sprintf("%d (hardn) S 1 1 1 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 4242 0 0\n", dnsTestPID)), 0o444, 0, 0)
		return func(*dnsSeams) { revertGetenv = func(string) string { return "" } }
	}
	h, cfg := newRunAllHost(t, "debian13", yml)
	r, s := runD(t, h, cfg, nil, nil, nobody(h), "-r", "--yes")
	if r.code != output.ExitChanges || h.armed() || len(h.sshdWrites()) > 0 {
		t.Fatalf("ended with %d, want 3; armed %t, wrote %q; stdout:\n%s\nstderr:\n%s", r.code, h.armed(), h.sshdWrites(), s.out.String(), r.stderr)
	}
	for _, row := range []string{"SSH Login", "Allowed Users"} {
		if want := row + " skipped: nobody is logged in to confirm it.\n"; strings.Count(r.stderr, want) != 1 {
			t.Errorf("stderr lacks %q:\n%s", want, r.stderr)
		}
	}
	if want := "Not applied: SSH Login, Allowed Users. Log in, then run `sudo hardn -r`."; !strings.Contains(flat(strings.ReplaceAll(s.out.String(), "\n# ", " ")), want) {
		t.Errorf("the report lacks %q:\n%s", want, s.out.String())
	}

	h, cfg = newRunAllHost(t, "debian13", yml)
	r, s = runD(t, h, cfg, nil, nil, nobody(h), "-r", "--yes", "--output", "json")
	var d output.Document
	if err := json.Unmarshal(s.out.Bytes(), &d); err != nil {
		t.Fatalf("%v:\n%s", err, s.out.String())
	}
	if r.code != output.ExitChanges || d.Result.Outcome != output.OutcomeIncomplete || d.Result.ExitCode != output.ExitChanges || len(d.Errors) != 2 || d.Errors[0].Code != "NO_LOGIN" || d.Errors[1].Code != "NO_LOGIN" {
		t.Errorf("ended with %d; result %+v, errors %+v", r.code, d.Result, d.Errors)
	}
}

// TestRunAllFlagLeftAsIs: -r says on stderr each row hardn.yml asks
// something of that Run All leaves as the host has it, with its words. It
// said only "Nothing needs changing." (Alpine 3.24, 2026-11-30: a list
// longer than sshd's addresses).
func TestRunAllFlagLeftAsIs(t *testing.T) {
	h, cfg := newRunAllHost(t, "debian13", "")
	was := runAllRead
	t.Cleanup(func() { runAllRead = was })
	runAllRead = func(ctx context.Context, in planner.Input) (planner.Reading, error) {
		r, err := was(ctx, in)
		r.Rows = append(r.Rows, planner.Row{ID: "ssh.listen", Title: "Listen Address", Kind: planner.AsAsked, Words: "Left as it is: 192.0.2.20"})
		return r, err
	}
	r, s := runD(t, h, cfg, nil, nil, nil, "-r")
	if r.ended {
		t.Fatalf("ended with %d; stdout:\n%s\nstderr:\n%s", r.code, s.out.String(), r.stderr)
	}
	if want := "Listen Address: Left as it is: 192.0.2.20\n"; !strings.Contains(r.stderr, want) {
		t.Errorf("stderr lacks %q:\n%s", want, r.stderr)
	}
}
