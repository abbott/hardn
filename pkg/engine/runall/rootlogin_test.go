package runall_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/sshchange"
	"github.com/abbott/hardn/pkg/engine/runall"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/host/sshd"
)

// The SSH Login row from hardn.yml's permitRootLogin
// (_internal/docs/engineering/engine/design-root-login-key.md §7), on the hosts of hosts_test.go
// with the key's line replaced and sshd's PermitRootLogin set.

// rooted is newHost(name) with hardn.yml's root login line replaced by
// lines ("" for none), and sshd_config's PermitRootLogin has where given.
func rooted(t *testing.T, name, lines, has string) *runHost {
	t.Helper()
	h := newHost(t, name)
	if has != "" {
		main, err := h.ReadFile(context.Background(), sshd.MainConfig)
		if err != nil {
			t.Fatal(err)
		}
		kept := strings.ReplaceAll(string(main), "PermitRootLogin yes\n", "")
		h.sshFile(sshd.MainConfig, kept+"PermitRootLogin "+has+"\n", 0o644)
	}
	data, err := h.ReadFile(context.Background(), yml)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), rootNoYML) {
		t.Fatalf("%s: hardn.yml has no %q", name, rootNoYML)
	}
	return withYML(t, h.sshHost, strings.Replace(string(data), rootNoYML, lines, 1))
}

// rootWrite is the PermitRootLogin line the plan writes to 00-hardn.conf;
// "" where it writes none.
func rootWrite(r runall.Reading) string {
	if r.Plan == nil {
		return ""
	}
	for _, c := range r.Plan.Changes {
		if c.Target != sshd.HardnDropIn {
			continue
		}
		for _, l := range strings.Split(c.Diff, "\n") {
			if strings.HasPrefix(l, "+PermitRootLogin ") {
				return strings.TrimPrefix(l, "+PermitRootLogin ")
			}
		}
	}
	return ""
}

// TestRootLoginRow is decision 4 (a)'s table and §3's words: Run All only
// tightens root login. "no" and false set no from any other value; each
// middle value is set from yes alone, a host at no is stricter already,
// and one at the other middle value is left as it is; "yes", true and no
// line ask nothing, with no warning. A planned row is one write of
// 00-hardn.conf, lockout-risk: the revert timer is armed.
func TestRootLoginRow(t *testing.T) {
	const (
		no, pp, fco, yes = "no", "prohibit-password", "forced-commands-only", "yes"
		stricter         = "Stricter already: root login off"
	)
	line := func(v string) string { return "permitRootLogin: " + v + "\n" }
	for _, tt := range []struct {
		name, lines, has string
		kind             runall.Kind
		words, writes    string
	}{
		{"no, host yes", line(`"no"`), yes, runall.Planned, "Root login off", no},
		{"false, host yes", line("false"), yes, runall.Planned, "Root login off", no},
		{"no, host prohibit-password", line(`"no"`), pp, runall.Planned, "Root login off", no},
		{"false, host prohibit-password", line("false"), pp, runall.Planned, "Root login off", no},
		{"no, host forced-commands-only", line(`"no"`), fco, runall.Planned, "Root login off", no},
		{"no, host no", line(`"no"`), no, runall.AsAsked, runall.WordsAsked, ""},
		{"false, host no", line("false"), no, runall.AsAsked, runall.WordsAsked, ""},
		{"prohibit-password, host yes", line(`"prohibit-password"`), yes, runall.Planned, "Root key-only", pp},
		{"prohibit-password, host no", line(`"prohibit-password"`), no, runall.AsAsked, stricter, ""},
		{"prohibit-password, host the same", line("prohibit-password"), pp, runall.AsAsked, runall.WordsAsked, ""},
		{"prohibit-password, host forced-commands-only", line("prohibit-password"), fco, runall.AsAsked, "Left as it is: root forced commands only", ""},
		{"without-password, host yes", line("without-password"), yes, runall.Planned, "Root key-only", pp},
		{"forced-commands-only, host yes", line(`"forced-commands-only"`), yes, runall.Planned, "Root forced commands only", fco},
		{"forced-commands-only, host no", line("forced-commands-only"), no, runall.AsAsked, stricter, ""},
		{"forced-commands-only, host prohibit-password", line("forced-commands-only"), pp, runall.AsAsked, "Left as it is: root key-only", ""},
		{"forced-commands-only, host the same", line("forced-commands-only"), fco, runall.AsAsked, runall.WordsAsked, ""},
		{"yes, host yes", line(`"yes"`), yes, runall.NothingAsked, runall.WordsNothing, ""},
		{"yes, host no", line(`"yes"`), no, runall.NothingAsked, runall.WordsNothing, ""},
		{"true, host prohibit-password", line("true"), pp, runall.NothingAsked, runall.WordsNothing, ""},
		{"true, host yes", line("true"), yes, runall.NothingAsked, runall.WordsNothing, ""},
		{"the key left out, host yes", "", yes, runall.NothingAsked, runall.WordsNothing, ""},
		{"the key left out, host no", "", no, runall.NothingAsked, runall.WordsNothing, ""},
		// disableRootSSH, deprecated (decision 2 (a)).
		{"disableRootSSH true alone", "disableRootSSH: true\n", yes, runall.Planned, "Root login off", no},
		{"disableRootSSH true, permitRootLogin yes", "disableRootSSH: true\n" + line(`"yes"`), yes, runall.NothingAsked, runall.WordsNothing, ""},
		{"disableRootSSH true, permitRootLogin true", "disableRootSSH: true\n" + line("true"), yes, runall.NothingAsked, runall.WordsNothing, ""},
		{"disableRootSSH true, permitRootLogin prohibit-password", "disableRootSSH: true\n" + line("prohibit-password"), yes, runall.Planned, "Root key-only", pp},
		{"disableRootSSH false", "disableRootSSH: false\n", yes, runall.NothingAsked, runall.WordsNothing, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := rooted(t, "partial", tt.lines, tt.has)
			r := h.read(t, tt.name)
			rw, _ := r.Row(login)
			if rw.Kind != tt.kind || rw.Words != tt.words {
				t.Fatalf("%v %q (%s), want %v %q", rw.Kind, rw.Words, rw.Refusal, tt.kind, tt.words)
			}
			if got := rootWrite(r); got != tt.writes {
				t.Errorf("the plan writes PermitRootLogin %q, want %q", got, tt.writes)
			}
			if planned := tt.kind == runall.Planned; r.Lockout() != planned {
				t.Errorf("lockout-risk %v, want %v", r.Lockout(), planned)
			}
			if tt.kind == runall.Planned {
				var n int
				for _, c := range r.Plan.Changes {
					if c.Target == sshd.HardnDropIn {
						n++
					}
				}
				if n != 1 || len(r.Controls()) != 1 {
					t.Errorf("%d writes of 00-hardn.conf by %d controls, want one", n, len(r.Controls()))
				}
			}
			warned := strings.Contains(tt.lines, "disableRootSSH: true") || strings.Contains(tt.lines, "without-password")
			if deps := h.cfg.Deprecations(); (len(deps) > 0) != warned {
				t.Errorf("deprecations %v, want any %v", deps, warned)
			}
		})
	}
}

// TestRootLoginApplied: a planned value, applied, is what sshd -T shows.
func TestRootLoginApplied(t *testing.T) {
	for _, v := range []string{"no", "prohibit-password", "forced-commands-only"} {
		h := rooted(t, "partial", "permitRootLogin: "+v+"\n", "yes")
		r := h.read(t, v)
		if _, err := h.newEngine(nil).Apply(context.Background(), r.Plan); err != nil {
			t.Fatalf("%s: %v", v, err)
		}
		if out := h.sshd([]string{"sshd", "-T", "-f", sshd.MainConfig}).Stdout; !strings.Contains(out, "permitrootlogin "+v+"\n") {
			t.Errorf("%s: sshd -T after the apply:\n%s", v, out)
		}
	}
}

// TestRootLoginPVE: on Proxmox VE any value but "yes" is root key-only: a
// host at yes or forced-commands-only becomes prohibit-password, a host
// at no is left alone, and one at prohibit-password is as asked. "yes"
// and no line ask nothing.
func TestRootLoginPVE(t *testing.T) {
	for _, v := range []string{`"no"`, "false", "prohibit-password", "forced-commands-only"} {
		for _, tt := range []struct {
			has    string
			kind   runall.Kind
			writes string
		}{
			{"yes", runall.Planned, "prohibit-password"},
			{"forced-commands-only", runall.Planned, "prohibit-password"},
			{"no", runall.AsAsked, ""},
			{"prohibit-password", runall.AsAsked, ""},
		} {
			name := "pve9, " + v + ", host " + tt.has
			h := rooted(t, "pve9", "permitRootLogin: "+v+"\n", tt.has)
			r := h.read(t, name)
			rw, _ := r.Row(login)
			// §9: a host at no is as asked for "no", stricter already
			// for a middle value; one at prohibit-password is as asked.
			words := "Root key-only"
			if tt.kind == runall.AsAsked {
				words = runall.WordsAsked
				if middle := v == "prohibit-password" || v == "forced-commands-only"; middle && tt.has == "no" {
					words = "Stricter already: root login off"
				}
			}
			if rw.Kind != tt.kind || rw.Words != words {
				t.Errorf("%s: %v %q (%s), want %v %q", name, rw.Kind, rw.Words, rw.Refusal, tt.kind, words)
			}
			if got := rootWrite(r); got != tt.writes {
				t.Errorf("%s: the plan writes PermitRootLogin %q, want %q", name, got, tt.writes)
			}
			if r.Lockout() != (tt.kind == runall.Planned) {
				t.Errorf("%s: lockout-risk %v", name, r.Lockout())
			}
		}
	}
	for _, lines := range []string{"permitRootLogin: \"yes\"\n", "permitRootLogin: true\n", ""} {
		h := rooted(t, "pve9", lines, "yes")
		r := h.read(t, "pve9, "+lines)
		if rw, _ := r.Row(login); rw.Kind != runall.NothingAsked || rootWrite(r) != "" {
			t.Errorf("pve9, %q: %v %q, writes %q; want nothing asked", lines, rw.Kind, rw.Words, rootWrite(r))
		}
	}
}

// TestRootLoginKeyOnlyChecks is §7's first gap closed: prohibit-password
// off Proxmox VE is checked as Proxmox VE's root key-only is. A root
// session by key is planned, root's own key the way in kept, where "no"
// and "forced-commands-only" refuse it; a root session by password is
// refused; and with no key of root's an admin must be able to log in.
func TestRootLoginKeyOnlyChecks(t *testing.T) {
	const pp = "permitRootLogin: prohibit-password\n"
	// fresh: root alone, with a key, the session root's by key.
	h := rooted(t, "fresh", pp, "yes")
	r := h.read(t, "a root session by key")
	if rw, _ := r.Row(login); rw.Kind != runall.Planned || rw.Words != "Root key-only" || rootWrite(r) != "prohibit-password" {
		t.Errorf("a root session by key: %v %q (%s), writes %q; want planned", rw.Kind, rw.Words, rw.Refusal, rootWrite(r))
	}
	for _, v := range []string{`"no"`, "forced-commands-only"} {
		h := rooted(t, "fresh", "permitRootLogin: "+v+"\n", "yes")
		if rw, _ := h.read(t, v).Row(login); rw.Kind != runall.Refused || !errors.Is(rw.Err, sshchange.ErrRootSession) {
			t.Errorf("a root session, %s asked: %v (%v), want ErrRootSession", v, rw.Kind, rw.Err)
		}
	}
	// The same session by password.
	h = rooted(t, "fresh", pp, "yes")
	h.sshFile(sshd.MainConfig, sshd.IncludeLine+"\n\nKbdInteractiveAuthentication no\nPasswordAuthentication yes\nUsePAM yes\nPermitRootLogin yes\n", 0o644)
	h.withLog("password", "root", 1)
	if rw, _ := h.read(t, "a root session by password").Row(login); rw.Kind != runall.Refused || !errors.Is(rw.Err, sshchange.ErrRootPasswordSession) ||
		!strings.Contains(rw.Refusal, "Making root key-only would close the way you came in") {
		t.Errorf("a root session by password: %v (%v) %q, want ErrRootPasswordSession", rw.Kind, rw.Err, rw.Refusal)
	}
	// partial: george's session, an admin with a key; root has no key.
	h = rooted(t, "partial", pp, "yes")
	if err := h.Remove(context.Background(), "/root/.ssh/authorized_keys"); err != nil {
		t.Fatal(err)
	}
	r = h.read(t, "no key of root's, an admin")
	if rw, _ := r.Row(login); rw.Kind != runall.Planned || rootWrite(r) != "prohibit-password" {
		t.Errorf("no key of root's, an admin able: %v (%s), want planned", rw.Kind, rw.Refusal)
	}
	// george-no-sudo: no admin besides root, and root with no key.
	h = rooted(t, "george-no-sudo", pp, "yes")
	if err := h.Remove(context.Background(), "/root/.ssh/authorized_keys"); err != nil {
		t.Fatal(err)
	}
	if rw, _ := h.read(t, "no key of root's, no admin").Row(login); rw.Kind != runall.Refused || !errors.Is(rw.Err, sshchange.ErrNoAdmin) {
		t.Errorf("no key of root's, no admin: %v (%v), want ErrNoAdmin", rw.Kind, rw.Err)
	}
	// With root's key there, root is the way in kept: no admin is needed.
	h = rooted(t, "george-no-sudo", pp, "yes")
	if rw, _ := h.read(t, "root's key, no admin").Row(login); rw.Kind != runall.Planned {
		t.Errorf("root's key, no admin: %v (%s), want planned", rw.Kind, rw.Refusal)
	}
}

// TestRootLoginMatch is §7's second gap closed: a Match block's
// PermitRootLogin is compared with the value asked, not with no. One that
// lets in no more than the value asked does not refuse; one that lets in
// more does.
func TestRootLoginMatch(t *testing.T) {
	block := func(v string) string { return "Match Address 192.0.2.0/24\n    PermitRootLogin " + v + "\n" }
	for _, tt := range []struct {
		asked, match string
		refused      bool
	}{
		{"prohibit-password", "prohibit-password", false},
		{"prohibit-password", "forced-commands-only", false},
		{"prohibit-password", "no", false},
		{"prohibit-password", "yes", true},
		{`"no"`, "prohibit-password", true},
		{`"no"`, "forced-commands-only", true},
		{`"no"`, "no", false},
		{"forced-commands-only", "forced-commands-only", false},
		{"forced-commands-only", "prohibit-password", true},
		{"forced-commands-only", "yes", true},
	} {
		name := tt.asked + ", Match " + tt.match
		h := rooted(t, "partial", "permitRootLogin: "+tt.asked+"\n", "yes")
		h.sshFile(sshd.DropInDir+"/20-site.conf", block(tt.match), 0o644)
		rw, _ := h.read(t, name).Row(login)
		switch {
		case tt.refused && (rw.Kind != runall.Refused || !errors.Is(rw.Err, sshchange.ErrMatchMore)):
			t.Errorf("%s: %v (%v), want ErrMatchMore", name, rw.Kind, rw.Err)
		case !tt.refused && rw.Kind != runall.Planned:
			t.Errorf("%s: %v (%s), want planned", name, rw.Kind, rw.Refusal)
		}
	}
	// On Proxmox VE the block is compared with prohibit-password, the
	// value written, whatever is asked (§9). A block's no or
	// forced-commands-only is refused by Proxmox VE's own rule: root's
	// key login is kept (§6).
	for _, asked := range []string{`"no"`, "prohibit-password", "forced-commands-only"} {
		for _, tt := range []struct {
			match string
			err   error
		}{{"prohibit-password", nil}, {"yes", sshchange.ErrMatchMore}, {"no", steps.ErrProxmoxRoot}, {"forced-commands-only", steps.ErrProxmoxRoot}} {
			name := "pve9, " + asked + ", Match " + tt.match
			h := rooted(t, "pve9", "permitRootLogin: "+asked+"\n", "yes")
			h.sshFile(sshd.DropInDir+"/20-site.conf", block(tt.match), 0o644)
			r := h.read(t, name)
			rw, _ := r.Row(login)
			switch {
			case tt.err != nil && (rw.Kind != runall.Refused || !errors.Is(rw.Err, tt.err) || rootWrite(r) != ""):
				t.Errorf("%s: %v (%v), writes %q; want %v", name, rw.Kind, rw.Err, rootWrite(r), tt.err)
			case tt.err == nil && (rw.Kind != runall.Planned || rootWrite(r) != "prohibit-password"):
				t.Errorf("%s: %v (%s), writes %q; want prohibit-password planned", name, rw.Kind, rw.Refusal, rootWrite(r))
			}
		}
	}
}

// TestRootLoginWithAllowedUsers: with sshAllowedUsers in the same run,
// one write holds both lines, PermitRootLogin with the value asked, and
// the change is titled for both.
func TestRootLoginWithAllowedUsers(t *testing.T) {
	for _, tt := range []struct{ asked, has, writes, title string }{
		{`"no"`, "yes", "no", "Allow george alone, root login off"},
		{"prohibit-password", "yes", "prohibit-password", "Allow george alone, root key-only"},
		{"forced-commands-only", "yes", "forced-commands-only", "Allow george alone, root forced commands"},
	} {
		h := rooted(t, "partial", "permitRootLogin: "+tt.asked+"\nsshAllowedUsers: [george]\n", tt.has)
		r := h.read(t, tt.asked)
		lg, _ := r.Row(login)
		al, _ := r.Row(allowed)
		if _, ok := lg.Control.(sshchange.LoginUsers); !ok || lg.Kind != runall.Planned || al.Kind != runall.Planned || al.With != login || len(r.Controls()) != 1 {
			t.Fatalf("%s: SSH Login %v %T (%s); Allowed Users %v with %q", tt.asked, lg.Kind, lg.Control, lg.Refusal, al.Kind, al.With)
		}
		var n int
		for _, c := range r.Plan.Changes {
			if c.Target == sshd.HardnDropIn {
				n++
			}
		}
		c := write(t, r)
		if n != 1 || !strings.Contains(c.Diff, "+AllowUsers george\n") || !strings.Contains(c.Diff, "+PermitRootLogin "+tt.writes+"\n") {
			t.Errorf("%s: %d writes of 00-hardn.conf:\n%s", tt.asked, n, c.Diff)
		}
		if c.Title != tt.title {
			t.Errorf("%s: the change is titled %q, want %q", tt.asked, c.Title, tt.title)
		}
		if got := stages(r.Plan); !slices.Equal(got, []engine.Stage{engine.StageFiles, engine.StageReload, engine.StageVerify}) {
			t.Errorf("%s: stages %v", tt.asked, got)
		}
	}
	// A middle value on a host at no: the list alone is written.
	h := rooted(t, "partial", "permitRootLogin: prohibit-password\nsshAllowedUsers: [george]\n", "no")
	r := h.read(t, "the list alone")
	if lg, _ := r.Row(login); lg.Kind != runall.AsAsked || rootWrite(r) != "" || !strings.Contains(write(t, r).Diff, "+AllowUsers george\n") {
		t.Errorf("a host at no: SSH Login %v %q, writes PermitRootLogin %q", lg.Kind, lg.Words, rootWrite(r))
	}
}

// TestRootLoginMatchNoChange: where nothing is planned the row reads the
// Match blocks too, as a planned change does (§6, fixed 2026-11-29). A
// block that lets root in more than the value asked refuses the row, in
// the planned change's code and words, naming the block and its file; one
// that lets in no more leaves the row's words. On Proxmox VE the block is
// compared with prohibit-password. Rows that ask nothing are not checked.
func TestRootLoginMatchNoChange(t *testing.T) {
	const (
		no, pp, fco, yes = "no", "prohibit-password", "forced-commands-only", "yes"
		stricter         = "Stricter already: root login off"
		refusal          = "Match Address 10.0.0.0/24, in 20-site.conf, lets more in for some connections, and hardn's setting wouldn't change that. Change it there first."
	)
	for _, tt := range []struct {
		host, asked, has, match string
		kind                    runall.Kind
		words                   string
	}{
		{"partial", no, no, yes, runall.Refused, ""},
		{"partial", pp, no, yes, runall.Refused, ""},
		{"partial", fco, no, yes, runall.Refused, ""},
		{"partial", pp, pp, yes, runall.Refused, ""},
		{"partial", no, no, pp, runall.Refused, ""},
		{"partial", fco, no, pp, runall.Refused, ""},
		{"partial", fco, pp, yes, runall.Refused, ""},
		{"partial", pp, no, pp, runall.AsAsked, stricter},
		{"partial", pp, no, fco, runall.AsAsked, stricter},
		{"partial", pp, pp, pp, runall.AsAsked, runall.WordsAsked},
		{"partial", pp, fco, no, runall.AsAsked, "Left as it is: root forced commands only"},
		{"partial", no, no, no, runall.AsAsked, runall.WordsAsked},
		{"partial", no, no, "", runall.AsAsked, runall.WordsAsked},
		{"partial", pp, no, "", runall.AsAsked, stricter},
		{"partial", yes, no, yes, runall.NothingAsked, runall.WordsNothing},
		{"partial", "", no, yes, runall.NothingAsked, runall.WordsNothing},
		{"pve9", no, pp, yes, runall.Refused, ""},
		{"pve9", fco, pp, yes, runall.Refused, ""},
		{"pve9", no, no, yes, runall.Refused, ""},
		{"pve9", no, pp, pp, runall.AsAsked, runall.WordsAsked},
		{"pve9", no, no, pp, runall.AsAsked, runall.WordsAsked},
		{"pve9", pp, no, pp, runall.AsAsked, stricter},
	} {
		name := tt.host + ", " + tt.asked + " asked, host " + tt.has + ", Match " + tt.match
		lines := ""
		if tt.asked != "" {
			lines = "permitRootLogin: \"" + tt.asked + "\"\n"
		}
		h := rooted(t, tt.host, lines, tt.has)
		if tt.match != "" {
			h.sshFile(sshd.DropInDir+"/20-site.conf", "Match Address 10.0.0.0/24\n    PermitRootLogin "+tt.match+"\n", 0o644)
		}
		r := h.read(t, name)
		rw, _ := r.Row(login)
		if tt.kind != runall.Refused {
			if rw.Kind != tt.kind || rw.Words != tt.words {
				t.Errorf("%s: %v %q (%s), want %v %q", name, rw.Kind, rw.Words, rw.Refusal, tt.kind, tt.words)
			}
			continue
		}
		var rf *steps.Refusal
		if rw.Kind != runall.Refused || !errors.Is(rw.Err, sshchange.ErrMatchMore) || !errors.As(rw.Err, &rf) || rf.Code != "SSH_MATCH_LETS_MORE" || rw.Refusal != refusal {
			t.Errorf("%s: %v %q (%v) %q, want refused, SSH_MATCH_LETS_MORE", name, rw.Kind, rw.Words, rw.Err, rw.Refusal)
		}
		if r.Err != nil || rootWrite(r) != "" {
			t.Errorf("%s: Apply all refused %v, writes PermitRootLogin %q; want neither", name, r.Err, rootWrite(r))
		}
	}
	// With sshAllowedUsers in the same run the list is still planned, alone.
	h := rooted(t, "partial", "permitRootLogin: \"no\"\nsshAllowedUsers: [george]\n", no)
	h.sshFile(sshd.DropInDir+"/20-site.conf", "Match Address 10.0.0.0/24\n    PermitRootLogin yes\n", 0o644)
	r := h.read(t, "the list beside a refused row")
	lg, _ := r.Row(login)
	al, _ := r.Row(allowed)
	if lg.Kind != runall.Refused || !errors.Is(lg.Err, sshchange.ErrMatchMore) || al.Kind != runall.Planned || al.With != "" || r.Err != nil {
		t.Fatalf("SSH Login %v (%v); Allowed Users %v with %q; Apply all %v", lg.Kind, lg.Err, al.Kind, al.With, r.Err)
	}
	if _, ok := al.Control.(sshchange.Users); !ok || rootWrite(r) != "" || !strings.Contains(write(t, r).Diff, "+AllowUsers george\n") {
		t.Errorf("Allowed Users plans %T, writes PermitRootLogin %q", al.Control, rootWrite(r))
	}
}
