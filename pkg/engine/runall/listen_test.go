package runall_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	fwctl "github.com/abbott/hardn/pkg/engine/controls/firewall"
	"github.com/abbott/hardn/pkg/engine/controls/sshchange"
	"github.com/abbott/hardn/pkg/engine/controls/users"
	"github.com/abbott/hardn/pkg/engine/runall"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/host/sshd"
)

// Run All's Listen Address row (_internal/docs/engineering/engine/design-ssh-listen-address.md
// §3 and §4), on the hosts of hosts_test.go with sshListenAddress added to
// their hardn.yml. Each host's session came in through 192.0.2.20, one of
// its addresses (hostAddrs).

const listenRow = sshchange.ListenID

// TestListenRow: the row is listed after SSH Port where the file has the
// key with an address, and not otherwise; its words for the list narrowed,
// as asked and left as it is, and its refusals.
func TestListenRow(t *testing.T) {
	for _, data := range []string{"", "sshListenAddress:\n", "sshListenAddress: []\n"} {
		cfg := config.DefaultConfig()
		if err := yaml.Unmarshal([]byte(data), cfg); err != nil {
			t.Fatal(err)
		}
		if ids := runall.IDsFor(cfg); slices.Contains(ids, listenRow) {
			t.Errorf("%q: rows %q", data, ids)
		}
	}
	cfg := config.DefaultConfig()
	if err := yaml.Unmarshal([]byte("sshListenAddress: 192.0.2.20\nsshAllowedUsers: [george]\n"), cfg); err != nil {
		t.Fatal(err)
	}
	ids := runall.IDsFor(cfg)
	if i := slices.Index(ids, listenRow); i < 1 || ids[i-1] != port || ids[i+1] != allowed {
		t.Errorf("rows %q: Listen Address goes after SSH Port, before Allowed Users", ids)
	}
	if cs := runall.Checked(cfg); !slices.ContainsFunc(cs, func(c engine.Control) bool { return c.ID() == listenRow }) {
		t.Error("Checked lacks the row's control")
	}
	for _, tt := range []struct {
		name, host, more, dropIn string
		kind                     runall.Kind
		words                    string
		refusal                  error
		lines                    []string // the ListenAddress lines the plan writes
	}{
		{name: "one address", host: "partial", more: "sshListenAddress: 192.0.2.20\n", kind: runall.Planned, words: "Listen on 192.0.2.20 alone",
			lines: []string{"+ListenAddress 192.0.2.20"}},
		{name: "a list", host: "partial", more: "sshListenAddress: [192.0.2.20, \"2001:db8::20\"]\n", kind: runall.Planned, words: "Listen on 192.0.2.20, 2001:db8::20",
			lines: []string{"+ListenAddress 192.0.2.20", "+ListenAddress 2001:db8::20"}},
		{name: "v0.3.x's 0.0.0.0, IPv4 alone", host: "partial", more: "sshListenAddress: 0.0.0.0\n", kind: runall.Planned, words: "Listen on 0.0.0.0 alone",
			lines: []string{"+ListenAddress 0.0.0.0"}},
		{name: "as asked", host: "partial", more: "sshListenAddress: 192.0.2.20\n", dropIn: hardnHead + "ListenAddress 192.0.2.20\n", kind: runall.AsAsked,
			words: runall.WordsAsked},
		{name: "every address asked, as asked", host: "partial", more: "sshListenAddress: [0.0.0.0, \"::\"]\n", kind: runall.AsAsked, words: runall.WordsAsked},
		{name: "sshd on fewer than asked", host: "partial", more: "sshListenAddress: [192.0.2.20, 192.0.2.21]\n", dropIn: hardnHead + "ListenAddress 192.0.2.20\n",
			kind: runall.AsAsked, words: "Left as it is: 192.0.2.20"},
		{name: "sshd on one inside and one outside the list, one of it missing: never widened", host: "partial",
			more: "sshListenAddress: [192.0.2.20, \"2001:db8::20\"]\n", dropIn: hardnHead + "ListenAddress 192.0.2.20\nListenAddress 192.0.2.21\n",
			kind: runall.AsAsked, words: "Left as it is: 192.0.2.20, 192.0.2.21"},
		{name: "Proxmox VE", host: "pve9", more: "sshListenAddress: 192.0.2.20\n", kind: runall.AsAsked, words: "Left as it is: all addresses"},
		{name: "the session's own address left out", host: "partial", more: "sshListenAddress: 192.0.2.21\n", kind: runall.Refused, refusal: steps.ErrListenSession},
		{name: "an address that is not the host's", host: "partial", more: "sshListenAddress: [192.0.2.20, 198.51.100.7]\n", kind: runall.Refused,
			refusal: steps.ErrListenNotOnHost},
		{name: "sshd_config sets it too", host: "partial", more: "sshListenAddress: 192.0.2.20\n", dropIn: "main", kind: runall.Refused,
			refusal: sshchange.ErrListenElsewhere},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newHost(t, tt.host)
			switch tt.dropIn {
			case "":
			case "main":
				h.sshFile(sshd.MainConfig, debianMain+"ListenAddress 0.0.0.0\n", 0o644)
			default:
				h.sshFile(sshd.HardnDropIn, tt.dropIn, 0o644)
			}
			h.boot()
			data, _ := h.ReadFile(context.Background(), yml)
			// Root login and the firewall asked for nothing: the row alone.
			h = withYML(t, h.sshHost, strings.NewReplacer(rootNoYML, "", "enableUfwSshPolicy: true", "enableUfwSshPolicy: false").Replace(string(data))+tt.more)
			r := h.read(t, tt.host)
			rw, ok := r.Row(listenRow)
			if !ok || rw.Title != "Listen Address" {
				t.Fatalf("row %v, title %q", ok, rw.Title)
			}
			if rw.Kind != tt.kind || (tt.words != "" && rw.Words != tt.words) {
				t.Errorf("%v %q (%s), want %v %q", rw.Kind, rw.Words, rw.Refusal, tt.kind, tt.words)
			}
			if tt.refusal != nil && (!errors.Is(rw.Err, tt.refusal) || rw.Refusal == "") {
				t.Errorf("refused by %v (%q), want %v", rw.Err, rw.Refusal, tt.refusal)
			}
			if len(tt.lines) == 0 {
				return
			}
			c := write(t, r)
			for _, l := range tt.lines {
				if !strings.Contains(c.Diff, l+"\n") {
					t.Errorf("the write:\n%s\nwant %s", c.Diff, l)
				}
			}
			if !r.Lockout() || c.Title != rw.Words {
				t.Errorf("lockout %v, the write's title %q, the row's words %q", r.Lockout(), c.Title, rw.Words)
			}
		})
	}
}

// TestListenOneWrite: the listen address, root login off and the allowed
// users, all planned, are SSH Login's one control and one write of
// 00-hardn.conf, with one reload and one check; the other two rows are
// planned by it. With root login not asked, Allowed Users' has the
// control. Applied, sshd -T shows each.
func TestListenOneWrite(t *testing.T) {
	ctx := context.Background()
	h := keyed(t, "partial", "sshAllowedUsers: [george]\nsshListenAddress: 192.0.2.20\n", "")
	in := h.input()
	two := []engine.Control{runall.Asked(in, login).Control, runall.Asked(in, listenRow).Control}
	if p, err := h.newEngine(nil).Plan(ctx, two, h.cfg); err != nil || len(p.Refused) == 0 || !errors.Is(p.Refused[0], engine.ErrConflict) {
		t.Fatalf("root login off and the address as two controls: %v; want ErrConflict, the rule's premise", err)
	}
	r := h.read(t, "partial")
	lg, _ := r.Row(login)
	al, _ := r.Row(allowed)
	ls, _ := r.Row(listenRow)
	if _, ok := lg.Control.(sshchange.OneWrite); !ok || lg.Kind != runall.Planned {
		t.Fatalf("SSH Login %v %T", lg.Kind, lg.Control)
	}
	for _, rw := range []runall.Row{al, ls} {
		if rw.Kind != runall.Planned || rw.Control != nil || rw.With != login {
			t.Errorf("%s %v, control %v, with %q", rw.Title, rw.Kind, rw.Control, rw.With)
		}
	}
	if r.Refusal != "" || !r.Lockout() || len(r.Controls()) != 1 {
		t.Fatalf("refusal %q, lockout %v, %d controls", r.Refusal, r.Lockout(), len(r.Controls()))
	}
	var n int
	for _, c := range r.Plan.Changes {
		if c.Target == sshd.HardnDropIn {
			n++
		}
	}
	c := write(t, r)
	for _, l := range []string{"+AllowUsers george\n", "+PermitRootLogin no\n", "+ListenAddress 192.0.2.20\n"} {
		if n != 1 || !strings.Contains(c.Diff, l) {
			t.Errorf("%d writes of 00-hardn.conf, want %q in:\n%s", n, l, c.Diff)
		}
	}
	if got := stages(r.Plan); !slices.Equal(got, []engine.Stage{engine.StageFiles, engine.StageReload, engine.StageVerify}) {
		t.Errorf("stages %v", got)
	}
	if _, err := h.newEngine(nil).Apply(ctx, r.Plan); err != nil {
		t.Fatal(err)
	}
	out := h.sshd([]string{"sshd", "-T", "-f", sshd.MainConfig}).Stdout
	for _, l := range []string{"allowusers george\n", "permitrootlogin no\n", "listenaddress 192.0.2.20:22\n"} {
		if !strings.Contains(out, l) || strings.Contains(out, "listenaddress 0.0.0.0") {
			t.Errorf("sshd -T after the apply lacks %q, or keeps 0.0.0.0:\n%s", l, out)
		}
	}

	// Root login not asked: the list's row has the control.
	h = keyed(t, "partial", "sshAllowedUsers: [george]\nsshListenAddress: 192.0.2.20\n", "")
	data, _ := h.ReadFile(ctx, yml)
	h = withYML(t, h.sshHost, strings.Replace(string(data), rootNoYML, "", 1))
	r = h.read(t, "partial")
	al, _ = r.Row(allowed)
	ls, _ = r.Row(listenRow)
	if _, ok := al.Control.(sshchange.OneWrite); !ok || ls.Kind != runall.Planned || ls.Control != nil || ls.With != allowed || len(r.Controls()) != 1 || r.Refusal != "" {
		t.Errorf("Allowed Users %T; Listen Address %v, with %q; %d controls, refusal %q", al.Control, ls.Kind, ls.With, len(r.Controls()), r.Refusal)
	}
}

// TestListenWaits: the row waits behind the firewall, as root login off
// does, and a user created beside it is only warned of, not added to the
// list in a second write of sshd's file.
func TestListenWaits(t *testing.T) {
	h := keyed(t, "ufw-inactive", "sshListenAddress: 192.0.2.20\n", "")
	r := h.read(t, "ufw-inactive")
	fw, _ := r.Row(fwctl.ID)
	ls, _ := r.Row(listenRow)
	if fw.Kind != runall.Planned || ls.Kind != runall.Later || ls.Words != runall.WordsAfterFirewall || ls.Control != nil {
		t.Errorf("Firewall %v; Listen Address %v %q", fw.Kind, ls.Kind, ls.Words)
	}
	if r.Refusal != "" {
		t.Errorf("refusal %q", r.Refusal)
	}

	h = keyed(t, "new-admin", "sshListenAddress: 192.0.2.20\n", "")
	data, _ := h.ReadFile(context.Background(), yml)
	h = withYML(t, h.sshHost, strings.Replace(string(data), rootNoYML, "", 1))
	r = h.read(t, "new-admin")
	us, _ := r.Row(users.ID)
	ls, _ = r.Row(listenRow)
	c, ok := us.Control.(sshchange.Create)
	if !ok || !c.WarnOnly || ls.Kind != runall.Planned || r.Refusal != "" {
		t.Errorf("User %T (warn only %v); Listen Address %v; refusal %q", us.Control, c.WarnOnly, ls.Kind, r.Refusal)
	}
}
