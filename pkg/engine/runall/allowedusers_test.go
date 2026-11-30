package runall_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	fwctl "github.com/abbott/hardn/pkg/engine/controls/firewall"
	"github.com/abbott/hardn/pkg/engine/controls/sshchange"
	"github.com/abbott/hardn/pkg/engine/controls/users"
	"github.com/abbott/hardn/pkg/engine/runall"
	"github.com/abbott/hardn/pkg/host/sshd"
)

// Run All's Allowed Users row (_internal/docs/engineering/engine/design-allowed-users.md, R4, B3,
// B4 and B5), on the hosts of hosts_test.go with sshAllowedUsers added to
// their hardn.yml.

const (
	allowed   = sshchange.UsersID
	hardnHead = "# Managed by hardn.\n# Set by hardn:\n"
)

// keyed is newHost(name) with more appended to its hardn.yml, and
// 00-hardn.conf as dropIn where given.
func keyed(t *testing.T, name, more, dropIn string) *runHost {
	t.Helper()
	h := newHost(t, name)
	if dropIn != "" {
		h.sshFile(sshd.HardnDropIn, dropIn, 0o644)
	}
	data, err := h.ReadFile(context.Background(), yml)
	if err != nil {
		t.Fatal(err)
	}
	return withYML(t, h.sshHost, string(data)+more)
}

// write is the one plan's change of 00-hardn.conf.
func write(t *testing.T, r runall.Reading) engine.Change {
	t.Helper()
	if r.Plan == nil {
		t.Fatalf("no plan (refusal %q)", r.Refusal)
	}
	i := slices.IndexFunc(r.Plan.Changes, func(c engine.Change) bool { return c.Target == sshd.HardnDropIn })
	if i < 0 {
		t.Fatalf("no change of %s in the plan", sshd.HardnDropIn)
	}
	return r.Plan.Changes[i]
}

// TestAllowedUsersRow: the row is listed after SSH Port where the key
// names someone, and not otherwise; its words for a list started, names
// added, names sshd has besides, and its refusals.
func TestAllowedUsersRow(t *testing.T) {
	if ids := runall.IDsFor(&config.Config{}); slices.Contains(ids, allowed) {
		t.Errorf("no key: rows %q", ids)
	}
	ids := runall.IDsFor(&config.Config{SshAllowedUsers: config.AllowedUsers{"george"}})
	if i := slices.Index(ids, allowed); i < 1 || ids[i-1] != port {
		t.Errorf("rows %q: Allowed Users goes after SSH Port", ids)
	}
	for _, tt := range []struct {
		name, host, more, dropIn string
		kind                     runall.Kind
		words                    string
		refusal                  error
		line                     string // the AllowUsers line the plan writes
		none                     bool   // hardn.yml lists no user
	}{
		{name: "no list: the key and the user listed, as asked", host: "partial", more: "sshAllowedUsers: [alice]\n", kind: runall.Planned, words: "Allow alice, george", line: "+AllowUsers alice george"},
		{name: "one name", host: "partial", more: "sshAllowedUsers: [george]\n", kind: runall.Planned, words: "Allow george alone", line: "+AllowUsers george"},
		{name: "names added", host: "partial", more: "sshAllowedUsers: [alice]\n", dropIn: hardnHead + "AllowUsers george\n", kind: runall.Planned, words: "Add alice",
			line: "+AllowUsers george alice"},
		{name: "a name sshd has stays, said", host: "partial", more: "sshAllowedUsers: [alice]\n", dropIn: hardnHead + "AllowUsers george deploy\n", kind: runall.Planned,
			words: "Add alice; sshd also allows deploy", line: "+AllowUsers george deploy alice"},
		{name: "as asked, a name more", host: "partial", more: "sshAllowedUsers: [george]\n", dropIn: hardnHead + "AllowUsers george deploy\n", kind: runall.AsAsked,
			words: "sshd also allows deploy"},
		{name: "as asked", host: "partial", more: "sshAllowedUsers: [george]\n", dropIn: hardnHead + "AllowUsers george\n", kind: runall.AsAsked, words: runall.WordsAsked},
		{name: "an entry that is no name", host: "partial", more: "sshAllowedUsers: [\"deploy*\"]\n", kind: runall.Refused, refusal: config.ErrAllowedUsers},
		{name: "a name alone, no list", host: "partial", more: "sshAllowedUsers: george\n", kind: runall.Refused, refusal: config.ErrAllowedUsers},
		{name: "a pattern in hardn's line", host: "partial", more: "sshAllowedUsers: [george]\n", dropIn: hardnHead + "AllowUsers george@10.0.0.0/8\n", kind: runall.Refused,
			refusal: sshchange.ErrUsersPattern},
		{name: "the session's user left out", host: "george-no-sudo", more: "sshAllowedUsers: [alice]\n", none: true, kind: runall.Refused, refusal: sshchange.ErrUsersSession},
	} {
		t.Run(tt.name, func(t *testing.T) {
			more := tt.more
			h := newHost(t, tt.host)
			if tt.dropIn != "" {
				h.sshFile(sshd.HardnDropIn, tt.dropIn, 0o644)
			}
			data, _ := h.ReadFile(context.Background(), yml)
			if tt.none {
				data = []byte(noUsers(string(data)))
			}
			h = withYML(t, h.sshHost, string(data)+more)
			r := h.read(t, tt.host)
			rw, ok := r.Row(allowed)
			if !ok || rw.Title != "Allowed Users" {
				t.Fatalf("row %v, title %q", ok, rw.Title)
			}
			if rw.Kind != tt.kind || (tt.words != "" && rw.Words != tt.words) {
				t.Errorf("%v %q (%s), want %v %q", rw.Kind, rw.Words, rw.Refusal, tt.kind, tt.words)
			}
			if tt.refusal != nil && (!errors.Is(rw.Err, tt.refusal) || rw.Refusal == "") {
				t.Errorf("refused by %v (%q), want %v", rw.Err, rw.Refusal, tt.refusal)
			}
			if tt.line != "" {
				if c := write(t, r); !strings.Contains(c.Diff, tt.line+"\n") || strings.Contains(c.Diff, "\n-AllowUsers") && !strings.Contains(c.Diff, "\n+AllowUsers") {
					t.Errorf("the write:\n%s\nwant %s", c.Diff, tt.line)
				}
			}
		})
	}
}

// TestAllowedUsersOneWrite is B4: root login off and the allowed users,
// both planned, are SSH Login's one control and one write of
// 00-hardn.conf, with one reload and one check; the Allowed Users row is
// planned by it. Applied, sshd -T shows both.
func TestAllowedUsersOneWrite(t *testing.T) {
	ctx := context.Background()
	h := keyed(t, "partial", "sshAllowedUsers: [george]\n", "")
	in := h.input()
	two := []engine.Control{runall.Asked(in, login).Control, runall.Asked(in, allowed).Control}
	if p, err := h.newEngine(nil).Plan(ctx, two, h.cfg); err != nil || len(p.Refused) == 0 || !errors.Is(p.Refused[0], engine.ErrConflict) {
		t.Fatalf("root login off and the list as two controls: %v; want ErrConflict, the rule's premise", err)
	}
	r := h.read(t, "partial")
	lg, _ := r.Row(login)
	al, _ := r.Row(allowed)
	if _, ok := lg.Control.(sshchange.LoginUsers); !ok || lg.Kind != runall.Planned || al.Kind != runall.Planned || al.Control != nil || al.With != login {
		t.Fatalf("SSH Login %v %T; Allowed Users %v, control %v, with %q", lg.Kind, lg.Control, al.Kind, al.Control, al.With)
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
	if n != 1 || !strings.Contains(c.Diff, "+AllowUsers george\n") || !strings.Contains(c.Diff, "+PermitRootLogin no\n") {
		t.Errorf("%d writes of 00-hardn.conf:\n%s", n, c.Diff)
	}
	if got := stages(r.Plan); !slices.Equal(got, []engine.Stage{engine.StageFiles, engine.StageReload, engine.StageVerify}) {
		t.Errorf("stages %v", got)
	}
	if _, err := h.newEngine(nil).Apply(ctx, r.Plan); err != nil {
		t.Fatal(err)
	}
	out := h.sshd([]string{"sshd", "-T", "-f", sshd.MainConfig}).Stdout
	if !strings.Contains(out, "allowusers george\n") || !strings.Contains(out, "permitrootlogin no\n") {
		t.Errorf("sshd -T after the apply:\n%s", out)
	}
}

// TestAllowedUsersWithCreate: the user this run creates is in the list
// the same plan writes (B3), root login off with it, proven on george, the
// admin there; one plan, accounts first. On a host with root alone the
// list waits for the user: no account there proves it.
func TestAllowedUsersWithCreate(t *testing.T) {
	h := keyed(t, "new-admin", "sshAllowedUsers: [george]\n", "")
	r := h.read(t, "new-admin")
	us, _ := r.Row(users.ID)
	al, _ := r.Row(allowed)
	if _, plain := us.Control.(users.Admin); !plain || us.Kind != runall.Planned || al.Kind != runall.Planned || al.Words != "Allow george, carol" {
		t.Fatalf("User %v %T; Allowed Users %v %q (%s)", us.Kind, us.Control, al.Kind, al.Words, al.Refusal)
	}
	c := write(t, r)
	if !strings.Contains(c.Diff, "+AllowUsers george carol\n") || !strings.Contains(c.Diff, "+PermitRootLogin no\n") {
		t.Errorf("the write:\n%s", c.Diff)
	}
	for _, f := range c.Findings {
		if f.Code == sshchange.CodeUsersNoAccount {
			t.Errorf("carol, created by this plan, is warned of: %v", f)
		}
	}
	if got := stages(r.Plan); !slices.Equal(got, []engine.Stage{engine.StageAccounts, engine.StageFiles, engine.StageReload, engine.StageVerify}) || r.Refusal != "" {
		t.Errorf("stages %v, refusal %q", got, r.Refusal)
	}

	h = keyed(t, "fresh", "sshAllowedUsers: [george]\n", "")
	r = h.read(t, "fresh")
	us, _ = r.Row(users.ID)
	al, _ = r.Row(allowed)
	if us.Kind != runall.Planned || al.Kind != runall.Later || al.Words != runall.WordsAfterUser || al.Refusal != "" {
		t.Errorf("root alone: User %v; Allowed Users %v %q (%s)", us.Kind, al.Kind, al.Words, al.Refusal)
	}
	if r.Lockout() || r.Refusal != "" {
		t.Errorf("root alone: lockout %v, refusal %q", r.Lockout(), r.Refusal)
	}
}

// TestAllowedUsersLater: the list waits behind the firewall, as root login
// off does.
func TestAllowedUsersLater(t *testing.T) {
	h := keyed(t, "ufw-inactive", "sshAllowedUsers: [george]\n", "")
	r := h.read(t, "ufw-inactive")
	fw, _ := r.Row(fwctl.ID)
	al, _ := r.Row(allowed)
	if fw.Kind != runall.Planned || al.Kind != runall.Later || al.Words != runall.WordsAfterFirewall || r.Refusal != "" {
		t.Errorf("Firewall %v; Allowed Users %v %q; refusal %q", fw.Kind, al.Kind, al.Words, r.Refusal)
	}
}

// TestCreateRowAllowed is B5 for Run All's user with no key asked: where
// hardn's list is in force the new user joins it in the same plan, unless
// another planned row changes sshd, when the plan says the user isn't in
// Allowed Users.
func TestCreateRowAllowed(t *testing.T) {
	h := keyed(t, "new-admin", "", hardnHead+"AllowUsers george\n")
	r := h.read(t, "new-admin")
	us, _ := r.Row(users.ID)
	if c, ok := us.Control.(sshchange.Create); !ok || !c.WarnOnly || c.Save != nil {
		t.Fatalf("root login off planned too: User's control %#v", us.Control)
	}
	i := slices.IndexFunc(r.Plan.Changes, func(c engine.Change) bool { return c.ID == users.ChangeFor(users.ChangeCreate, "carol") })
	if i < 0 || !slices.ContainsFunc(r.Plan.Changes[i].Findings, func(f engine.Finding) bool { return f.Detail == "carol isn't in Allowed Users" }) {
		t.Errorf("no finding that carol isn't in Allowed Users")
	}
	if slices.ContainsFunc(r.Plan.Changes, func(c engine.Change) bool { return strings.HasPrefix(c.ID, sshchange.CreateAllowID) }) || r.Refusal != "" {
		t.Errorf("the list changed beside root login off, or refused: %q", r.Refusal)
	}

	h = newHost(t, "new-admin")
	h.sshFile(sshd.HardnDropIn, hardnHead+"AllowUsers george\nPermitRootLogin no\n", 0o644)
	r = h.read(t, "new-admin")
	us, _ = r.Row(users.ID)
	if c, ok := us.Control.(sshchange.Create); !ok || c.WarnOnly || c.Save != nil {
		t.Fatalf("nothing else changes sshd: User's control %#v", us.Control)
	}
	c := write(t, r)
	if c.ID != sshchange.CreateAllowID+"/files" || !strings.Contains(c.Diff, "+AllowUsers george carol\n") || r.Lockout() || r.Refusal != "" {
		t.Errorf("the write %s, lockout %v, refusal %q:\n%s", c.ID, r.Lockout(), r.Refusal, c.Diff)
	}
	for _, ch := range r.Plan.Changes {
		if ch.Target == yml {
			t.Errorf("Run All saves hardn.yml: %s", ch.ID)
		}
	}
}

// TestAllowedUsersNotCreated: a listed user the User row does not create
// in this plan is not added to the list (design-users-list.md, decision 5
// (a)); one the same plan creates is, and is not warned of
// (TestAllowedUsersWithCreate).
func TestAllowedUsersNotCreated(t *testing.T) {
	h := newHost(t, "partial")
	h.sshFile(sshd.HardnDropIn, hardnHead+"AllowUsers george\n", 0o644)
	h.AddDir("/home/gerge", 0o755, 0, 0) // the User row is refused: its home is there
	data, _ := h.ReadFile(context.Background(), yml)
	h = withYML(t, h.sshHost, strings.Replace(string(data), "name: george\n", "name: gerge\n", 1)+"sshAllowedUsers: [george]\n")
	r := h.read(t, "partial")
	us, _ := r.Row(users.ID)
	al, _ := r.Row(allowed)
	if us.Kind != runall.Refused || al.Kind != runall.AsAsked || al.Words != runall.WordsAsked {
		t.Fatalf("User %v (%s); Allowed Users %v %q (%s)", us.Kind, us.Refusal, al.Kind, al.Words, al.Refusal)
	}
}

// TestAllowedUsersListed is decision 5 (a) with several users listed
// (design-users-list.md §7): sshAllowedUsers' names are added to sshd's
// list with every listed user created or as asked, none removed; a listed
// user left to User Management is not added.
func TestAllowedUsersListed(t *testing.T) {
	h := newHost(t, "partial") // george, an admin with his key; alice, an admin with no key
	h.sshFile(sshd.HardnDropIn, hardnHead+"AllowUsers george deploy\nPermitRootLogin no\n", 0o644)
	data, _ := h.ReadFile(context.Background(), yml)
	more := "  - name: alice\n    sshKeys:\n      - \"" + synthKey(7, "alice@laptop-1") + "\"\n  - name: carol\n    sshKeys:\n      - \"" + synthKey(3, "carol@laptop-1") + "\"\n"
	s := strings.Replace(string(data), "sshPort: ", more+"sshPort: ", 1)
	h = withYML(t, h.sshHost, s+"sshAllowedUsers: [bob]\n")
	r := h.read(t, "partial")
	us, _ := r.Row(users.ID)
	al, _ := r.Row(allowed)
	if us.Kind != runall.Planned || us.Words != "Create carol. User Management's: alice" {
		t.Errorf("User %v %q (%s)", us.Kind, us.Words, us.Refusal)
	}
	if al.Kind != runall.Planned || al.Words != "Add bob, carol; sshd also allows deploy" {
		t.Fatalf("Allowed Users %v %q (%s)", al.Kind, al.Words, al.Refusal)
	}
	c := write(t, r)
	if !strings.Contains(c.Diff, "+AllowUsers george deploy bob carol\n") {
		t.Errorf("the write:\n%s", c.Diff)
	}
	for _, f := range c.Findings {
		if f.Code == sshchange.CodeUsersNoAccount && strings.HasPrefix(f.Detail, "carol") {
			t.Errorf("carol, created by this plan, is warned of: %v", f)
		}
	}
}

// TestAllowedUsersPVE: on Proxmox VE hardn keeps root in the line. A line
// that leaves root out gets it, and the row names it; a line of root
// alone stays as it is where hardn.yml names no one else, never removed
// (R4).
func TestAllowedUsersPVE(t *testing.T) {
	pveHost := func(dropIn, key string) (*runHost, runall.Reading) {
		h := newHost(t, "pve9")
		h.sshFile(sshd.HardnDropIn, dropIn, 0o644)
		data, _ := h.ReadFile(context.Background(), yml)
		s := strings.Replace(string(data), "enableUfwSshPolicy: true", "enableUfwSshPolicy: false", 1)
		s = strings.Replace(s, rootNoYML, "", 1)
		s = noUsers(s)
		h = withYML(t, h.sshHost, s+"sshAllowedUsers: ["+key+"]\n")
		return h, h.read(t, "pve9")
	}
	_, r := pveHost(hardnHead+"AllowUsers george\n", "george")
	al, _ := r.Row(allowed)
	if al.Kind != runall.Planned || al.Words != "Add root" {
		t.Fatalf("a line without root: %v %q (%s)", al.Kind, al.Words, al.Refusal)
	}
	if c := write(t, r); !strings.Contains(c.Diff, "+AllowUsers george root\n") {
		t.Errorf("the write:\n%s", c.Diff)
	}

	_, r = pveHost(hardnHead+"AllowUsers root\n", "root")
	al, _ = r.Row(allowed)
	if al.Kind != runall.AsAsked || al.Control != nil || r.Refusal != "" {
		t.Errorf("root alone: %v %q, control %T, refusal %q; want the line left", al.Kind, al.Words, al.Control, r.Refusal)
	}
	if r.Plan != nil && slices.ContainsFunc(r.Plan.Changes, func(c engine.Change) bool { return c.Target == sshd.HardnDropIn }) {
		t.Errorf("root alone: 00-hardn.conf is written")
	}
}

// TestAllowedUsersNoUsers: where users is not valid the Allowed Users row
// is refused as the User row is: a list set from sshAllowedUsers alone
// would leave the listed admins out.
func TestAllowedUsersNoUsers(t *testing.T) {
	h := listing(t, "debian13", "users:\n"+entry("george", "", 1)+entry("root", ""))
	data, _ := h.ReadFile(context.Background(), yml)
	h = withYML(t, h.sshHost, string(data)+"sshAllowedUsers: [alice]\n")
	r := h.read(t, "debian13")
	us, _ := r.Row(users.ID)
	al, _ := r.Row(allowed)
	const why = "hardn.yml's users is not valid: entry 2 is root."
	if us.Kind != runall.Refused || al.Kind != runall.Refused || al.Refusal != why || !errors.Is(al.Err, config.ErrUsers) {
		t.Errorf("User %v; Allowed Users %v %q (%s)", us.Kind, al.Kind, al.Words, al.Refusal)
	}
}

// TestAllowedUsersOldUser: the deprecated username is added to the list
// whatever the host has of it, as before users (design-users-list.md §5):
// alice, an admin missing the key listed, is left to User Management and
// still added.
func TestAllowedUsersOldUser(t *testing.T) {
	h := newHost(t, "partial")
	h.sshFile(sshd.HardnDropIn, hardnHead+"AllowUsers george deploy\nPermitRootLogin no\n", 0o644)
	data, _ := h.ReadFile(context.Background(), yml)
	s := string(data)
	h = withYML(t, h.sshHost, "username: alice\nsshKeys:\n  - \""+synthKey(7, "alice@laptop-1")+"\"\n"+s[strings.Index(s, "sshPort: "):]+"sshAllowedUsers: [bob]\n")
	r := h.read(t, "partial")
	us, _ := r.Row(users.ID)
	al, _ := r.Row(allowed)
	if us.Kind != runall.Elsewhere || al.Kind != runall.Planned || al.Words != "Add bob, alice; sshd also allows george, deploy" {
		t.Errorf("User %v %q; Allowed Users %v %q (%s)", us.Kind, us.Words, al.Kind, al.Words, al.Refusal)
	}
}

// TestOldUserNotChecked: the deprecated username is not checked as a users
// entry is, so a file with it plans what it did before users
// (design-users-list.md §5). root is a name taken, User Management's, and
// joins the list; a name that is no plain name is refused by Create alone,
// and the list is sshAllowedUsers' without it.
func TestOldUserNotChecked(t *testing.T) {
	for _, tt := range []struct {
		name, username string
		kind           runall.Kind
		words          string
		diff           string
	}{
		{"root", "root", runall.Elsewhere, "User Management's: name taken", "+AllowUsers george deploy bob root\n"},
		{"not a plain name", "\"dave smith\"", runall.Refused, runall.WordsRefused, "+AllowUsers george deploy bob\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newHost(t, "partial")
			h.sshFile(sshd.HardnDropIn, hardnHead+"AllowUsers george deploy\nPermitRootLogin no\n", 0o644)
			data, _ := h.ReadFile(context.Background(), yml)
			s := string(data)
			h = withYML(t, h.sshHost, "username: "+tt.username+"\n"+s[strings.Index(s, "sshPort: "):]+"sshAllowedUsers: [bob]\n")
			r := h.read(t, "partial")
			us, _ := r.Row(users.ID)
			al, _ := r.Row(allowed)
			if us.Kind != tt.kind || us.Words != tt.words || errors.Is(us.Err, config.ErrUsers) {
				t.Errorf("User %v %q (%s)", us.Kind, us.Words, us.Refusal)
			}
			if al.Kind != runall.Planned {
				t.Fatalf("Allowed Users %v %q (%s)", al.Kind, al.Words, al.Refusal)
			}
			if c := write(t, r); !strings.Contains(c.Diff, tt.diff) {
				t.Errorf("the write:\n%s", c.Diff)
			}
		})
	}
}
