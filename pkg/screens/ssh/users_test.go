package ssh_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/host/sshd"
	sshscreen "github.com/abbott/hardn/pkg/screens/ssh"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/nav"
	"github.com/abbott/hardn/pkg/ui/prompt"
	"github.com/abbott/hardn/pkg/ui/term"
	"github.com/abbott/hardn/pkg/ui/uitest"
)

// The Allowed Users screen, item 7 (_internal/docs/engineering/engine/design-allowed-users.md
// §6): its goldens, each play, and each refusal, on the fake hosts.

// hardnHead opens a 00-hardn.conf hardn writes.
const hardnHead = "# Managed by hardn.\n# Set by hardn:\n"

// ymlBase is a hardn.yml with no list.
const ymlBase = "username: george\nsshPort: 22\n"

// usersHosts are the Allowed Users screen's hosts.
var usersHosts = []string{"users-none", "users-list", "users-elsewhere", "users-match", "users-groups", "users-pve"}

// usersHost is the host name names: debian13 with the lists set as said.
func usersHost(t *testing.T, name string) *sshHost {
	t.Helper()
	deb := func() *sshHost { return newHost(t, "debian13") }
	switch name {
	case "users-none":
		return deb()
	case "users-one":
		return deb().sshFile(sshd.HardnDropIn, hardnHead+"AllowUsers george\n", 0o644)
	case "users-list":
		return deb().sshFile(sshd.HardnDropIn, hardnHead+"PermitRootLogin no\nAllowUsers george alice\n", 0o644)
	case "users-elsewhere":
		return newHost(t, "allow-users")
	case "users-match":
		return deb().sshFile(sshd.DropInDir+"/20-site.conf", "Match Group staff\n    AllowUsers george\n", 0o644)
	case "users-groups":
		return deb().sshFile(sshd.DropInDir+"/10-site.conf", "AllowGroups ssh-users\n", 0o644)
	case "users-denied":
		return deb().sshFile(sshd.HardnDropIn, hardnHead+"AllowUsers george\nDenyUsers bob\n", 0o644)
	case "users-keys": // alice has a key: a list of george alone shuts her out
		a := alice()
		a.keys = []byte{3}
		h := usersOn(debian13(), true, george(debian13()), a).rootLike("*")
		h.env = map[string]string{"SUDO_USER": "george"}
		return h.sshFile(sshd.MainConfig, debianMain, 0o644).withLog("publickey", "george", 1)
	case "users-pve":
		a := alice()
		a.keys = []byte{3}
		h := usersOn(pve9(), false, a).rootLike("*")
		h.sshFile(sshd.MainConfig, sshd.IncludeLine+"\n\nUsePAM yes\nPermitRootLogin yes\n", 0o644)
		return h.sshFile(sshd.HardnDropIn, hardnHead+"PermitRootLogin prohibit-password\nAllowUsers alice root\n", 0o644).withLog("publickey", "root", 1)
	}
	t.Fatalf("no host %q", name)
	return nil
}

// playUsers plays the screen on h with hardn.yml loaded from yml.
func playUsers(t *testing.T, h *sshHost, dryRun bool, yml string, lines ...string) played {
	t.Helper()
	cfg := loadYML(t, h, yml)
	return playWith(h, dryRun, func(o *sshscreen.Options) { o.Config = cfg }, lines...)
}

// usersScreen is out from the last Allowed Users screen drawn.
func usersScreen(out string) string {
	if i := strings.LastIndex(out, "# Allowed Users #"); i >= 0 {
		return out[i:]
	}
	return ""
}

// TestUsersGoldens pins the Allowed Users screen on every host of
// usersHosts, opened from the SSH screen and left with 0, on the core set:
// no list, a list, another file's line, a Match block, AllowGroups set,
// Proxmox VE. The files are testdata/golden/users/<name>.golden.
func TestUsersGoldens(t *testing.T) {
	for _, name := range usersHosts {
		uitest.Golden(t, "users/"+name, uitest.Core(), func(env term.Env) string {
			h := usersHost(t, name)
			cfg := loadYML(t, h, ymlBase)
			var out bytes.Buffer
			p := playWith(h, false, func(o *sshscreen.Options) {
				o.Config = cfg
				o.Prompter = nav.Prompter{Ctx: component.NewCtx(env), In: prompt.New(uitest.NewTypist(&out, "7", "0", "0"), false), Out: env.Writer(&out)}
			})
			if p.err != nil {
				t.Errorf("%s: Run = %v", name, p.err)
			}
			return out.String()
		})
	}
}

// TestUsersRows: the SSH screen's Allowed Users row and item 7's
// description say each list that is set (R7), and the Root SSH Login row
// notes root left out; the Allowed Users screen's rows, marks, note and
// items for each host. Drawing writes nothing and makes no engine.
func TestUsersRows(t *testing.T) {
	const note = "# Note"
	for _, tt := range []struct {
		host, yml string
		row, item string   // the SSH screen's
		root      string   // Root SSH Login's row
		rows      []string // the Allowed Users screen's
		items     []string // its items, and what it must not offer
		none      []string
		note      string
	}{
		{host: "users-none", row: "Allowed Users Anyone", item: "7) Allowed users Now anyone", root: "Root SSH Login Key only sshd's default",
			rows: []string{"- Anyone"}, items: []string{"1) Add a user Let one more account log in"}, none: []string{"Remove a user", "hardn.yml", note}},
		{host: "users-list", row: "Allowed Users george, alice", item: "7) Allowed users Now george, alice", root: "Root SSH Login Disallowed",
			rows:  []string{"- george You", "- alice Admin"},
			items: []string{"1) Add a user Let one more account log in", "2) Remove a user george or alice"}, none: []string{"hardn.yml", note}},
		{host: "users-one", yml: "sshAllowedUsers: [george, alice]\n", row: "Allowed Users george", item: "7) Allowed users Now george",
			root: "Root SSH Login Key only not in Allowed Users", rows: []string{"- george You"},
			items: []string{"2) Remove a user george", "3) Use hardn.yml's list george, alice"}, none: []string{note}},
		{host: "users-elsewhere", row: "Allowed Users george by 10-allow.conf", item: "7) Allowed users Now george",
			root: "Root SSH Login Key only not in Allowed Users", rows: []string{"- george by 10-allow.conf"},
			none: []string{"Add a user", "Remove a user", "hardn.yml's list"},
			note: "AllowUsers is set in 10-allow.conf. hardn changes its own file alone: edit that file, or move the line into 00-hardn.conf."},
		{host: "users-match", row: "Allowed Users Anyone Match block in 20-site.conf", item: "7) Allowed users Now anyone",
			root: "Root SSH Login Key only sshd's default", rows: []string{"- george Match block, 20-site.conf"}, none: []string{"Add a user", "Remove a user"},
			note: "AllowUsers is set in a Match block in 20-site.conf. hardn changes its own file alone: edit that file."},
		{host: "users-groups", row: "Allowed Users Group ssh-users by 10-site.conf", item: "7) Allowed users Now group ssh-users",
			root: "Root SSH Login Key only sshd's default", rows: []string{"- Group ssh-users by 10-site.conf"}, none: []string{"Add a user", "Remove a user"},
			note: "AllowGroups is set in 10-site.conf. hardn doesn't change allowed users there."},
		{host: "users-denied", row: "Allowed Users george; not bob", item: "7) Allowed users Now george; not bob",
			root: "Root SSH Login Key only not in Allowed Users", rows: []string{"- george You"}, items: []string{"1) Add a user", "2) Remove a user george"}, none: []string{note}},
		{host: "users-pve", row: "Allowed Users alice, root", item: "7) Allowed users Now alice, root", root: "Root SSH Login Key only",
			rows:  []string{"- alice", "- root Kept for the Proxmox VE cluster"},
			items: []string{"1) Add a user Let one more account log in", "2) Remove a user alice"}, none: []string{"or root", note}},
	} {
		t.Run(tt.host, func(t *testing.T) {
			h := usersHost(t, tt.host)
			cfg := loadYML(t, h, ymlBase+tt.yml)
			n := len(h.Calls())
			p := playWith(h, false, func(o *sshscreen.Options) { o.Config = cfg }, "7", "0", "0")
			if p.err != nil || p.engines != 0 || len(writes(h, n)) > 0 || p.unread != 0 {
				t.Fatalf("Run = %v, %d engines, wrote %v, %d unread", p.err, p.engines, writes(h, n), p.unread)
			}
			main, _, _ := strings.Cut(p.out, "# Allowed Users #")
			if got := line(main, false, "Allowed Users"); got != tt.row {
				t.Errorf("the Allowed Users row %q, want %q", got, tt.row)
			}
			if got := line(main, false, "Root SSH Login"); got != tt.root {
				t.Errorf("the Root SSH Login row %q, want %q", got, tt.root)
			}
			if !shows(main, tt.item+" 8) Listen address") {
				t.Errorf("item 7: want %q before item 8 in:\n%s", tt.item, main)
			}
			if !strings.Contains(main, "[0-3, 6-8 or q]") {
				t.Errorf("the prompt does not join 6 to 8:\n%s", main)
			}
			sub, _, _ := strings.Cut(usersScreen(p.out), "# SSH #")
			for _, want := range append(append([]string{}, tt.rows...), tt.items...) {
				if !shows(sub, want) {
					t.Errorf("the Allowed Users screen lacks %q:\n%s", want, sub)
				}
			}
			for _, gone := range tt.none {
				if strings.Contains(sub, gone) {
					t.Errorf("the Allowed Users screen shows %q:\n%s", gone, sub)
				}
			}
			// flat joins a callout's lines, its title's "# " among them.
			if tt.note != "" && (!strings.Contains(sub, note+"\n") || !shows(sub, "Note "+tt.note+" Select an option 0) Return")) {
				t.Errorf("the note %q is not in:\n%s", tt.note, sub)
			}
			uitest.AssertFits(t, p.out, 120)
		})
	}
}

// TestUsersNotRead: where sshd's settings are not read, item 7 says so,
// and the Allowed Users screen offers nothing and says why.
func TestUsersNotRead(t *testing.T) {
	h := newHost(t, "not-read")
	p := play(h, false, "7", "0", "0")
	sub := usersScreen(p.out)
	if p.err != nil || !shows(p.out, "7) Allowed users Can't read") || !shows(sub, "Allowed Users Can't read") || shows(sub, "Add a user") ||
		!shows(sub, "/run/sshd isn't there yet, so sshd -T can't run.") {
		t.Errorf("Run = %v:\n%s", p.err, p.out)
	}
}

// TestUsersAddFirst: the mock's play. bob, who is not the session's user,
// is refused at the field; george starts the list: the review's row, the
// plan's line, the save of hardn.yml, the question, the hostname typed,
// the apply; then the screen again, george marked You.
func TestUsersAddFirst(t *testing.T) {
	ctx := context.Background()
	h := usersHost(t, "users-none")
	p := playUsers(t, h, false, ymlBase, "7", "1", "bob", "george", hostName, "0", "0")
	if p.err != nil || p.unread != 0 || len(p.runs) != 1 || p.runs[0].Err != nil {
		t.Fatalf("Run = %v, %d unread, runs %+v:\n%s", p.err, p.unread, p.runs, p.out)
	}
	for _, want := range []string{
		"User to allow [0 or q]: bob", "You're logged in as george. Add george first.",
		"SSH Configuration", "Allowed Users george alone",
		"Lockout risk", "Allow george alone", "+AllowUsers george",
		"Reload sshd (ssh.service)", "sshd -T shows allowed users george",
		"Save the configuration", "+sshAllowedUsers:", "+  - george",
		"root can no longer log in over SSH",
		"Allow george alone?", typeIt, applied,
	} {
		if !shows(p.out, want) {
			t.Errorf("the play lacks %q", want)
		}
	}
	if t.Failed() {
		t.Logf("\n%s", p.out)
	}
	if data, _ := h.ReadFile(ctx, sshd.HardnDropIn); string(data) != hardnHead+"AllowUsers george\n" {
		t.Errorf("00-hardn.conf:\n%s", data)
	}
	if data, _ := h.ReadFile(ctx, yml); string(data) != ymlBase+"sshAllowedUsers:\n  - george\n" {
		t.Errorf("hardn.yml:\n%s", data)
	}
	if again := usersScreen(p.out); !shows(again, "- george You") || !shows(again, "2) Remove a user george") || shows(again, "hardn.yml's list") {
		t.Errorf("the screen again:\n%s", again)
	}
	checkHost(t, "debian13", h)
}

// TestUsersShutOut: starting a list names, in the review and the
// question, the accounts with SSH keys it leaves out (R5).
func TestUsersShutOut(t *testing.T) {
	h := usersHost(t, "users-keys")
	p := playUsers(t, h, false, ymlBase, "7", "1", "george", hostName, "0", "0")
	if p.err != nil || !shows(p.out, "Not in the list, and has SSH keys: alice") || !shows(p.out, "Allow george alone? alice can't log in.") || !shows(p.out, applied) {
		t.Errorf("Run = %v:\n%s", p.err, p.out)
	}
}

// TestUsersChanges: a second name, one removed, the last removed and
// hardn.yml's list, each typed and applied: 00-hardn.conf and hardn.yml as
// they leave them. Under plan only each stops at its plan and writes
// nothing.
func TestUsersChanges(t *testing.T) {
	ctx := context.Background()
	for _, tt := range []struct {
		name, host, yml string
		lines           []string
		question        string
		file, saved     string
		shown           []string
	}{
		{name: "a second name", host: "users-one", yml: "sshAllowedUsers: [george]\n", lines: []string{"7", "1", "alice"},
			question: "Let alice log in over SSH?", file: hardnHead + "AllowUsers george alice\n", saved: "sshAllowedUsers: [george, alice]\n",
			shown: []string{"Allowed Users george, alice", "Allow alice", "+AllowUsers george alice", "-AllowUsers george"}},
		{name: "a name the list has", host: "users-one", yml: "sshAllowedUsers: [george]\n", lines: []string{"7", "1", "george", "alice"},
			question: "Let alice log in over SSH?", file: hardnHead + "AllowUsers george alice\n", saved: "sshAllowedUsers: [george, alice]\n",
			shown: []string{"george is in the list already."}},
		{name: "one removed", host: "users-list", yml: "sshAllowedUsers: [george, alice]\n", lines: []string{"7", "2", "2"},
			question: "Stop alice logging in over SSH?", file: hardnHead + "AllowUsers george\nPermitRootLogin no\n", saved: "sshAllowedUsers: [george]\n",
			shown: []string{"User to remove", "Allowed Users george alone", "Stop allowing alice"}},
		{name: "the last removed", host: "users-one", yml: "sshAllowedUsers: [george]\n", lines: []string{"7", "2"},
			question: "Let every account log in over SSH?", file: hardnHead, saved: "sshAllowedUsers: []\n",
			shown: []string{"Allowed Users Anyone", "Let every account log in", "-AllowUsers george", "sshd -T shows no allowed users list"}},
		{name: "hardn.yml's list", host: "users-list", yml: "sshAllowedUsers: [george]\n", lines: []string{"7", "3"},
			question: "Allow george alone?", file: hardnHead + "AllowUsers george\nPermitRootLogin no\n", saved: "sshAllowedUsers: [george]\n",
			shown: []string{"Use hardn.yml's list ####", "Allowed Users george alone", "-AllowUsers george alice"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := usersHost(t, tt.host)
			p := playUsers(t, h, false, ymlBase+tt.yml, append(append([]string{}, tt.lines...), hostName, "0", "0")...)
			if p.err != nil || p.unread != 0 || len(p.runs) != 1 || p.runs[0].Err != nil || !shows(p.out, tt.question) || !strings.Contains(p.out, typeIt) || !shows(p.out, applied) {
				t.Errorf("Run = %v, %d unread, runs %+v, want %q asked and applied:\n%s", p.err, p.unread, p.runs, tt.question, p.out)
			}
			for _, want := range tt.shown {
				if !shows(p.out, want) {
					t.Errorf("the play lacks %q:\n%s", want, p.out)
				}
			}
			data, _ := h.ReadFile(ctx, sshd.HardnDropIn)
			if string(data) != tt.file {
				t.Errorf("00-hardn.conf:\n%s\nwant\n%s", data, tt.file)
			}
			for _, l := range strings.Split(string(data), "\n") {
				if strings.TrimSpace(l) == "AllowUsers" {
					t.Errorf("an AllowUsers line with no name:\n%s", data)
				}
			}
			if data, _ := h.ReadFile(ctx, yml); string(data) != ymlBase+tt.saved {
				t.Errorf("hardn.yml:\n%s\nwant\n%s", data, ymlBase+tt.saved)
			}

			h = usersHost(t, tt.host)
			cfg := loadYML(t, h, ymlBase+tt.yml)
			n := len(h.Calls())
			p = playWith(h, true, func(o *sshscreen.Options) { o.Config = cfg }, append(append([]string{}, tt.lines...), "0", "0")...)
			if p.err != nil || !shows(p.out, planned) || shows(p.out, applied) || len(writes(h, n)) > 0 {
				t.Errorf("plan only: Run = %v, wrote %v:\n%s", p.err, writes(h, n), p.out)
			}
		})
	}
}

// TestUsersRefusals: each refusal of a change of the allowed users, said
// before the question in the control's words, writing nothing: at the
// field for a name typed or chosen, before asking for an item with none.
func TestUsersRefusals(t *testing.T) {
	const noYML = "No hardn.yml was read, so there is none to save to. Create /etc/hardn/hardn.yml, then try again."
	for _, tt := range []struct {
		name, host string
		yml        string // "-" for no hardn.yml
		lines      []string
		words      string
	}{
		{"the first name is not the session's user", "users-none", "", []string{"7", "1", "alice", "0", "0", "0"}, "You're logged in as george. Add george first."},
		{"a name that is a pattern", "users-none", "", []string{"7", "1", "deploy*", "0", "0", "0"},
			`"deploy*" is no plain account name. Use a name with no space, comma, *, ?, ! or @.`},
		{"USER@HOST", "users-none", "", []string{"7", "1", "george@10.0.0.0/8", "0", "0", "0"},
			`"george@10.0.0.0/8" is no plain account name. Use a name with no space, comma, *, ?, ! or @.`},
		{"a name in DenyUsers", "users-denied", "sshAllowedUsers: [george]\n", []string{"7", "1", "bob", "0", "0", "0"}, "bob is in DenyUsers. Take bob out of it first."},
		{"the session's user removed, of several", "users-list", "", []string{"7", "2", "1", "0", "0", "0"},
			"You're logged in as george over SSH. Removing george would close the way you came in."},
		// With no username in hardn.yml: its list is sshAllowedUsers and
		// username (config.AllowedUsersAsked), so one with username george
		// never leaves george out.
		{"hardn.yml's list without the session's user", "users-list", "!sshPort: 22\nsshAllowedUsers: [alice]\n", []string{"7", "3", "0", "0"}, "You're logged in as george. Add george first."},
		{"no admin in the list could log in", "rsa-small", "", []string{"7", "1", "george", "0", "0", "0"},
			"No admin could log in over SSH afterwards: george's RSA key is 1024 bits, under RequiredRSASize 2048; alice isn't in AllowUsers. Fix that first."},
		{"the session's line not in sshd's log", "no-accepted", "", []string{"7", "1", "george", "0", "0", "0"},
			"hardn can't tell how you logged in: sshd's log has no line for this connection. Nothing that closes a way in can change."},
		{"a change waiting for hardn confirm", "confirm-window", "", []string{"7", "1", "george", "0", "0", "0"},
			"A change is waiting for hardn confirm. Confirm it from a new connection, or let it roll back, then try again."},
		{"no hardn.yml to save to", "users-none", "-", []string{"7", "1", "george", "0", "0", "0"}, noYML},
		{"no hardn.yml: the one name removed", "users-one", "-", []string{"7", "2", "0", "0"}, noYML},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var h *sshHost
			switch tt.host {
			case "rsa-small", "no-accepted", "confirm-window":
				h = ready(t, tt.host)
			default:
				h = usersHost(t, tt.host)
			}
			var cfg *config.Config
			if rest, whole := strings.CutPrefix(tt.yml, "!"); whole {
				cfg = loadYML(t, h, rest)
			} else if tt.yml != "-" {
				cfg = loadYML(t, h, ymlBase+tt.yml)
			}
			n := len(h.Calls())
			p := playWith(h, false, func(o *sshscreen.Options) { o.Config = cfg }, tt.lines...)
			if p.err != nil || !shows(p.out, tt.words) || asked(p.out) || len(p.runs) != 0 || p.unread != 0 {
				t.Errorf("Run = %v, %d runs, %d unread, want %q and no question:\n%s", p.err, len(p.runs), p.unread, tt.words, p.out)
			}
			if w := writes(h, n); len(w) > 0 {
				t.Errorf("wrote %v", w)
			}
		})
	}
}

// TestUsersPVE: on Proxmox VE the last other name removed removes the
// line: no "AllowUsers root" alone is left (R6), and root is not offered.
func TestUsersPVE(t *testing.T) {
	h := usersHost(t, "users-pve")
	p := playUsers(t, h, false, ymlBase+"sshAllowedUsers: [alice]\n", "7", "2", hostName, "0", "0")
	data, _ := h.ReadFile(context.Background(), sshd.HardnDropIn)
	if p.err != nil || !shows(p.out, "Let every account log in over SSH?") || !shows(p.out, applied) || strings.Contains(string(data), "AllowUsers") {
		t.Errorf("Run = %v, 00-hardn.conf %q:\n%s", p.err, data, p.out)
	}
}

// TestUsersFileList: "Use hardn.yml's list" is the file's, as Run All
// sets it: its names and the listed users found as asked
// (sshchange.Reading.FileList; _internal/docs/engineering/engine/design-users-list.md, decision
// 5 (a) and §7). A listed user left to User Management, or with no
// account, is not offered; nor is any list where users is not valid. The
// deprecated username is offered as before.
func TestUsersFileList(t *testing.T) {
	missing := "    sshKeys: [\"" + synthKey(7, "alice@laptop") + "\"]\n"
	for _, tt := range []struct{ name, yml, want string }{
		{"as asked", "users:\n  - name: george\n  - name: alice\n", "3) Use hardn.yml's list deploy, george, alice"},
		{"one left to User Management, one with no account", "users:\n  - name: george\n  - name: alice\n" + missing + "  - name: carol\n", "3) Use hardn.yml's list deploy, george"},
		{"users not valid", "users:\n  - name: george\n  - name: root\n", ""},
		{"the old username, root", "username: root\n", "3) Use hardn.yml's list deploy, root"},
		{"the old username, no plain name", "username: \"dave smith\"\n", "3) Use hardn.yml's list deploy"},
		{"the old username", "username: alice\n" + strings.Replace(missing, "    ", "", 1), "3) Use hardn.yml's list deploy, alice"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := usersHost(t, "users-one")
			cfg := loadYML(t, h, tt.yml+"sshPort: 22\nsshAllowedUsers: [deploy]\n")
			p := playWith(h, false, func(o *sshscreen.Options) { o.Config = cfg }, "7", "0", "0")
			if p.err != nil {
				t.Fatal(p.err)
			}
			sub, _, _ := strings.Cut(usersScreen(p.out), "# SSH #")
			if tt.want == "" && shows(sub, "Use hardn.yml's list") || tt.want != "" && !shows(sub, tt.want) {
				t.Errorf("want %q:\n%s", tt.want, sub)
			}
		})
	}
}
