package runall_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/users"
	"github.com/abbott/hardn/pkg/engine/runall"
)

// The User row with several users listed
// (_internal/docs/engineering/engine/design-users-list.md, decision 3 (a), §3's mock and §7's
// checks), on the Debian VM: george, an admin with his key of seed 1 (and
// 2); alice, an admin with no key.

// entry is one users entry: name, its keys of seeds, and more lines.
func entry(name string, more string, seeds ...byte) string {
	s := "  - name: " + name + "\n" + more
	if len(seeds) > 0 {
		s += "    sshKeys:\n"
	}
	for _, seed := range seeds {
		s += "      - \"" + synthKey(seed, name+"@laptop-1") + "\"\n"
	}
	return s
}

// listing is host name with hardn.yml's users the entries; "" is no users
// key.
func listing(t *testing.T, name string, head string) *runHost {
	t.Helper()
	h := newHost(t, name)
	data, _ := h.ReadFile(context.Background(), yml)
	s := string(data)
	return withYML(t, h.sshHost, head+s[strings.Index(s, "sshPort: "):])
}

// userChanges are the plan's changes of the User control, by id.
func userChanges(r runall.Reading) (ids, targets []string) {
	if r.Plan == nil {
		return nil, nil
	}
	for _, c := range r.Plan.Changes {
		if c.Control == users.ID {
			ids, targets = append(ids, c.ID), append(targets, c.Target)
		}
	}
	return ids, targets
}

func TestUserRowListed(t *testing.T) {
	george, alice, carol, dave := entry("george", "", 1), entry("alice", ""), entry("carol", "", 3), entry("dave", "    adminNoPassword: true\n", 4, 5)
	for _, tt := range []struct {
		name, host, users string
		kind              runall.Kind
		words             string
		ids               []string
	}{
		{name: "two users, neither there", host: "debian13", users: "users:\n" + carol + dave, kind: runall.Planned, words: "Create carol, dave",
			ids: []string{"users.admin/create/carol", "users.admin/grant/carol", "users.admin/keys/carol", "users.admin/create/dave", "users.admin/grant/dave", "users.admin/keys/dave"}},
		{name: "one there as asked, one not", host: "debian13", users: "users:\n" + george + carol, kind: runall.Planned, words: "Create carol",
			ids: []string{"users.admin/create/carol", "users.admin/grant/carol", "users.admin/keys/carol"}},
		{name: "one there and not an admin", host: "george-no-sudo", users: "users:\n" + george + carol, kind: runall.Planned, words: "Create carol. User Management's: george",
			ids: []string{"users.admin/create/carol", "users.admin/grant/carol", "users.admin/keys/carol"}},
		{name: "one there and missing a key", host: "debian13", users: "users:\n" + entry("george", "", 1, 9) + carol, kind: runall.Planned, words: "Create carol. User Management's: george",
			ids: []string{"users.admin/create/carol", "users.admin/grant/carol", "users.admin/keys/carol"}},
		{name: "all there as asked", host: "debian13", users: "users:\n" + george + alice, kind: runall.AsAsked, words: runall.WordsAsked},
		{name: "none to create, two not as asked", host: "george-no-sudo", users: "users:\n" + george + entry("alice", "", 7), kind: runall.Elsewhere, words: "User Management's: george, alice"},
		{name: "users empty", host: "debian13", users: "users: []\n", kind: runall.NothingAsked, words: runall.WordsNothing},
		{name: "users left out, no old keys", host: "debian13", users: "", kind: runall.NothingAsked, words: runall.WordsNothing},
		{name: "one user listed: today's words", host: "debian13", users: "users:\n" + carol, kind: runall.Planned, words: "Create carol, 1 key",
			ids: []string{"users.admin/create/carol", "users.admin/grant/carol", "users.admin/keys/carol"}},
		{name: "the old keys: one user, as today", host: "debian13", users: "username: carol\nsshKeys:\n  - \"" + synthKey(3, "carol@laptop-1") + "\"\n", kind: runall.Planned, words: "Create carol, 1 key",
			ids: []string{"users.admin/create/carol", "users.admin/grant/carol", "users.admin/keys/carol"}},
		{name: "the old keys and users: users", host: "debian13", users: "username: dave\nusers:\n" + carol, kind: runall.Planned, words: "Create carol, 1 key",
			ids: []string{"users.admin/create/carol", "users.admin/grant/carol", "users.admin/keys/carol"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := listing(t, tt.host, tt.users)
			r := h.read(t, tt.host)
			rw, _ := r.Row(users.ID)
			if rw.Kind != tt.kind || rw.Words != tt.words {
				t.Fatalf("%v %q (%s); want %v %q", rw.Kind, rw.Words, rw.Refusal, tt.kind, tt.words)
			}
			ids, targets := userChanges(r)
			if !slices.Equal(ids, tt.ids) || r.Refusal != "" {
				t.Errorf("the plan's user changes %q, refusal %q; want %q", ids, r.Refusal, tt.ids)
			}
			// Each rights file and each authorized_keys once: its user's own.
			own := slices.DeleteFunc(targets, func(p string) bool { return p == "/etc/passwd" })
			slices.Sort(own)
			if n := len(own); len(slices.Compact(own)) != n {
				t.Errorf("two changes of one file: %q", own)
			}
		})
	}
}

// TestUserRowOwnFiles: two users created in one plan, one confirm: each
// has their own rights file and their own authorized_keys with their own
// keys, and adminNoPassword on one entry makes that user's rule alone ask
// no password.
func TestUserRowOwnFiles(t *testing.T) {
	h := listing(t, "nothing-asked", "users:\n"+entry("carol", "", 3)+entry("dave", "    adminNoPassword: true\n", 4, 5))
	h.cfg.SshPort = 0 // the port asks nothing here
	r := h.read(t, "nothing-asked")
	if rw, _ := r.Row(users.ID); rw.Kind != runall.Planned || len(r.Controls()) != 1 || r.Plan == nil || r.Refusal != "" {
		t.Fatalf("User %v %q (%s), %d controls, refusal %q", rw.Kind, rw.Words, rw.Refusal, len(r.Controls()), r.Refusal)
	}
	diff := func(id string) string {
		i := slices.IndexFunc(r.Plan.Changes, func(c engine.Change) bool { return c.ID == id })
		if i < 0 {
			t.Fatalf("no change %s", id)
		}
		return r.Plan.Changes[i].Target + "\n" + r.Plan.Changes[i].Diff
	}
	for id, want := range map[string][]string{
		"users.admin/grant/carol": {"hardn-grant-carol", "+carol ALL=(ALL) ALL\n"},
		"users.admin/grant/dave":  {"hardn-grant-dave", "+dave ALL=(ALL) NOPASSWD: ALL\n"},
		"users.admin/keys/carol":  {"/home/carol/.ssh/authorized_keys", "+" + synthKey(3, "carol@laptop-1")},
		"users.admin/keys/dave":   {"/home/dave/.ssh/authorized_keys", "+" + synthKey(4, "dave@laptop-1"), "+" + synthKey(5, "dave@laptop-1")},
	} {
		d := diff(id)
		for _, w := range want {
			if !strings.Contains(d, w) {
				t.Errorf("%s lacks %q:\n%s", id, w, d)
			}
		}
		for _, other := range []string{"carol", "dave"} {
			if !strings.HasSuffix(id, other) && strings.Contains(d, other) {
				t.Errorf("%s holds %s's:\n%s", id, other, d)
			}
		}
	}
}

// TestUserRowRefused: a users that is not valid refuses the row, saying
// which, and hardn.yml still loads; a key that is not one refuses the
// whole row, naming the user, and no one is created.
func TestUserRowRefused(t *testing.T) {
	carol := entry("carol", "", 3)
	for _, tt := range []struct {
		name, users, refusal string
		err                  error
	}{
		{"a name twice", "users:\n" + carol + carol, "hardn.yml's users is not valid: carol is named twice.", config.ErrUsers},
		{"not a plain name", "users:\n" + carol + entry("\"dave smith\"", ""), "hardn.yml's users is not valid: entry 2 is not a plain account name.", config.ErrUsers},
		{"root", "users:\n" + entry("root", "") + carol, "hardn.yml's users is not valid: entry 1 is root.", config.ErrUsers},
		{"a key that is not one", "users:\n" + carol + "  - name: dave\n    sshKeys:\n      - \"" + synthKey(4, "dave@laptop-1") + "\"\n      - \"ssh-rsa AAAA\"\n",
			"dave's key 2 isn't an OpenSSH public key, such as ssh-ed25519 AAAA… name.", nil},
		{"a name hardn does not create", "users:\n" + carol + entry("Dave", ""),
			"\"Dave\" isn't a name hardn creates: use lower-case letters, digits, - and _, starting with a letter or _, up to 32.", users.ErrNameForm},
		{"a home already there", "users:\n" + carol + entry("gerge", ""), "/home/gerge is already there, and undoing Create would delete it. Choose another name.", users.ErrHomeThere},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := listing(t, "debian13", tt.users)
			h.AddDir("/home/gerge", 0o755, 0, 0)
			r := h.read(t, "debian13")
			rw, _ := r.Row(users.ID)
			if rw.Kind != runall.Refused || rw.Refusal != tt.refusal || (tt.err != nil && !errors.Is(rw.Err, tt.err)) {
				t.Errorf("%v, refusal %q (%v); want refused, %q", rw.Kind, rw.Refusal, rw.Err, tt.refusal)
			}
			if ids, _ := userChanges(r); len(ids) > 0 || h.cfg.SshPort != 22 {
				t.Errorf("planned %q; sshPort %d", ids, h.cfg.SshPort)
			}
		})
	}
}
