package users_test

import (
	"context"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/restore"
	"github.com/abbott/hardn/pkg/engine/controls/users"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/backup"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/sudoers"
)

const (
	runID       = "20261102T080000Z-0a0b0c0d"
	georgeKeys  = "/home/george/.ssh/authorized_keys"
	aliceKeys   = "/home/alice/.ssh/authorized_keys"
	grantAlice  = sudoers.DropInDir + "/hardn-grant-alice"
	grantGeorge = sudoers.DropInDir + "/hardn-grant-george"
)

// file is one file of a run, and as it is now; "" for none.
type file struct{ name, then, now string }

// owned adds data at name with the owner and mode hardn gives it.
func owned(h *hostfake.System, name, data string) {
	uid, mode := 0, sudoers.SudoMode
	switch {
	case strings.HasPrefix(name, "/home/george"):
		uid, mode = 1000, 0o600
	case strings.HasPrefix(name, "/home/alice"):
		uid, mode = 1001, 0o600
	}
	if uid != 0 {
		h.AddDir(path.Dir(name), 0o700, uid, uid)
	}
	if data == "" {
		_ = h.Remove(context.Background(), name)
		return
	}
	h.AddFile(name, []byte(data), mode, uid, uid)
}

// held is s with a run of fs under the backup path, taken as the engine
// takes one, and each file then as it is now.
func held(t *testing.T, s site, fs ...file) site {
	seed := s.seed
	s.seed = func(h *hostfake.System) {
		if seed != nil {
			seed(h)
		}
		r, err := backup.Open(h, backup.Settings{Path: backup.DefaultPath, Enabled: true}, runID)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fs {
			owned(h, f.name, f.then)
			if _, err := r.Backup(context.Background(), f.name, backup.RollbackRequired); err != nil {
				t.Fatal(err)
			}
			owned(h, f.name, f.now)
		}
	}
	return s
}

// restoreOn plans the restore of runID on s, run through sudo by vars'.
func restoreOn(t *testing.T, s site, vars map[string]string) (*engine.Engine, *engine.Plan, *hostfake.System, *restore.Found) {
	t.Helper()
	sys, h := live(t, s)
	simAccounts(h)
	e, found := engineOn(sys, s.plat.facts), &restore.Found{}
	p, err := e.Plan(context.Background(), []engine.Control{restore.Files{Dir: backup.DefaultPath, Run: runID, Getenv: env(vars), Found: found}}, &config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	return e, p, h, found
}

func grantFile(user, tag string) string {
	return sudoers.Header + user + " ALL=(ALL) " + tag + "ALL\n"
}

// TestRestore: a run's grants and keys go back byte for byte, in the owner
// and mode sudo and sshd want, the keys file's from the account; what takes a
// way in away is a lockout risk, what gives one back is not.
func TestRestore(t *testing.T) {
	line := func(ks ...string) string { return strings.Join(ks, "\n") + "\n" }
	for _, tt := range []struct {
		name  string
		f     file
		risk  engine.RiskClass
		title string
	}{
		{"a grant taken away since", file{grantAlice, grantFile("alice", "NOPASSWD: "), ""}, engine.RiskPlain, "Restore hardn-grant-alice"},
		{"a grant made since", file{grantAlice, "", grantFile("alice", "NOPASSWD: ")}, engine.RiskLockout, "Delete hardn-grant-alice"},
		{"a password asked again", file{grantAlice, grantFile("alice", ""), grantFile("alice", "NOPASSWD: ")}, engine.RiskLockout, "Restore hardn-grant-alice"},
		{"a key removed since", file{georgeKeys, line(key1, key2), line(key1)}, engine.RiskPlain, "Restore authorized_keys"},
		{"a key added since", file{georgeKeys, line(key1), line(key1, key2)}, engine.RiskLockout, "Restore authorized_keys"},
		{"another user's key, one of two", file{aliceKeys, line(key3), line(key3, key4)}, engine.RiskPlain, "Restore authorized_keys"},
		{"another user's last key", file{aliceKeys, "", line(key3)}, engine.RiskLockout, "Delete authorized_keys"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := held(t, keyed(sshdKeys, both()), tt.f)
			e, p, h, found := restoreOn(t, s, sudoGeorge)
			if err := p.Err(); err != nil || p.Risk != tt.risk {
				t.Fatalf("plan: %v, risk %v, want %v", err, p.Risk, tt.risk)
			}
			last := p.Changes[len(p.Changes)-1]
			if last.Heading() != tt.title || last.ListedFor != users.ID || len(found.Left) != 0 {
				t.Errorf("planned %q, listed for %q; left %q", last.Heading(), last.ListedFor, found.Left)
			}
			if _, err := e.Apply(context.Background(), p); err != nil {
				t.Fatal(err)
			}
			got, there := h.Entry(tt.f.name)
			if string(got.Data) != tt.f.then || there != (tt.f.then != "") {
				t.Fatalf("%s is %q, there %t", tt.f.name, got.Data, there)
			}
			want := hostfake.New(host.Options{})
			owned(want, tt.f.name, tt.f.then)
			if w, _ := want.Entry(tt.f.name); there && (got.Mode != w.Mode || got.UID != w.UID || got.GID != w.GID) {
				t.Errorf("%s is %v %d:%d, want %v %d:%d", tt.f.name, got.Mode, got.UID, got.GID, w.Mode, w.UID, w.GID)
			}
		})
	}
}

// TestRestoreKeysDir: ~/.ssh gone since is made again, 0700 and the user's.
func TestRestoreKeysDir(t *testing.T) {
	s := held(t, keyed(sshdKeys, map[string]home{"george": {uid: 1000}, "alice": {uid: 1001}}), file{georgeKeys, key1 + "\n", ""})
	seed := s.seed
	s.seed = func(h *hostfake.System) { seed(h); _ = h.RemoveAll(context.Background(), "/home/george/.ssh") }
	e, p, h, _ := restoreOn(t, s, sudoGeorge)
	if p.Err() != nil {
		t.Fatal(p.Err())
	}
	if _, err := e.Apply(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	d, _ := h.Entry("/home/george/.ssh")
	f, _ := h.Entry(georgeKeys)
	if d.Mode.Perm() != 0o700 || d.UID != 1000 || string(f.Data) != key1+"\n" || f.UID != 1000 || f.Mode.Perm() != 0o600 {
		t.Errorf("~/.ssh %v %d, authorized_keys %v %d %q", d.Mode, d.UID, f.Mode, f.UID, f.Data)
	}
}

// TestRestoreRefusals: a restore that takes the last way in away refuses in
// User Management's words, and writes nothing.
func TestRestoreRefusals(t *testing.T) {
	own := debian13Login()
	own.members = map[string]string{"sudo": ""} // hardn's grant is george's only one
	own.sshd = sshdKeys
	askNone := keyed(sshdKeys, both())
	for _, tt := range []struct {
		name        string
		site        site
		f           file
		vars        map[string]string
		code, words string
	}{
		{"the session user's rights", own, file{grantGeorge, "", grantFile("george", "NOPASSWD: ")}, sudoGeorge, "USERS_SESSION_USER",
			"You're running hardn through george's sudo. Removing it would leave no way to become root. Grant another user first."},
		{"the session user's last key", keyed(sshdKeys, both()), file{georgeKeys, "", key1 + "\n"}, sudoGeorge, "USERS_LAST_KEY",
			"This is george's last key, and you're logged in as george. Add another key first."},
		{"a password george hasn't", askNone, file{grantGeorge, grantFile("george", ""), grantFile("george", "NOPASSWD: ")}, sudoGeorge, "USERS_NO_PASSWORD_TO_ASK",
			"george has no password, so sudo couldn't ask for one. Set one with passwd george, then try again."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, p, h, _ := restoreOn(t, held(t, tt.site, tt.f), tt.vars)
			refused(t, p, tt.code, tt.words)
			if got, _ := h.Entry(tt.f.name); string(got.Data) != tt.f.now {
				t.Errorf("%s is %q", tt.f.name, got.Data)
			}
		})
	}
}

// TestRestoreGone: a run's files of a user the host does not have are left,
// and said, beside the ones restored; alone, the run is refused.
func TestRestoreGone(t *testing.T) {
	bob := file{sudoers.DropInDir + "/hardn-grant-bob", grantFile("bob", "NOPASSWD: "), ""}
	keys := file{georgeKeys, key1 + "\n" + key2 + "\n", key1 + "\n"}
	_, p, _, found := restoreOn(t, held(t, keyed(sshdKeys, both()), bob, keys), sudoGeorge)
	if p.Err() != nil || len(p.Changes) != 1 || !slices.Equal(found.Left, []string{"User"}) {
		t.Errorf("%v, %d changes, left %q", p.Err(), len(p.Changes), found.Left)
	}
	_, p, _, _ = restoreOn(t, held(t, keyed(sshdKeys, both()), bob), sudoGeorge)
	refused(t, p, "BACKUP_NOT_RESTORED", "User isn't restored from a backup.")
}

// TestRestoreTwoGrants: with the session user not known, two grants made by one
// run are not each the other's way to root: both gone is refused, one is not.
func TestRestoreTwoGrants(t *testing.T) {
	s := debian13Login()
	s.members, s.sshd = map[string]string{"sudo": ""}, sshdKeys
	made := func(name, user string) file { return file{name, "", grantFile(user, "NOPASSWD: ")} }
	_, p, _, _ := restoreOn(t, held(t, s, made(grantAlice, "alice"), made(grantGeorge, "george")), nil)
	refused(t, p, "USERS_LAST_ADMIN", "hardn can't tell who you're logged in as, and alice is the last admin. Grant another user first.")

	s = debian13Login(map[string]string{grantGeorge: grantFile("george", "NOPASSWD: ")})
	s.members, s.sshd = map[string]string{"sudo": ""}, sshdKeys
	_, p, _, _ = restoreOn(t, held(t, s, made(grantAlice, "alice")), nil)
	if p.Err() != nil || p.Risk != engine.RiskLockout {
		t.Errorf("one of two: %v, risk %v", p.Err(), p.Risk)
	}
}

// TestRestoreDoasGrantBack: on Alpine, a grant the restore gives back counts
// as a way to root, though its file isn't on the host yet and doas -C can't
// read it. Found on Alpine 3.24, 2026-12-22: no doas rule counted, wheel's
// among them, and the restore was refused.
func TestRestoreDoasGrantBack(t *testing.T) {
	rule := func(user string) string { return sudoers.Header + "permit nopass " + user + "\n" }
	name := func(user string) string { return sudoers.DoasDir + "/zz-hardn-" + user + ".conf" }
	s := site{plat: alpine324(), users: []string{georgeLine, aliceLine}, sshd: sshdNoPAM}
	_, p, _, _ := restoreOn(t, held(t, s, file{name("alice"), rule("alice"), ""}, file{name("george"), "", rule("george")}), nil)
	var titles []string
	for _, c := range p.Changes {
		if c.ListedFor == users.ID {
			titles = append(titles, c.Heading())
		}
	}
	if want := []string{"Restore zz-hardn-alice.conf", "Delete zz-hardn-george.conf"}; p.Err() != nil || !slices.Equal(titles, want) {
		t.Errorf("%v, planned %q, want %q", p.Err(), titles, want)
	}
}
