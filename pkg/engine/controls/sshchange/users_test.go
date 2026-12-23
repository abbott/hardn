package sshchange_test

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/sshchange"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/host/revert"
	"github.com/abbott/hardn/pkg/host/revert/plans"
	"github.com/abbott/hardn/pkg/host/sshd"
	"github.com/abbott/hardn/pkg/output"
	"github.com/abbott/hardn/pkg/screens/screenkit"
)

// Allowed Users (_internal/docs/engineering/engine/design-allowed-users.md): every refusal,
// warning and plan of sshchange.Users, on the fake hosts of host_test.go.

const (
	ymlPath = "/etc/hardn/hardn.yml"
	ymlBase = "username: george\nsshPort: 22\n"
	// hardnHead opens a 00-hardn.conf hardn writes.
	hardnHead = "# Managed by hardn.\n# Set by hardn:\n"
)

// listed is v with hardn's AllowUsers line naming names.
func listed(v *vm, names ...string) *vm {
	return v.file(sshd.HardnDropIn, hardnHead+"AllowUsers "+strings.Join(names, " ")+"\n")
}

// loadYML writes data as v's hardn.yml and reads it as hardn does.
func loadYML(t *testing.T, v *vm, data string) *config.Config {
	t.Helper()
	v.f.AddDir("/etc/hardn", 0o755, 0, 0)
	v.f.AddFile(ymlPath, []byte(data), 0o600, 0, 0)
	cfg, err := config.Read(context.Background(), v.sys(), ymlPath)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// planUsers plans c on v with hardn.yml loaded (ymlBase and more), c
// saving to it, and returns the engine, the plan and the configuration.
func planUsers(t *testing.T, v *vm, c sshchange.Users, more string) (*engine.Engine, *engine.Plan, *config.Config) {
	t.Helper()
	cfg := loadYML(t, v, ymlBase+more)
	if c.Getenv == nil {
		c.Getenv = sudoGeorge
	}
	c.Save = cfg
	e := v.engine()
	n := len(v.f.Calls())
	p, err := e.Plan(context.Background(), []engine.Control{c}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, call := range v.f.Calls()[n:] {
		switch call.Op {
		case "read", "read-nofollow", "stat", "lstat", "readdir", "run", "readlink", "resolve-symlink", "lookup-user", "lookup-group", "scan-lines":
		default:
			if !strings.HasPrefix(call.Path, "/run/hardn") {
				t.Errorf("planning wrote: %v", call)
			}
		}
	}
	return e, p, cfg
}

func add(name string) sshchange.Users {
	return sshchange.Users{Action: sshchange.UsersAdd, Name: name}
}

func remove(name string) sshchange.Users {
	return sshchange.Users{Action: sshchange.UsersRemove, Name: name}
}

func set(names ...string) sshchange.Users {
	return sshchange.Users{Action: sshchange.UsersSet, List: names}
}

// change is p's change id, failing where it has none.
func change(t *testing.T, p *engine.Plan, id string) engine.Change {
	t.Helper()
	i := slices.IndexFunc(p.Changes, func(c engine.Change) bool { return c.ID == id })
	if i < 0 {
		var ids []string
		for _, c := range p.Changes {
			ids = append(ids, c.ID)
		}
		t.Fatalf("no change %s in %q (plan error %v)", id, ids, p.Err())
	}
	return p.Changes[i]
}

// findings are the write's findings' details, hardn's own codes alone.
func findings(t *testing.T, p *engine.Plan) []string {
	t.Helper()
	var out []string
	for _, f := range change(t, p, "ssh.users/files").Findings {
		if strings.HasPrefix(f.Code, "SSH_USERS_") {
			out = append(out, f.Code+": "+f.Detail)
		}
	}
	return out
}

// keyed is account a with a key of its own.
func keyed(a account, seed byte) account {
	a.keys = []string{key(seed, a.name+"@laptop")}
	return a
}

// rootSession makes v's session root's own, by key.
func rootSession(v *vm) *vm {
	v.log = ""
	v.logIn("publickey", "root", "192.0.2.10")
	return v
}

var asRoot = env(map[string]string{"USER": "root"})

// TestUsersPlans: the first name, a second, one removed, the last removed,
// and a list set; each plan's file, its risk, its titles and the save of
// hardn.yml after the check.
func TestUsersPlans(t *testing.T) {
	for _, tt := range []struct {
		name  string
		host  func(*testing.T) *vm
		c     sshchange.Users
		yml   string // hardn.yml's sshAllowedUsers before
		file  string // 00-hardn.conf as planned
		title string
		saved string // hardn.yml's key as saved: an emptied key stays, as []
		check string
	}{
		{name: "the first name starts the list", host: debianVM, c: add("george"),
			file: hardnHead + "AllowUsers george\n", title: "Allow george alone", saved: "sshAllowedUsers:\n  - george\n",
			check: "sshd -T shows allowed users george"},
		{name: "a second name", host: func(t *testing.T) *vm { return listed(debianVM(t), "george") }, c: add("alice"), yml: "sshAllowedUsers: [george]\n",
			file: hardnHead + "AllowUsers george alice\n", title: "Allow alice", saved: "sshAllowedUsers: [george, alice]\n",
			check: "sshd -T shows allowed users george, alice"},
		{name: "one removed", host: func(t *testing.T) *vm { return listed(debianVM(t), "george", "alice") }, c: remove("alice"), yml: "sshAllowedUsers: [george, alice]\n",
			file: hardnHead + "AllowUsers george\n", title: "Stop allowing alice", saved: "sshAllowedUsers: [george]\n",
			check: "sshd -T shows allowed users george"},
		{name: "the last removed: the line goes", host: func(t *testing.T) *vm { return listed(debianVM(t), "george") }, c: remove("george"), yml: "sshAllowedUsers: [george]\n",
			file: hardnHead, title: "Let every account log in", saved: "sshAllowedUsers: []\n",
			check: "sshd -T shows no allowed users list"},
		{name: "the list set", host: func(t *testing.T) *vm { return listed(debianVM(t), "alice", "george") }, c: set("george"), yml: "sshAllowedUsers: [george]\n",
			file: hardnHead + "AllowUsers george\n", title: "Allow george alone", saved: "sshAllowedUsers: [george]\n",
			check: "sshd -T shows allowed users george"},
		{name: "a line Move old settings carried is taken over", host: func(t *testing.T) *vm {
			return debianVM(t).file(sshd.HardnDropIn, "# Managed by hardn.\n# From hardn.conf:\nAllowUsers george\nMaxAuthTries 4\n")
		}, c: add("alice"),
			file: "# Managed by hardn.\n# Set by hardn:\nAllowUsers george alice\n# From hardn.conf:\nMaxAuthTries 4\n", title: "Allow alice",
			saved: "sshAllowedUsers:\n  - george\n  - alice\n", check: "sshd -T shows allowed users george, alice"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := tt.host(t)
			e, p, _ := planUsers(t, v, tt.c, tt.yml)
			if err := p.Err(); err != nil || p.Risk != engine.RiskLockout {
				t.Fatalf("plan: %v, risk %v", err, p.Risk)
			}
			var ids []string
			for _, c := range p.Changes {
				if c.ID != "hardn.boot-unit" { // the engine's own, of every lockout-risk plan
					ids = append(ids, c.ID)
				}
				if emptyAllow(c.Diff) {
					t.Errorf("%s writes an AllowUsers line with no name:\n%s", c.ID, c.Diff)
				}
			}
			want := []string{"ssh.users/files", "ssh.users/reload", "ssh.users/verify", "ssh.users/save"}
			if tt.saved == tt.yml { // hardn.yml holds the list already: nothing to save
				want = want[:3]
			}
			if !slices.Equal(ids, want) {
				t.Errorf("changes %q, want %q", ids, want)
			}
			files := change(t, p, "ssh.users/files")
			if files.Title != tt.title || files.Risk != engine.RiskLockout {
				t.Errorf("the write: title %q, risk %v; want %q, lockout", files.Title, files.Risk, tt.title)
			}
			if got := change(t, p, "ssh.users/verify").Title; got != tt.check {
				t.Errorf("the check's title %q, want %q", got, tt.check)
			}
			if tt.saved != tt.yml {
				if got := change(t, p, "ssh.users/save"); got.Title != "Save the configuration" || got.Stage != engine.StageVerify {
					t.Errorf("the save: title %q, stage %v", got.Title, got.Stage)
				}
			}
			if _, err := e.Apply(context.Background(), p); err != nil {
				t.Fatal(err)
			}
			if data, _ := v.f.ReadFile(context.Background(), sshd.HardnDropIn); string(data) != tt.file || emptyAllow(string(data)) {
				t.Errorf("00-hardn.conf applied:\n%s\nwant\n%s", data, tt.file)
			}
			if data, _ := v.f.ReadFile(context.Background(), ymlPath); string(data) != ymlBase+tt.saved {
				t.Errorf("hardn.yml applied:\n%s\nwant\n%s", data, ymlBase+tt.saved)
			}
		})
	}
}

// emptyAllow reports whether data, a file or its diff, has an AllowUsers
// line with no name.
func emptyAllow(data string) bool {
	for _, l := range strings.Split(data, "\n") {
		if f := strings.Fields(strings.TrimLeft(l, "+- ")); len(f) == 1 && strings.EqualFold(f[0], "AllowUsers") {
			return true
		}
	}
	return false
}

// TestUsersNothingToDo: a name the list has, a name it lacks removed, and
// the list set to itself plan nothing, and save nothing.
func TestUsersNothingToDo(t *testing.T) {
	for _, c := range []sshchange.Users{add("george"), remove("bob"), set("george")} {
		v := listed(debianVM(t), "george")
		_, p, _ := planUsers(t, v, c, "")
		if err := p.Err(); err != nil || !p.Empty() {
			t.Errorf("%+v: %v, %d changes; want none", c, err, len(p.Changes))
		}
	}
	v := debianVM(t)
	if _, p, _ := planUsers(t, v, remove("george"), ""); p.Err() != nil || !p.Empty() {
		t.Errorf("remove with no list: %v, %d changes", p.Err(), len(p.Changes))
	}
}

// TestUsersRefusals: every refusal, before anything is written, in the
// decided words with its code.
func TestUsersRefusals(t *testing.T) {
	const tail = " hardn changes its own file alone: "
	for _, tt := range []struct {
		name   string
		host   func(*testing.T) *vm
		c      sshchange.Users
		code   string
		is     error
		words  string
		getenv func(string) string
	}{
		{name: "AllowUsers in another drop-in", host: func(t *testing.T) *vm {
			return debianVM(t).file(sshd.DropInDir+"/10-allow.conf", "AllowUsers george\n")
		},
			c: add("alice"), code: "SSH_USERS_SET_ELSEWHERE", is: sshchange.ErrUsersElsewhere,
			words: "AllowUsers is set in 10-allow.conf." + tail + "edit that file, or move the line into 00-hardn.conf."},
		{name: "DenyUsers in sshd_config", host: func(t *testing.T) *vm {
			return debianVM(t).file(sshd.MainConfig, debianMain+"DenyUsers bob\n")
		}, c: add("george"), code: "SSH_USERS_SET_ELSEWHERE", is: sshchange.ErrUsersElsewhere,
			words: "DenyUsers is set in sshd_config." + tail + "edit that file, or move the line into 00-hardn.conf."},
		{name: "AllowUsers in a Match Group block, which no probe reads", host: func(t *testing.T) *vm {
			return debianVM(t).file(sshd.DropInDir+"/20-site.conf", "Match Group staff\n    AllowUsers george\n")
		}, c: add("george"), code: "SSH_USERS_SET_ELSEWHERE", is: sshchange.ErrUsersElsewhere,
			words: "AllowUsers is set in a Match block in 20-site.conf." + tail + "edit that file."},
		{name: "a Match block's list equal to the global one", host: func(t *testing.T) *vm {
			return listed(debianVM(t), "george").file(sshd.DropInDir+"/20-site.conf", "Match Address 192.0.2.0/24\n    AllowUsers george\n")
		}, c: add("alice"), code: "SSH_USERS_SET_ELSEWHERE", is: sshchange.ErrUsersElsewhere,
			words: "AllowUsers is set in a Match block in 20-site.conf." + tail + "edit that file."},
		{name: "AllowGroups in a drop-in", host: func(t *testing.T) *vm {
			return debianVM(t).file(sshd.DropInDir+"/10-site.conf", "AllowGroups ssh-users\n")
		},
			c: add("george"), code: "SSH_USERS_GROUPS_SET", is: sshchange.ErrUsersGroups,
			words: "AllowGroups is set in 10-site.conf. hardn doesn't change allowed users there."},
		{name: "DenyGroups in hardn's own file", host: func(t *testing.T) *vm { return debianVM(t).file(sshd.HardnDropIn, hardnHead+"DenyGroups nossh\n") },
			c: add("george"), code: "SSH_USERS_GROUPS_SET", is: sshchange.ErrUsersGroups,
			words: "DenyGroups is set in 00-hardn.conf. hardn doesn't change allowed users there."},
		{name: "a pattern in hardn's own line", host: func(t *testing.T) *vm { return listed(debianVM(t), "george", "deploy*") },
			c: add("alice"), code: "SSH_USERS_PATTERN", is: sshchange.ErrUsersPattern,
			words: "AllowUsers in 00-hardn.conf has deploy*, which is no plain name. hardn sets plain names alone: edit that line."},
		{name: "a USER@HOST entry in hardn's own line", host: func(t *testing.T) *vm { return listed(debianVM(t), "george", "alice@10.0.0.0/8") },
			c: remove("george"), code: "SSH_USERS_PATTERN", is: sshchange.ErrUsersPattern,
			words: "AllowUsers in 00-hardn.conf has alice@10.0.0.0/8, which is no plain name. hardn sets plain names alone: edit that line."},
		{name: "a name that is a pattern", host: debianVM, c: add("deploy*"), code: "SSH_USERS_NAME", is: sshchange.ErrUsersName,
			words: `"deploy*" is no plain account name. Use a name with no space, comma, *, ?, ! or @.`},
		{name: "a name in DenyUsers", host: func(t *testing.T) *vm {
			return listed(debianVM(t), "george").file(sshd.HardnDropIn, hardnHead+"AllowUsers george\nDenyUsers bob\n")
		}, c: add("bob"), code: "SSH_USER_DENIED", is: sshchange.ErrUserDenied, words: "bob is in DenyUsers. Take bob out of it first."},
		{name: "the first name is not the session's user", host: debianVM, c: add("alice"), code: "SSH_USERS_SESSION_LEFT_OUT", is: sshchange.ErrUsersSession,
			words: "You're logged in as george. Add george first."},
		{name: "the session's user removed", host: func(t *testing.T) *vm { return listed(debianVM(t), "george", "alice") }, c: remove("george"),
			code: "SSH_USERS_SESSION_LEFT_OUT", is: sshchange.ErrUsersSession,
			words: "You're logged in as george over SSH. Removing george would close the way you came in."},
		{name: "the list set without the session's user", host: debianVM, c: set("alice"), code: "SSH_USERS_SESSION_LEFT_OUT", is: sshchange.ErrUsersSession,
			words: "You're logged in as george. Add george first."},
		{name: "the session's line not in sshd's log", host: func(t *testing.T) *vm { v := debianVM(t); v.log = ""; return v }, c: add("george"),
			code: "SSH_SESSION_NOT_LOGGED", is: sshchange.ErrNoSession,
			words: "hardn can't tell how you logged in: sshd's log has no line for this connection. Nothing that closes a way in can change."},
		{name: "nobody logged in", host: func(t *testing.T) *vm {
			v := debianVM(t)
			v.session = revert.Session{Remote: true, Source: revert.SourceNoLogin}
			return v
		}, c: add("george"), code: "NO_LOGIN", is: revert.ErrNoLogin, words: "nobody is logged in to confirm it."},
		{name: "nobody logged in, a name added to the list", host: func(t *testing.T) *vm {
			v := listed(debianVM(t), "george")
			v.session = revert.Session{Remote: true, Source: revert.SourceNoLogin}
			return v
		}, c: add("alice"), code: "NO_LOGIN", is: revert.ErrNoLogin, words: "nobody is logged in to confirm it."},
		{name: "from a console: no admin in the list who logs in by key", host: func(t *testing.T) *vm { return debianVM(t).console() }, c: add("alice"),
			code: "SSH_NO_ADMIN_LOGIN", is: sshchange.ErrNoAdmin,
			words: "No admin could log in over SSH afterwards: george isn't in AllowUsers; alice has no key sshd reads. Fix that first."},
		{name: "root's session leaving root out, no admin provable", host: func(t *testing.T) *vm { return rootSession(debianVM(t)) }, c: add("alice"), getenv: asRoot,
			code: "SSH_NO_ADMIN_LOGIN", is: sshchange.ErrNoAdmin,
			words: "No admin could log in over SSH afterwards: george isn't in AllowUsers; alice has no key sshd reads. Fix that first."},
		{name: "the only admin in the list removed", host: func(t *testing.T) *vm {
			return rootSession(listed(debianVM(t), "george", "alice"))
		}, c: remove("george"), getenv: asRoot, code: "SSH_NO_ADMIN_LOGIN", is: sshchange.ErrNoAdmin,
			words: "No admin could log in over SSH afterwards: george isn't in AllowUsers; alice has no key sshd reads. Fix that first."},
		{name: "Proxmox VE: root is kept", host: func(t *testing.T) *vm { return listed(pveVM(t), "alice", "root") }, c: remove("root"), getenv: asRoot,
			code: "SSH_PVE_ROOT_KEPT", is: sshchange.ErrPVERootKept,
			words: "root stays in the list on Proxmox VE: the cluster's nodes log in to each other as root by key."},
		{name: "hardn's old files first", host: func(t *testing.T) *vm {
			return debianVM(t).file(sshd.DropInDir+"/hardn.conf", legacyMain)
		}, c: add("george"), code: "SSH_MIGRATE_FIRST", is: steps.ErrMigrateFirst,
			words: "hardn's old SSH files are still here (hardn.conf). Move them into 00-hardn.conf first: item 4."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := tt.host(t)
			before := snapshot(v)
			c := tt.c
			c.Getenv = tt.getenv
			_, p, _ := planUsers(t, v, c, "")
			rf := refusalOf(t, p)
			if rf.Code != tt.code || !errors.Is(rf, tt.is) || output.CodeOf(rf) != tt.code {
				t.Errorf("code %s (registry %s), is %v: %v; want %s", rf.Code, output.CodeOf(rf), errors.Is(rf, tt.is), rf, tt.code)
			}
			if got := screenkit.RefusalWords(rf); got != tt.words {
				t.Errorf("words\n%q\nwant\n%q", got, tt.words)
			}
			if after := snapshot(v); len(after) != len(before) {
				t.Errorf("the refusal wrote: %d files, were %d", len(after), len(before))
			}
		})
	}
	// An empty list is no refusal in words: only Remove removes the line.
	v := debianVM(t)
	if _, err := (sshchange.Users{Action: sshchange.UsersSet, Getenv: sudoGeorge}).Plan(context.Background(), v.sys(),
		engine.Input{Facts: v.facts, Session: v.session, Config: &config.Config{}}); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("an empty list: %v, want fs.ErrInvalid", err)
	}
}

// TestUsersUnfound: a list sshd -T shows that the files read do not give
// (a file another Include reads) refuses every change: hardn's line would
// not be the list in force.
func TestUsersUnfound(t *testing.T) {
	v := debianVM(t)
	r := read(t, v, sudoGeorge)
	r.Effective.AllowUsers = sshd.Set{Values: []string{"deploy"}, Known: true}
	err := r.UsersRefusal()
	if !errors.Is(err, sshchange.ErrNotRead) || output.CodeOf(err) != "SSH_SETTINGS_NOT_READ" {
		t.Fatalf("refusal %v", err)
	}
	if got, want := screenkit.RefusalWords(err), "sshd -T shows AllowUsers deploy, which hardn can't find in sshd's files. Allowed users can't change until it can."; got != want {
		t.Errorf("words %q, want %q", got, want)
	}
	r = read(t, v, sudoGeorge)
	r.Effective.DenyGroups = sshd.Set{}
	if err := r.UsersRefusal(); !errors.Is(err, sshchange.ErrNotRead) {
		t.Errorf("DenyGroups not known: %v, want not read", err)
	}
}

// TestUsersUnreadFiles: what hardn's reading of the files could miss
// refuses. An Include line besides the stock one names files hardn does
// not read, where a list or a Match block may be set; and where sshd's own
// answer for an admin is another list than the global one, a Match block
// hardn has not read sets it, so the list as it would be proves nothing.
func TestUsersUnreadFiles(t *testing.T) {
	// sshd's reading already refuses such a line (the validation copy
	// cannot reproduce it): no SSH change is planned.
	for _, v := range []*vm{debianVM(t).file(sshd.MainConfig, debianMain+"Include /etc/ssh/extra/*.conf\n"),
		debianVM(t).file(sshd.DropInDir+"/10-more.conf", "include /etc/ssh/more.conf\n")} {
		_, p, _ := planUsers(t, v, add("george"), "")
		if rf := refusalOf(t, p); rf.Code != "SSH_SETTINGS_NOT_READ" || !errors.Is(rf, sshchange.ErrNotRead) {
			t.Errorf("an Include besides the stock one: %s, %v", rf.Code, rf)
		}
	}
	// And the allowed users' own check of the files read, should that
	// reading ever pass one.
	r := read(t, debianVM(t), sudoGeorge)
	r.Found.Main = append(r.Found.Main, "Include /etc/ssh/extra/*.conf\n"...)
	err := r.UsersRefusal()
	if got, want := screenkit.RefusalWords(err), `sshd_config has "Include /etc/ssh/extra/*.conf", a file hardn doesn't read. Allowed users can't change until that line is gone.`; got != want ||
		!errors.Is(err, sshchange.ErrNotRead) {
		t.Errorf("words %q (%v), want %q", got, err, want)
	}

	// A Match block in a file hardn's reading lacks: sshd applies it.
	v := debianVM(t).file(sshd.DropInDir+"/20-site.conf", "Match Address 192.0.2.0/24\n    AllowUsers alice\n")
	r = read(t, v, sudoGeorge)
	r.Found.DropIns = nil
	c := add("george")
	c.Getenv = sudoGeorge
	_, err = r.UsersNext(context.Background(), v.sys(), c)
	if !errors.Is(err, sshchange.ErrNoAdmin) || !strings.Contains(screenkit.RefusalWords(err), "a Match block sets AllowUsers for george") {
		t.Errorf("a Match block not read: %v", err)
	}
}

// TestUsersSessions: who the change may leave out. From a console the
// admin proof alone; root's own session may leave root out where an admin
// in the list logs in by key and becomes root (B2).
func TestUsersSessions(t *testing.T) {
	t.Run("from a console, an admin in the list by key", func(t *testing.T) {
		_, p, _ := planUsers(t, debianVM(t).console(), add("george"), "")
		if err := p.Err(); err != nil || p.Empty() {
			t.Fatalf("plan: %v, %d changes", err, len(p.Changes))
		}
	})
	t.Run("root's session leaves root out, george provable", func(t *testing.T) {
		v := rootSession(debianVM(t))
		c := add("george")
		c.Getenv = asRoot
		_, p, _ := planUsers(t, v, c, "")
		if err := p.Err(); err != nil || p.Empty() {
			t.Fatalf("plan: %v, %d changes", err, len(p.Changes))
		}
		if got := findings(t, p); !slices.Contains(got, "SSH_USERS_ROOT_LEFT_OUT: root can no longer log in over SSH") {
			t.Errorf("findings %q, want root can no longer log in over SSH", got)
		}
	})
	t.Run("an admin whose sudo asks a password they haven't got doesn't count", func(t *testing.T) {
		v := newVM(t, debian13(), false, george, alice) // no NOPASSWD rule: george's password is "!"
		_, p, _ := planUsers(t, v, add("george"), "")
		if rf := refusalOf(t, p); rf.Code != "SSH_NO_ADMIN_LOGIN" {
			t.Errorf("code %s, want SSH_NO_ADMIN_LOGIN", rf.Code)
		}
	})
	t.Run("adding to a list that exists is not weighed", func(t *testing.T) {
		// alice has no key and george is not in the list: a list by hand
		// that already shuts the admin out. Adding bob shuts no one out.
		v := listed(debianVM(t), "alice")
		_, p, _ := planUsers(t, v, add("bob"), "")
		if err := p.Err(); err != nil || p.Empty() {
			t.Fatalf("plan: %v, %d changes", err, len(p.Changes))
		}
	})
}

// TestUsersWarnings: what the review says and does not refuse for (R5 and
// decision 5), each a finding of the write.
func TestUsersWarnings(t *testing.T) {
	deploy := account{name: "deploy", uid: 1002, pw: "!", keys: []string{key(4, "deploy@ci")}}
	backup := account{name: "backup", uid: 1003, pw: "!", keys: []string{key(5, "backup@nas")}}
	const rootOut = "SSH_USERS_ROOT_LEFT_OUT: root can no longer log in over SSH"
	for _, tt := range []struct {
		name string
		host func(*testing.T) *vm
		c    sshchange.Users
		want []string
	}{
		{"accounts with keys left out, and root", func(t *testing.T) *vm { return newVM(t, debian13(), true, george, alice, deploy, backup) }, add("george"),
			[]string{"SSH_USERS_KEYS_NOT_LISTED: Not in the list, and has SSH keys: deploy, backup", rootOut}},
		{"a name with no local account", func(t *testing.T) *vm { return listed(debianVM(t), "george") }, add("ldapuser"),
			[]string{"SSH_USERS_NO_ACCOUNT: ldapuser has no local account"}},
		{"root left out while root login is key-only", debianVM, add("george"), []string{rootOut}},
		{"root already out: not said again", func(t *testing.T) *vm { return listed(debianVM(t), "george", "alice") }, remove("alice"), nil},
		{"root login off: root left out is nothing new", func(t *testing.T) *vm {
			return debianVM(t).file(sshd.HardnDropIn, hardnHead+"PermitRootLogin no\n")
		}, add("george"), nil},
		{"root named while root login is off", func(t *testing.T) *vm {
			return debianVM(t).file(sshd.HardnDropIn, hardnHead+"PermitRootLogin no\nAllowUsers george\n")
		}, add("root"), []string{"SSH_USERS_ROOT_LOGIN_OFF: root is in the list, but root login is off"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, p, _ := planUsers(t, tt.host(t), tt.c, "")
			if err := p.Err(); err != nil {
				t.Fatal(err)
			}
			if got := findings(t, p); !slices.Equal(got, tt.want) {
				t.Errorf("findings %q, want %q", got, tt.want)
			}
		})
	}
}

// TestUsersPVE: on Proxmox VE root is kept in the line and not in
// hardn.yml; removing the last other name removes the line, so that no
// "AllowUsers root" alone is left (R6); root's own key is the proof.
func TestUsersPVE(t *testing.T) {
	alicePVE := keyed(alice, 3)
	host := func(t *testing.T) *vm {
		v := newVM(t, pve9(), false, alicePVE)
		v.f.AddFile(sshd.MainConfig, []byte(sshd.IncludeLine+"\n\nPermitRootLogin yes\nUsePAM yes\n"), 0o644, 0, 0)
		v.boot()
		return rootSession(v)
	}
	t.Run("the first name: root is kept beside it", func(t *testing.T) {
		c := add("alice")
		c.Getenv = asRoot
		_, p, cfg := planUsers(t, host(t), c, "")
		if err := p.Err(); err != nil {
			t.Fatal(err)
		}
		files := change(t, p, "ssh.users/files")
		if !strings.Contains(files.Diff, "+AllowUsers alice root\n") {
			t.Errorf("00-hardn.conf:\n%s\nwant AllowUsers alice root", files.Diff)
		}
		if !slices.Equal(cfg.SshAllowedUsers, config.AllowedUsers{"alice"}) {
			t.Errorf("hardn.yml's list %q, want alice alone: root is not in hardn.yml", cfg.SshAllowedUsers)
		}
	})
	t.Run("the last other name removed: the line goes", func(t *testing.T) {
		v := host(t).file(sshd.HardnDropIn, hardnHead+"PermitRootLogin prohibit-password\nAllowUsers alice root\n")
		c := remove("alice")
		c.Getenv = asRoot
		_, p, cfg := planUsers(t, v, c, "sshAllowedUsers: [alice]\n")
		if err := p.Err(); err != nil {
			t.Fatal(err)
		}
		files := change(t, p, "ssh.users/files")
		if !strings.Contains(files.Diff, "-AllowUsers alice root\n") || strings.Contains(files.Diff, "+AllowUsers") {
			t.Errorf("00-hardn.conf keeps an AllowUsers line:\n%s", files.Diff)
		}
		if len(cfg.SshAllowedUsers) != 0 {
			t.Errorf("hardn.yml's list %q, want none", cfg.SshAllowedUsers)
		}
	})
	// Only Remove a user removes the line: with root alone in it, a change
	// that names no one but root leaves it as it is, where removing it
	// would let every account in.
	for name, c := range map[string]sshchange.Users{"add root": add("root"), "Run All's list of root": include("root"), "hardn.yml's list of root": set("root")} {
		t.Run("root alone in the line, "+name, func(t *testing.T) {
			v := host(t).file(sshd.HardnDropIn, hardnHead+"PermitRootLogin prohibit-password\nAllowUsers root\n")
			c.Getenv = asRoot
			_, p, cfg := planUsers(t, v, c, "")
			if err := p.Err(); err != nil || !p.Empty() {
				t.Errorf("plan: %v, %d changes; want none: the line stays", err, len(p.Changes))
			}
			if len(cfg.SshAllowedUsers) != 0 {
				t.Errorf("hardn.yml's list %q, want none", cfg.SshAllowedUsers)
			}
		})
	}
	t.Run("root's key is the proof", func(t *testing.T) {
		v := host(t)
		v.f.AddFile("/root/.ssh/authorized_keys", nil, 0o600, 0, 0)
		c := add("alice")
		c.Getenv = asRoot
		_, p, _ := planUsers(t, v, c, "")
		if rf := refusalOf(t, p); rf.Code != "SSH_PVE_NO_ROOT_KEY" {
			t.Errorf("code %s, want SSH_PVE_NO_ROOT_KEY", rf.Code)
		}
	})
}

// TestUsersApplyRevert: the first name applied, sshd -T showing the list
// and hardn.yml saved; then the timer's rollback, 00-hardn.conf and
// hardn.yml byte for byte as before. And the last name removed, applied:
// the file holds no AllowUsers line.
func TestUsersApplyRevert(t *testing.T) {
	ctx := context.Background()
	v := debianVM(t)
	before := snapshot(v)
	e, p, cfg := planUsers(t, v, add("george"), "")
	if err := p.Err(); err != nil {
		t.Fatal(err)
	}
	res, err := e.Apply(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if out := v.sshd([]string{"sshd", "-T", "-f", sshd.MainConfig}).Stdout; !strings.Contains(out, "allowusers george\n") {
		t.Errorf("applied: sshd -T shows\n%s", out)
	}
	saved, _ := v.f.ReadFile(ctx, ymlPath)
	if string(saved) != ymlBase+"sshAllowedUsers:\n  - george\n" || !cfg.LoadedFrom(saved) {
		t.Errorf("hardn.yml applied:\n%s(loaded from it: %v)", saved, cfg.LoadedFrom(saved))
	}
	opts := revert.Options{Now: func() time.Time { return now.Add(time.Minute) }, Hardn: hardnBinary, Reason: revert.ReasonTimeout, Plans: plans.Registry()}
	if _, err := revert.Rollback(ctx, v.sys(), res.ID, opts); err != nil {
		t.Fatal(err)
	}
	after := snapshot(v)
	for path, b := range before {
		if after[path] != b {
			t.Errorf("%s rolled back:\n%q\nwas\n%q", path, after[path], b)
		}
	}
	for path := range after {
		if _, ok := before[path]; !ok {
			t.Errorf("%s left behind", path)
		}
	}
	if saved, _ := v.f.ReadFile(ctx, ymlPath); string(saved) != ymlBase {
		t.Errorf("hardn.yml after the rollback:\n%s\nwant it as before", saved)
	}

	v = listed(debianVM(t), "george")
	e, p, _ = planUsers(t, v, remove("george"), "sshAllowedUsers: [george]\n")
	if err := p.Err(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(ctx, p); err != nil {
		t.Fatal(err)
	}
	data, _ := v.f.ReadFile(ctx, sshd.HardnDropIn)
	if string(data) != hardnHead || strings.Contains(v.sshd([]string{"sshd", "-T", "-f", sshd.MainConfig}).Stdout, "allowusers") {
		t.Errorf("the last name removed: 00-hardn.conf\n%s", data)
	}
	if saved, _ := v.f.ReadFile(ctx, ymlPath); string(saved) != ymlBase+"sshAllowedUsers: []\n" {
		t.Errorf("hardn.yml with the list emptied:\n%s", saved)
	}
}

// TestUsersNoSave: with no Save the plan is the sshd change alone, and
// with no hardn.yml loaded a save is refused before anything is planned.
func TestUsersNoSave(t *testing.T) {
	v := debianVM(t)
	c := add("george")
	c.Getenv = sudoGeorge
	_, p := planOn(t, v, c)
	if err := p.Err(); err != nil || slices.ContainsFunc(p.Changes, func(c engine.Change) bool { return c.ID == "ssh.users/save" }) {
		t.Errorf("no Save: %v, a save planned in %d changes", err, len(p.Changes))
	}
	c.Save = &config.Config{}
	_, p = planOn(t, debianVM(t), c)
	if rf := refusalOf(t, p); rf.Code != "CONFIG_NOT_LOADED" {
		t.Errorf("no hardn.yml: code %s, want CONFIG_NOT_LOADED", rf.Code)
	}
	if (sshchange.Users{}).ID() != sshchange.UsersID {
		t.Error("id")
	}
	if _, err := (sshchange.Users{}).Plan(context.Background(), v.sys(), engine.Input{}); !errors.Is(err, engine.ErrNotMigrated) {
		t.Errorf("the zero value: %v", err)
	}
}

// TestUsersRemoveUsername: Run All adds hardn.yml's users to the list
// (B3; design-users-list.md, decision 5 (a)), so removing a listed name,
// the deprecated username too, with names left, says it comes back; any
// other name, and the last name out (no list, so Run All asks nothing),
// do not. Nor does a listed name Run All does not add: one left to User
// Management, or any of a users that is not valid.
func TestUsersRemoveUsername(t *testing.T) {
	const back = "SSH_USERS_USERNAME_RETURNS: alice is in hardn.yml's users: Run All adds alice again"
	for _, tt := range []struct {
		name, yml string
		names     []string
		gone      string
		want      []string
	}{
		{"username removed", "username: alice\nsshAllowedUsers: [george, alice]\n", []string{"george", "alice"}, "alice", []string{back}},
		{"a listed user removed", "users:\n  - name: george\n  - name: alice\nsshAllowedUsers: [george, alice]\n", []string{"george", "alice"}, "alice", []string{back}},
		{"the first listed user removed", "users:\n  - name: alice\n  - name: george\nsshAllowedUsers: [george, alice]\n", []string{"george", "alice"}, "alice", []string{back}},
		{"another name removed", "username: george\nsshAllowedUsers: [george, alice]\n", []string{"george", "alice"}, "alice", nil},
		{"a listed user with no account removed", "users:\n  - name: george\n  - name: carol\nsshAllowedUsers: [george, carol]\n", []string{"george", "carol"}, "carol",
			[]string{"SSH_USERS_USERNAME_RETURNS: carol is in hardn.yml's users: Run All adds carol again"}},
		{"a listed user left to User Management removed", "users:\n  - name: george\n  - name: alice\n    sshKeys: [\"" + key(7, "alice@laptop") + "\"]\nsshAllowedUsers: [george, alice]\n",
			[]string{"george", "alice"}, "alice", nil},
		{"users not valid", "users:\n  - name: george\n  - name: alice\n  - name: alice\nsshAllowedUsers: [george, alice]\n", []string{"george", "alice"}, "alice", nil},
		{"username missing a key removed", "username: alice\nsshKeys: [\"" + key(7, "alice@laptop") + "\"]\nsshAllowedUsers: [george, alice]\n", []string{"george", "alice"}, "alice", []string{back}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := listed(debianVM(t), tt.names...)
			cfg := loadYML(t, v, tt.yml)
			c := remove(tt.gone)
			c.Getenv, c.Save = sudoGeorge, cfg
			p, err := v.engine().Plan(context.Background(), []engine.Control{c}, cfg)
			if err != nil || p.Err() != nil {
				t.Fatal(err, p.Err())
			}
			if got := findings(t, p); !slices.Equal(got, tt.want) {
				t.Errorf("findings %q, want %q", got, tt.want)
			}
		})
	}
}
