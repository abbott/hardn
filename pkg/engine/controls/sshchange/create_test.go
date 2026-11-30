package sshchange_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/sshchange"
	"github.com/abbott/hardn/pkg/engine/controls/users"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/accounts"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/sshd"
)

// A user hardn creates, and Run All's one write of 00-hardn.conf
// (_internal/docs/engineering/engine/design-allowed-users.md, B4 and B5), on the fake hosts of
// host_test.go.

// simUseradd answers useradd, userdel --remove and install -d on v, as
// pkg/engine/controls/users' tests do: the new user uid 1002, its own
// group, its home.
func simUseradd(v *vm) *vm {
	h := v.f
	inner := h.Handler
	add := func(name, line string) {
		e, _ := h.Entry(name)
		h.AddFile(name, append(e.Data, line...), e.Mode.Perm(), e.UID, e.GID)
	}
	h.Handler = func(argv []string, stdin []byte) hostfake.Response {
		name := argv[len(argv)-1]
		switch argv[0] {
		case "useradd":
			add("/etc/passwd", name+":x:1002:1002::/home/"+name+":/bin/bash\n")
			add("/etc/group", name+":x:1002:\n")
			add(accounts.ShadowFile, name+":!:20000:0:99999:7:::\n")
			h.AddDir("/home/"+name, 0o700, 1002, 1002)
			h.AddUser(host.User{Name: name, UID: 1002, GID: 1002, HomeDir: "/home/" + name})
			return hostfake.Response{}
		case "userdel":
			for _, f := range []string{"/etc/passwd", "/etc/group", accounts.ShadowFile} {
				e, _ := h.Entry(f)
				var keep []string
				for _, l := range strings.SplitAfter(string(e.Data), "\n") {
					if !strings.HasPrefix(l, name+":") {
						keep = append(keep, l)
					}
				}
				h.AddFile(f, []byte(strings.Join(keep, "")), e.Mode.Perm(), e.UID, e.GID)
			}
			_ = h.RemoveAll(context.Background(), "/home/"+name)
			return hostfake.Response{}
		case "install":
			h.AddDir(name, 0o700, 1002, 1002)
			return hostfake.Response{}
		}
		return inner(argv, stdin)
	}
	return v
}

// createBob is Create of bob, an admin whose grant asks no password, with
// a key.
func createBob() users.Admin {
	return users.Admin{Action: users.ActionCreate, Getenv: sudoGeorge,
		New: users.New{Name: "bob", Admin: true, NoPassword: true, Keys: []string{key(7, "bob@laptop")}}}
}

// ids are p's changes' IDs, the engine's own apart.
func ids(p *engine.Plan) []string {
	var out []string
	for _, c := range p.Changes {
		if c.ID != "hardn.boot-unit" {
			out = append(out, c.ID)
		}
	}
	return out
}

// notListed reports whether p's Create says the user isn't in Allowed
// Users.
func notListed(t *testing.T, p *engine.Plan) bool {
	t.Helper()
	return slices.ContainsFunc(change(t, p, users.ChangeCreate).Findings, func(f engine.Finding) bool {
		return f.Code == sshchange.CodeCreateNotListed && f.Detail == "bob isn't in Allowed Users"
	})
}

// TestCreateAddsToList: with hardn's list in force, Create adds the new
// user to it in the same plan, saves the key, and none of it is of lockout
// risk; applied, sshd -T shows both names and hardn.yml holds them.
func TestCreateAddsToList(t *testing.T) {
	ctx := context.Background()
	v := simUseradd(listed(debianVM(t), "george"))
	cfg := loadYML(t, v, ymlBase+"sshAllowedUsers: [george]\n")
	e := v.engine()
	p, err := e.Plan(ctx, []engine.Control{sshchange.Create{Admin: createBob(), Save: cfg}}, cfg)
	if err != nil || p.Err() != nil {
		t.Fatal(err, p.Err())
	}
	if p.Risk >= engine.RiskLockout {
		t.Errorf("risk %v: adding a name to a list that exists is no lockout risk", p.Risk)
	}
	want := []string{"users.admin/allow/files", "users.admin/allow/reload", "users.admin/allow/verify", "users.admin/allow/save"}
	got := ids(p)
	for _, id := range want {
		if !slices.Contains(got, id) {
			t.Errorf("changes %q lack %s", got, id)
		}
	}
	if slices.Index(got, users.ChangeCreate) > slices.Index(got, "users.admin/allow/files") {
		t.Errorf("the list is written before the account is made: %q", got)
	}
	files := change(t, p, "users.admin/allow/files")
	if files.Title != "Allow bob" || files.Risk != engine.RiskPlain || !strings.Contains(files.Diff, "+AllowUsers george bob") {
		t.Errorf("the write: %q, risk %v\n%s", files.Title, files.Risk, files.Diff)
	}
	for _, f := range files.Findings {
		if f.Code == sshchange.CodeUsersNoAccount {
			t.Errorf("the user this plan creates is warned of: %v", f)
		}
	}
	if r := change(t, p, "users.admin/allow/reload"); r.Risk != engine.RiskServiceRestart || len(r.ConfirmVia) > 0 {
		t.Errorf("the reload: risk %v, confirm via %v", r.Risk, r.ConfirmVia)
	}
	if notListed(t, p) {
		t.Error("bob is added, and said not to be in Allowed Users")
	}
	if _, err := e.Apply(ctx, p); err != nil {
		t.Fatal(err)
	}
	if data, _ := v.f.ReadFile(ctx, sshd.HardnDropIn); string(data) != hardnHead+"AllowUsers george bob\n" {
		t.Errorf("00-hardn.conf applied:\n%s", data)
	}
	if out := v.sshd([]string{"sshd", "-T", "-f", sshd.MainConfig}).Stdout; !strings.Contains(out, "allowusers george\nallowusers bob\n") && !strings.Contains(out, "allowusers george bob") {
		t.Errorf("sshd -T after:\n%s", out)
	}
	if data, _ := v.f.ReadFile(ctx, ymlPath); string(data) != ymlBase+"sshAllowedUsers: [george, bob]\n" {
		t.Errorf("hardn.yml applied:\n%s", data)
	}
}

// TestCreateAndTheList: where no list is in force Create is as it was;
// where one hardn does not change leaves the user out, or WarnOnly, Create
// goes ahead and says so; nothing of sshd's is planned.
func TestCreateAndTheList(t *testing.T) {
	for _, tt := range []struct {
		name     string
		host     func(*testing.T) *vm
		warnOnly bool
		warned   bool
		noKeys   bool // Create with no key: with sshd not read, users.Admin refuses one with a key
	}{
		{name: "no list", host: debianVM},
		{name: "another file's list", host: func(t *testing.T) *vm {
			return debianVM(t).file(sshd.DropInDir+"/10-allow.conf", "AllowUsers george\n")
		}, warned: true},
		{name: "another file's list, and hardn's", host: func(t *testing.T) *vm {
			return listed(debianVM(t), "george").file(sshd.DropInDir+"/10-allow.conf", "AllowUsers alice\n")
		}, warned: true},
		{name: "a group list", host: func(t *testing.T) *vm { return debianVM(t).file(sshd.DropInDir+"/10-allow.conf", "AllowGroups sudo\n") }, warned: true},
		{name: "a pattern in hardn's line", host: func(t *testing.T) *vm { return listed(debianVM(t), "george", "deploy*") }, warned: true},
		{name: "a pattern that names the user", host: func(t *testing.T) *vm { return listed(debianVM(t), "george", "bo*") }},
		{name: "DenyUsers alone, of another", host: func(t *testing.T) *vm { return debianVM(t).file(sshd.DropInDir+"/10-deny.conf", "DenyUsers mallory\n") }},
		{name: "hardn's list, warn only", host: func(t *testing.T) *vm { return listed(debianVM(t), "george") }, warnOnly: true, warned: true},
		{name: "sshd not read", host: func(t *testing.T) *vm { v := listed(debianVM(t), "george"); v.sshdFail = "sshd: bad\r\n"; return v }, noKeys: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := tt.host(t)
			cfg := loadYML(t, v, ymlBase)
			bob := createBob()
			if tt.noKeys {
				bob.New.Keys = nil
			}
			p, err := v.engine().Plan(context.Background(), []engine.Control{sshchange.Create{Admin: bob, Save: cfg, WarnOnly: tt.warnOnly}}, cfg)
			if err != nil || p.Err() != nil {
				t.Fatal(err, p.Err())
			}
			for _, id := range ids(p) {
				if strings.HasPrefix(id, sshchange.CreateAllowID) {
					t.Errorf("planned %s", id)
				}
			}
			if got := notListed(t, p); got != tt.warned {
				t.Errorf("says bob isn't in Allowed Users: %v, want %v", got, tt.warned)
			}
			if len(cfg.SshAllowedUsers) != 0 {
				t.Errorf("hardn.yml's key changed: %v", cfg.SshAllowedUsers)
			}
		})
	}
}

// TestCreateNoFile: with no hardn.yml loaded the name is added to sshd
// alone; any other action is users.Admin's.
func TestCreateNoFile(t *testing.T) {
	v := listed(debianVM(t), "george")
	_, p := planOn(t, v, sshchange.Create{Admin: createBob(), Save: &config.Config{}})
	if err := p.Err(); err != nil {
		t.Fatal(err)
	}
	got := ids(p)
	if !slices.Contains(got, "users.admin/allow/verify") || slices.Contains(got, "users.admin/allow/save") {
		t.Errorf("changes %q", got)
	}
	if _, err := (sshchange.Create{}).Plan(context.Background(), v.sys(), engine.Input{}); !errors.Is(err, engine.ErrNotMigrated) {
		t.Errorf("the zero value: %v", err)
	}
}

// include is Run All's change of the allowed users: names added, none
// removed.
func include(names ...string) sshchange.Users {
	return sshchange.Users{Action: sshchange.UsersInclude, List: names, Getenv: sudoGeorge}
}

// TestUsersInclude: Run All's action starts the list, adds what it lacks,
// and never takes a name out.
func TestUsersInclude(t *testing.T) {
	for _, tt := range []struct {
		name  string
		host  func(*testing.T) *vm
		c     sshchange.Users
		file  string
		title string
	}{
		{name: "no list: it starts", host: debianVM, c: include("george", "alice"), file: hardnHead + "AllowUsers george alice\n", title: "Allow george, alice"},
		{name: "names added", host: func(t *testing.T) *vm { return listed(debianVM(t), "george") }, c: include("george", "alice"),
			file: hardnHead + "AllowUsers george alice\n", title: "Allow alice"},
		{name: "a name sshd has stays", host: func(t *testing.T) *vm { return listed(debianVM(t), "george", "deploy") }, c: include("alice"),
			file: hardnHead + "AllowUsers george deploy alice\n", title: "Allow alice"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := tt.host(t)
			e, p := planOn(t, v, tt.c)
			if err := p.Err(); err != nil || p.Risk != engine.RiskLockout {
				t.Fatalf("plan: %v, risk %v", err, p.Risk)
			}
			if got := change(t, p, "ssh.users/files").Title; got != tt.title {
				t.Errorf("title %q, want %q", got, tt.title)
			}
			if _, err := e.Apply(context.Background(), p); err != nil {
				t.Fatal(err)
			}
			if data, _ := v.f.ReadFile(context.Background(), sshd.HardnDropIn); string(data) != tt.file {
				t.Errorf("00-hardn.conf applied:\n%s\nwant\n%s", data, tt.file)
			}
		})
	}
	_, p := planOn(t, listed(debianVM(t), "george", "deploy"), include("george"))
	if err := p.Err(); err != nil || !p.Empty() {
		t.Errorf("every name there: %v, %d changes", err, len(p.Changes))
	}
	_, p = planOn(t, debianVM(t), include("alice"))
	if rf := refusalOf(t, p); !errors.Is(rf, sshchange.ErrUsersSession) || !strings.Contains(rf.Why+rf.Fix, "sshAllowedUsers") {
		t.Errorf("the session's user left out: %v", rf)
	}
}

// TestOneWrite is B4's answer, from the engine: root login off and the
// allowed users as two controls are refused as one plan, each backing up
// and writing 00-hardn.conf from the host as it is; as one control,
// sshchange.LoginUsers, they are one write, one reload and one check.
func TestOneWrite(t *testing.T) {
	ctx := context.Background()
	two := []engine.Control{sshchange.Disallow{Root: disallow}, include("george")}
	p, err := debianVM(t).engine().Plan(ctx, two, &config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Err(); !errors.Is(err, engine.ErrConflict) {
		t.Fatalf("two controls in one plan: %v, want engine.ErrConflict", err)
	}

	v := debianVM(t)
	e, p := planOn(t, v, sshchange.LoginUsers{Disallow: sshchange.Disallow{Root: disallow}, Users: include("george")})
	if err := p.Err(); err != nil || p.Risk != engine.RiskLockout {
		t.Fatalf("one control: %v, risk %v", err, p.Risk)
	}
	if got, want := ids(p), []string{"ssh.login/files", "ssh.login/reload", "ssh.login/verify"}; !slices.Equal(got, want) {
		t.Errorf("changes %q, want %q", got, want)
	}
	files := change(t, p, "ssh.login/files")
	if files.Title != "Allow george alone, root login off" || !strings.Contains(files.Diff, "+AllowUsers george") || !strings.Contains(files.Diff, "+PermitRootLogin no") {
		t.Errorf("the write %q:\n%s", files.Title, files.Diff)
	}
	if _, err := e.Apply(ctx, p); err != nil {
		t.Fatal(err)
	}
	out := v.sshd([]string{"sshd", "-T", "-f", sshd.MainConfig}).Stdout
	if !strings.Contains(out, "allowusers george\n") || !strings.Contains(out, "permitrootlogin no\n") {
		t.Errorf("sshd -T after:\n%s", out)
	}
}

// TestOneWriteProof: root login off is proven on the list as it will be.
// alice, the one admin the new list names, has no key: refused, though
// george could log in today. Root login already off: the list alone. The
// list already there: root login off alone.
func TestOneWriteProof(t *testing.T) {
	both := func(names ...string) sshchange.LoginUsers {
		return sshchange.LoginUsers{Disallow: sshchange.Disallow{Root: disallow}, Users: include(names...)}
	}
	v := debianVM(t).console()
	_, p := planOn(t, v, both("alice"))
	if rf := refusalOf(t, p); !errors.Is(rf, sshchange.ErrNoAdmin) {
		t.Errorf("no admin in the new list can log in: %v", rf)
	}
	v = debianVM(t).file(sshd.HardnDropIn, hardnHead+"PermitRootLogin no\n")
	_, p = planOn(t, v, both("george"))
	if err := p.Err(); err != nil || !strings.Contains(change(t, p, "ssh.login/files").Diff, "+AllowUsers george") || strings.Contains(change(t, p, "ssh.login/files").Diff, "+PermitRootLogin") {
		t.Errorf("root login off already: %v", err)
	}
	v = listed(debianVM(t), "george")
	_, p = planOn(t, v, both("george"))
	if err := p.Err(); err != nil || change(t, p, "ssh.login/files").Title != "Disallow root login" {
		t.Errorf("the list there already: %v", err)
	}
}

// TestCreatePVE: on Proxmox VE the name is added where root is key-only
// already, root kept in the line and out of hardn.yml; where adding it
// would also make root key-only, which is no widening, it is not added and
// the plan says so.
func TestCreatePVE(t *testing.T) {
	bob := users.Admin{Action: users.ActionCreate, Getenv: asRoot, New: users.New{Name: "bob", Keys: []string{key(7, "bob@laptop")}}}
	for _, tt := range []struct {
		name, root string
		added      bool
	}{{"root key-only already", "prohibit-password", true}, {"root by password too", "yes", false}} {
		t.Run(tt.name, func(t *testing.T) {
			v := newVM(t, pve9(), false, keyed(alice, 3))
			v.f.AddFile(sshd.MainConfig, []byte(sshd.IncludeLine+"\n\nPermitRootLogin "+tt.root+"\nUsePAM yes\n"), 0o644, 0, 0)
			v.boot()
			v = rootSession(v).file(sshd.HardnDropIn, hardnHead+"AllowUsers alice root\n")
			cfg := loadYML(t, v, "sshAllowedUsers: [alice]\n")
			p, err := v.engine().Plan(context.Background(), []engine.Control{sshchange.Create{Admin: bob, Save: cfg}}, cfg)
			if err != nil || p.Err() != nil {
				t.Fatal(err, p.Err())
			}
			got := ids(p)
			if added := slices.Contains(got, "users.admin/allow/files"); added != tt.added || notListed(t, p) == tt.added || p.Risk >= engine.RiskLockout {
				t.Fatalf("changes %q, says not listed %v, risk %v; want added %v", got, notListed(t, p), p.Risk, tt.added)
			}
			if !tt.added {
				return
			}
			if d := change(t, p, "users.admin/allow/files").Diff; !strings.Contains(d, "+AllowUsers alice bob root\n") {
				t.Errorf("the write:\n%s", d)
			}
			if !slices.Equal(cfg.SshAllowedUsers, config.AllowedUsers{"alice", "bob"}) {
				t.Errorf("hardn.yml's list %q: root is not in it", cfg.SshAllowedUsers)
			}
		})
	}
}

// TestCreateSavesTheKey: Create saves hardn.yml's own names and the new
// one, not sshd's list: a name the key has that sshd lacks stays. A key
// that is not valid is not written over: the name is not added, and the
// plan says the user isn't in Allowed Users.
func TestCreateSavesTheKey(t *testing.T) {
	ctx := context.Background()
	v := simUseradd(listed(debianVM(t), "george"))
	cfg := loadYML(t, v, ymlBase+"sshAllowedUsers: [george, alice]\n")
	e := v.engine()
	p, err := e.Plan(ctx, []engine.Control{sshchange.Create{Admin: createBob(), Save: cfg}}, cfg)
	if err != nil || p.Err() != nil {
		t.Fatal(err, p.Err())
	}
	if files := change(t, p, "users.admin/allow/files"); !strings.Contains(files.Diff, "+AllowUsers george bob\n") {
		t.Errorf("the write:\n%s", files.Diff)
	}
	if _, err := e.Apply(ctx, p); err != nil {
		t.Fatal(err)
	}
	if data, _ := v.f.ReadFile(ctx, ymlPath); string(data) != ymlBase+"sshAllowedUsers: [george, alice, bob]\n" {
		t.Errorf("hardn.yml applied:\n%s\nwant alice kept", data)
	}

	for name, key := range map[string]string{"a pattern": `["alice@10.0.0.0/8"]`, "no list": "george"} {
		t.Run(name, func(t *testing.T) {
			v := simUseradd(listed(debianVM(t), "george"))
			cfg := loadYML(t, v, ymlBase+"sshAllowedUsers: "+key+"\n")
			was := slices.Clone(cfg.SshAllowedUsers)
			p, err := v.engine().Plan(ctx, []engine.Control{sshchange.Create{Admin: createBob(), Save: cfg}}, cfg)
			if err != nil || p.Err() != nil {
				t.Fatal(err, p.Err())
			}
			for _, id := range ids(p) {
				if strings.HasPrefix(id, sshchange.CreateAllowID) {
					t.Errorf("planned %s", id)
				}
			}
			if !notListed(t, p) || !slices.Equal(cfg.SshAllowedUsers, was) {
				t.Errorf("said not listed: %v; the key %q, was %q", notListed(t, p), cfg.SshAllowedUsers, was)
			}
		})
	}
}

// createTwo is Create of bob and carol in one plan, hardn.yml's users
// (_internal/docs/engineering/engine/design-users-list.md §1).
func createTwo() users.Admin {
	return users.Admin{Action: users.ActionCreate, Getenv: sudoGeorge, All: []users.New{
		{Name: "bob", Admin: true, NoPassword: true, Keys: []string{key(7, "bob@laptop")}},
		{Name: "carol", Admin: true, NoPassword: true}}}
}

// TestCreateAllAddsToList: with several users created in one plan, the
// names are added to hardn's list in one write, after both accounts, and
// hardn.yml is saved once with both.
func TestCreateAllAddsToList(t *testing.T) {
	v := listed(debianVM(t), "george")
	cfg := loadYML(t, v, ymlBase+"sshAllowedUsers: [george]\n")
	p, err := v.engine().Plan(context.Background(), []engine.Control{sshchange.Create{Admin: createTwo(), Save: cfg}}, cfg)
	if err != nil || p.Err() != nil {
		t.Fatal(err, p.Err())
	}
	got := ids(p)
	for _, id := range []string{"users.admin/create/bob", "users.admin/create/carol", "users.admin/allow/files", "users.admin/allow/reload", "users.admin/allow/verify", "users.admin/allow/save"} {
		if n := len(slices.DeleteFunc(slices.Clone(got), func(g string) bool { return g != id })); n != 1 {
			t.Errorf("changes %q have %s %d times, want once", got, id, n)
		}
	}
	files := change(t, p, "users.admin/allow/files")
	if files.Title != "Allow bob, carol" || files.Risk != engine.RiskPlain || !strings.Contains(files.Diff, "+AllowUsers george bob carol") ||
		!slices.Contains(files.After, "users.admin/create/bob") || !slices.Contains(files.After, "users.admin/create/carol") {
		t.Errorf("the write: %q, risk %v, after %q\n%s", files.Title, files.Risk, files.After, files.Diff)
	}
	if slices.Index(got, "users.admin/create/carol") > slices.Index(got, "users.admin/allow/files") {
		t.Errorf("the list is written before the accounts are made: %q", got)
	}
	for _, f := range files.Findings {
		if f.Code == sshchange.CodeUsersNoAccount {
			t.Errorf("a user this plan creates is warned of: %v", f)
		}
	}
	if !slices.Equal(cfg.SshAllowedUsers, config.AllowedUsers{"george", "bob", "carol"}) {
		t.Errorf("hardn.yml's key to save: %q", cfg.SshAllowedUsers)
	}
	if p.Risk >= engine.RiskLockout {
		t.Errorf("risk %v", p.Risk)
	}

	// Warn only: each user left out is said on their own account.
	v = listed(debianVM(t), "george")
	cfg = loadYML(t, v, ymlBase)
	p, err = v.engine().Plan(context.Background(), []engine.Control{sshchange.Create{Admin: createTwo(), WarnOnly: true}}, cfg)
	if err != nil || p.Err() != nil {
		t.Fatal(err, p.Err())
	}
	for _, name := range []string{"bob", "carol"} {
		if !slices.ContainsFunc(change(t, p, users.ChangeFor(users.ChangeCreate, name)).Findings, func(f engine.Finding) bool {
			return f.Code == sshchange.CodeCreateNotListed && f.Detail == name+" isn't in Allowed Users"
		}) {
			t.Errorf("no finding that %s isn't in Allowed Users", name)
		}
	}
}

// TestCreateAllOneDenied: one created user hardn's DenyUsers names is left
// out, said on their account, and the other is still added to the list.
func TestCreateAllOneDenied(t *testing.T) {
	v := debianVM(t).file(sshd.HardnDropIn, hardnHead+"AllowUsers george\nDenyUsers bob\n")
	cfg := loadYML(t, v, ymlBase+"sshAllowedUsers: [george]\n")
	p, err := v.engine().Plan(context.Background(), []engine.Control{sshchange.Create{Admin: createTwo(), Save: cfg}}, cfg)
	if err != nil || p.Err() != nil {
		t.Fatal(err, p.Err())
	}
	files := change(t, p, "users.admin/allow/files")
	if files.Title != "Allow carol" || !strings.Contains(files.Diff, "+AllowUsers george carol") || slices.Contains(files.After, "users.admin/create/bob") {
		t.Errorf("the write: %q, after %q\n%s", files.Title, files.After, files.Diff)
	}
	said := func(name string) bool {
		return slices.ContainsFunc(change(t, p, users.ChangeFor(users.ChangeCreate, name)).Findings, func(f engine.Finding) bool {
			return f.Code == sshchange.CodeCreateNotListed && f.Detail == name+" isn't in Allowed Users"
		})
	}
	if !said("bob") || said("carol") {
		t.Errorf("not in Allowed Users said of bob: %v, of carol: %v", said("bob"), said("carol"))
	}
	if !slices.Equal(cfg.SshAllowedUsers, config.AllowedUsers{"george", "carol"}) {
		t.Errorf("hardn.yml's key to save: %q", cfg.SshAllowedUsers)
	}
}
