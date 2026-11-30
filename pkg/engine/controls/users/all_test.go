package users_test

import (
	"context"
	"errors"
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/users"
	"github.com/abbott/hardn/pkg/host/accounts"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/output"
)

// Create of several users in one plan (_internal/docs/engineering/engine/design-users-list.md
// §7): hardn.yml's users, as Run All and -c plan them.

var (
	key5 = testKey(5, "dave@laptop")
	key6 = testKey(6, "dave@desk")
)

// simMany is simAccounts for several new users: each useradd takes the
// next uid from 1002, and install -d finds the user by name.
func simMany(h *hostfake.System) {
	inner := h.Handler
	edit := func(name string, f func(lines []string) []string) {
		e, _ := h.Entry(name)
		h.AddFile(name, []byte(strings.Join(f(strings.SplitAfter(string(e.Data), "\n")), "")), e.Mode.Perm(), e.UID, e.GID)
	}
	uids, next := map[string]int{}, 1002
	h.Handler = func(argv []string, stdin []byte) hostfake.Response {
		name := argv[len(argv)-1]
		switch argv[0] {
		case "useradd":
			uid := next
			uids[name], next = uid, next+1
			for f, line := range map[string]string{"/etc/passwd": ":x:%d:%d::/home/" + name + ":/bin/bash\n", "/etc/group": ":x:%d:\n", accounts.ShadowFile: ":!:20000:0:99999:7:::\n"} {
				line = name + strings.ReplaceAll(line, "%d", itoa(uid))
				edit(f, func(ls []string) []string { return append(ls, line) })
			}
			h.AddDir("/home/"+name, 0o700, uid, uid)
			return hostfake.Response{}
		case "userdel":
			for _, f := range []string{"/etc/passwd", "/etc/group", accounts.ShadowFile} {
				edit(f, func(ls []string) []string {
					return slices.DeleteFunc(ls, func(l string) bool { return strings.HasPrefix(l, name+":") })
				})
			}
			_ = h.RemoveAll(context.Background(), "/home/"+name)
			return hostfake.Response{}
		case "install": // install -d -m 700 -o USER -g GROUP DIR
			h.AddDir(name, 0o700, uids[argv[5]], uids[argv[5]])
			return hostfake.Response{}
		}
		return inner(argv, stdin)
	}
}

func itoa(n int) string {
	return string([]byte{byte('0' + n/1000%10), byte('0' + n/100%10), byte('0' + n/10%10), byte('0' + n%10)})
}

// two are carol, whose admin rights ask no password, with one key, and
// dave with two.
func two() []users.New {
	return []users.New{{Name: "carol", Admin: true, NoPassword: true, Keys: []string{key4}}, {Name: "dave", Admin: true, Keys: []string{key5, key6}}}
}

func idsOf(p *engine.Plan) (ids, summaries []string) {
	for _, c := range p.Changes {
		ids, summaries = append(ids, c.ID), append(summaries, c.Summary)
	}
	return ids, summaries
}

// TestCreateAll: two listed users, neither there: one plan creates both,
// each user's changes after their own account, in the list's order, their
// ids carrying the name; applied, each has their own keys in their own
// authorized_keys and their own rights file, and adminNoPassword on one
// entry makes that user's rule alone ask no password.
func TestCreateAll(t *testing.T) {
	e, p, _, h := planOn(t, keyed(sshdKeys, both()), users.Admin{Action: users.ActionCreate, All: two()})
	ids, summaries := idsOf(p)
	wantIDs := []string{"users.admin/create/carol", "users.admin/grant/carol", "users.admin/keys/carol", "users.admin/create/dave", "users.admin/grant/dave", "users.admin/keys/dave"}
	want := []string{"Create user carol", "Let carol use sudo", "Add carol's key", "Create user dave", "Let dave use sudo", "Add dave's keys"}
	if p.Err() != nil || p.Risk != engine.RiskPlain || !slices.Equal(ids, wantIDs) || !slices.Equal(summaries, want) {
		t.Fatalf("%v, risk %v\n%q\n%q", p.Err(), p.Risk, ids, summaries)
	}
	for _, c := range p.Changes {
		if c.ID != users.ChangeFor(users.ChangeCreate, "carol") && c.ID != users.ChangeFor(users.ChangeCreate, "dave") && len(c.After) != 1 {
			t.Errorf("%s runs after %q, want its user's account", c.ID, c.After)
		}
	}
	simMany(h)
	if _, err := e.Apply(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	for name, w := range map[string]struct {
		keys, grant string
		uid         int
	}{"carol": {key4 + "\n", "carol ALL=(ALL) NOPASSWD: ALL\n", 1002}, "dave": {key5 + "\n" + key6 + "\n", "dave ALL=(ALL) ALL\n", 1003}} {
		k, _ := h.Entry("/home/" + name + "/.ssh/authorized_keys")
		g, _ := h.Entry(grantDir + "hardn-grant-" + name)
		if string(k.Data) != w.keys || k.Mode.Perm() != 0o600 || k.UID != w.uid || string(g.Data) != "# Managed by hardn\n"+w.grant {
			t.Errorf("%s: keys %q %v uid %d, grant %q", name, k.Data, k.Mode, k.UID, g.Data)
		}
	}

	// One user in All: the same plan as New's, its ids named.
	_, p, _, _ = planOn(t, keyed(sshdKeys, both()), users.Admin{Action: users.ActionCreate, All: two()[:1]})
	if ids, _ := idsOf(p); p.Err() != nil || !slices.Equal(ids, wantIDs[:3]) {
		t.Errorf("one user: %v, %q", p.Err(), ids)
	}
}

// TestCreateAllRefusals: one user's refusal refuses the whole plan, naming
// the user, and no one is created: a key that is not one, a name hardn
// does not create, a name taken; a name twice is not valid.
func TestCreateAllRefusals(t *testing.T) {
	for _, tc := range []struct {
		name        string
		change      func(all []users.New)
		code, words string
	}{
		{"a key that is not one", func(all []users.New) { all[1].Keys = []string{key5, "ssh-rsa AAAA"} }, "AUTHKEYS_NOT_KEY", "dave's key 2 isn't an OpenSSH public key, such as ssh-ed25519 AAAA… name."},
		{"a name hardn does not create", func(all []users.New) { all[1].Name = "Dave" }, "USERS_NAME_FORM",
			`"Dave" isn't a name hardn creates: use lower-case letters, digits, - and _, starting with a letter or _, up to 32.`},
		{"a name taken", func(all []users.New) { all[1].Name = "george" }, "USERS_NAME_TAKEN", "george already exists."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			all := two()
			tc.change(all)
			_, p, _, h := planOn(t, keyed(sshdKeys, both()), users.Admin{Action: users.ActionCreate, All: all})
			refused(t, p, tc.code, tc.words)
			if len(p.Changes) != 0 || ran(h, "useradd") {
				t.Errorf("%d changes planned, useradd ran %v", len(p.Changes), ran(h, "useradd"))
			}
		})
	}
	all := append(two(), two()[0])
	if _, p, _, _ := planOn(t, keyed(sshdKeys, both()), users.Admin{Action: users.ActionCreate, All: all}); !errors.Is(p.Err(), fs.ErrInvalid) {
		t.Errorf("a name twice: %v, want fs.ErrInvalid", p.Err())
	}
}

// TestCreateAllRollback: two users, the second's keys failing at apply:
// the rollback removes both accounts, their homes and their rights files,
// and the error names the change that failed.
func TestCreateAllRollback(t *testing.T) {
	s := keyed(sshdKeys, both())
	s.fail = map[string]error{"write /home/dave/.ssh/authorized_keys": fs.ErrPermission}
	e, p, _, h := planOn(t, s, users.Admin{Action: users.ActionCreate, All: two()})
	simMany(h)
	res, err := e.Apply(context.Background(), p)
	if !errors.Is(err, fs.ErrPermission) || !errors.Is(err, engine.ErrRolledBack) {
		t.Fatalf("apply: %v", err)
	}
	if res.Failed == nil || res.Failed.Change != users.ChangeFor(users.ChangeKeys, "dave") || !strings.Contains(err.Error(), "users.admin/keys/dave") {
		t.Errorf("failed %+v: %v; want the change users.admin/keys/dave named", res.Failed, err)
	}
	passwd, _ := h.Entry("/etc/passwd")
	for _, name := range []string{"carol", "dave"} {
		_, grant := h.Entry(grantDir + "hardn-grant-" + name)
		_, home := h.Entry("/home/" + name)
		if strings.Contains(string(passwd.Data), name+":") || grant || home {
			t.Errorf("%s after the rollback: passwd %q, grant %v, home %v", name, passwd.Data, grant, home)
		}
	}
	if !strings.Contains(string(passwd.Data), "george:") {
		t.Errorf("the rollback took george: %q", passwd.Data)
	}
}

// admins is keyed's host with george and alice in sudo.
func admins() site {
	s := keyed(sshdKeys, both())
	s.members = map[string]string{"sudo": "george,alice"}
	return s
}

// TestCreateAllSkip is -c's (decision 4 (a)): a listed user there as
// asked is skipped and the others created; one there and not as asked
// refuses, as a name taken; all there as asked, nothing to do.
func TestCreateAllSkip(t *testing.T) {
	george := users.New{Name: "george", Admin: true, Keys: []string{key1, key2}}
	carol := two()[0]
	plan := func(all ...users.New) *engine.Plan {
		_, p, _, _ := planOn(t, admins(), users.Admin{Action: users.ActionCreate, All: all, Skip: true})
		return p
	}
	p := plan(george, carol)
	if ids, _ := idsOf(p); p.Err() != nil || !slices.Equal(ids, []string{"users.admin/create/carol", "users.admin/grant/carol", "users.admin/keys/carol"}) {
		t.Errorf("george as asked, carol not there: %v, %q", p.Err(), ids)
	}
	if p := plan(george); p.Err() != nil || len(p.Changes) != 0 {
		t.Errorf("all as asked: %v, %d changes", p.Err(), len(p.Changes))
	}
	george.Keys = append(george.Keys, key5)
	p = plan(george, carol)
	refused(t, p, "USERS_NAME_TAKEN", "george already exists.")
	if output.CodeOf(p.Err()) != "USERS_NAME_TAKEN" || !errors.Is(p.Err(), users.ErrNameTaken) || len(p.Changes) != 0 {
		t.Errorf("george a key short: %v, %d changes", p.Err(), len(p.Changes))
	}
}

// TestSort: the users asked for by how the host has them: no account,
// there as asked (an admin with every key asked for), and there and not
// as asked, with what is missing; a key that does not parse is missing,
// and a name the read does not list is taken.
func TestSort(t *testing.T) {
	sys, _ := live(t, admins())
	ctx := context.Background()
	r, err := users.Read(ctx, sys, debian13Login().plat.facts, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	all := []users.New{
		{Name: "carol", Admin: true},
		{Name: "george", Admin: true, Keys: []string{key2}},
		{Name: "alice", Admin: true, Keys: []string{key3, "ssh-rsa AAAA"}},
		{Name: "root", Admin: true},
	}
	got, err := r.Sort(ctx, sys, all)
	want := users.Sorted{Create: all[:1], AsAsked: []string{"george"},
		Left: []users.LeftUser{{Name: "alice", Missing: []string{"2 keys missing"}}, {Name: "root", Missing: []string{"name taken"}}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("Sort = %+v, %v\nwant %+v", got, err, want)
	}
}
