package main

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/sudoers"
)

// -c and -u with hardn.yml's users, and the start warnings of the keys it
// replaces (_internal/docs/engineering/engine/design-users-list.md, decisions 1 (a) and 4 (a),
// and §7), on the User Management host: george there, an admin with no
// key.

// TestCreateUserListed: -c alone creates every listed user who has no
// account, in one plan; one there as asked is skipped, and with all of
// them there nothing is done, 0; one there and not as asked refuses -c, 1,
// as a name taken. -c -u NAME creates that user alone: as listed where
// hardn.yml lists the name; with no key, warned, where it does not. A
// users that is not valid refuses -c before anything is read.
func TestCreateUserListed(t *testing.T) {
	k1, k2 := usrTestKey(5, "carol@laptop"), usrTestKey(6, "dave@laptop")
	carol, dave, george := usersEntry("carol", k1), usersEntry("dave", k2), usersEntry("george")
	for _, tc := range []struct {
		name    string
		users   []string
		args    []string
		code    int
		said    []string
		unsaid  []string
		created []string
		keys    map[string]string // each created user's authorized_keys; "<absent>" none
	}{
		{name: "-c: every listed user", users: []string{carol, dave}, args: []string{"--yes", "-c"},
			said:    []string{"Create user carol", "Let carol use sudo", "Add carol's key", "Create user dave", "Let dave use sudo", "Add dave's key", "Operation Successful"},
			created: []string{"carol", "dave"}, keys: map[string]string{"carol": k1 + "\n", "dave": k2 + "\n"}},
		{name: "-n -c", users: []string{carol, dave}, args: []string{"-n", "-c"}, code: 3,
			said: []string{"Create user carol", "Create user dave", "No actual changes were made to your system."}},
		{name: "-c: one there as asked is skipped", users: []string{george, carol}, args: []string{"--yes", "-c"},
			said: []string{"Create user carol", "Operation Successful"}, unsaid: []string{"Create user george", "USERS_NAME_TAKEN"},
			created: []string{"carol"}, keys: map[string]string{"carol": k1 + "\n"}},
		{name: "-c: all there as asked", users: []string{george}, args: []string{"--yes", "-c"}, unsaid: []string{"Create user", "USERS_NAME_TAKEN"}},
		{name: "-c: one there and not as asked", users: []string{usersEntry("george", k1), carol}, args: []string{"--yes", "-c"}, code: 1,
			said: []string{"george already exists", "USERS_NAME_TAKEN"}},
		{name: "-c -u carol, listed: as listed", users: []string{carol, dave}, args: []string{"--yes", "-c", "-u", "carol"},
			said: []string{"Create user carol", "Add carol's key", "Operation Successful"}, unsaid: []string{"dave", "USERS_NO_KEY"},
			created: []string{"carol"}, keys: map[string]string{"carol": k1 + "\n"}},
		{name: "-c -u bob, not listed: no key, warned", users: []string{carol, dave}, args: []string{"--yes", "-c", "-u", "bob"},
			said: []string{"Create user bob", "Let bob use sudo", "Operation Successful", "Without a key, bob can't log in: there's no password", "USERS_NO_KEY"}, unsaid: []string{"carol", "dave"},
			created: []string{"bob"}, keys: map[string]string{"bob": "<absent>"}},
		{name: "-c -u george, listed and there", users: []string{george}, args: []string{"-c", "-u", "george"}, code: 1, said: []string{"george already exists", "USERS_NAME_TAKEN"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newUsersHost(t)
			cfg := withUsers(t, h, tc.users...)
			yml := h.content(dnsTestYML)
			r, s := runC(t, h, cfg, nil, tc.args...)
			report := stripANSI(s.out.String())
			if got := map[bool]int{true: r.code}[r.ended]; got != tc.code {
				t.Fatalf("exit status %d (ended %v), want %d; report:\n%s\nstderr:\n%s", r.code, r.ended, tc.code, report, r.stderr)
			}
			if w := inOrder(report, tc.said...); w != "" {
				t.Errorf("the report lacks %q after the text before it:\n%s", w, report)
			}
			for _, w := range tc.unsaid {
				if strings.Contains(report, w) {
					t.Errorf("the report says %q:\n%s", w, report)
				}
			}
			var want []string
			for _, name := range tc.created {
				want = append(want, "useradd --home-dir /home/"+name+" --create-home --shell /bin/bash "+name)
				if got := h.content(sudoers.DropInDir + "/hardn-grant-" + name); !strings.HasSuffix(got, "\n"+name+" ALL=(ALL) ALL\n") {
					t.Errorf("%s's rights file: %q", name, got)
				}
				if got := h.content("/home/" + name + "/.ssh/authorized_keys"); got != tc.keys[name] {
					t.Errorf("%s's keys %q, want %q", name, got, tc.keys[name])
				}
			}
			if ran := h.commands("useradd"); !slices.Equal(ran, want) {
				t.Errorf("ran %q, want %q", ran, want)
			}
			if len(tc.created) == 0 && len(h.writes()) > 0 {
				t.Errorf("wrote %q", h.writes())
			}
			if h.content(dnsTestYML) != yml {
				t.Errorf("hardn.yml changed:\n%s", h.content(dnsTestYML))
			}
		})
	}

	// The deprecated username is not checked: -c -u NAME creates NAME
	// whatever it is (design-users-list.md §5).
	h, _ := newUsersHost(t)
	h.AddFile(dnsTestYML, []byte("username: root\n"), 0o644, 0, 0)
	cfg, err := config.Read(context.Background(), h, dnsTestYML)
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := runC(t, h, cfg, nil, "--yes", "-c", "-u", "bob"); r.ended && r.code != 0 || len(h.commands("useradd")) != 1 {
		t.Errorf("-c -u bob with username: root: ended %v with %d, ran %q; stderr:\n%s", r.ended, r.code, h.commands("useradd"), r.stderr)
	}

	for _, args := range [][]string{{"-c"}, {"-c", "-u", "bob"}} {
		h, _ := newUsersHost(t)
		cfg := withUsers(t, h, carol, carol)
		r, _ := runC(t, h, cfg, nil, args...)
		if !r.ended || r.code != 1 || !strings.Contains(flat(r.stderr), "hardn.yml's users is not valid: carol is named twice") || len(h.commands("useradd")) > 0 {
			t.Errorf("%q with a name twice: ended %v with %d, ran %q; stderr:\n%s", args, r.ended, r.code, h.commands("useradd"), r.stderr)
		}
	}
}

// TestOldUserKeysWarning: at start, a file with username, sshKeys or
// adminNoPassword warns once for each, naming users; with users too, that
// users is used; a file with users alone, and the old keys empty as hardn
// wrote them, warn of nothing.
func TestOldUserKeysWarning(t *testing.T) {
	const path = "/etc/hardn/hardn.yml"
	for _, tc := range []struct {
		name, yml string
		want      []string
	}{
		{"username", "sshPort: 22\nusername: george\n", []string{path + ": username (line 2) is deprecated; write users, a list"}},
		{"the three keys", "username: george\nadminNoPassword: true\nsshKeys:\n  - \"ssh-ed25519 AAAA george@example.com\"\n", []string{
			path + ": username (line 1) is deprecated; write users, a list", path + ": sshKeys (line 3) is deprecated; write users, a list",
			path + ": adminNoPassword (line 2) is deprecated; write users, a list"}},
		{"with users", "username: george\nusers:\n  - name: carol\n", []string{path + ": username (line 1) is deprecated; users, which this file sets too, is used"}},
		{"users alone", "users:\n  - name: carol\n    adminNoPassword: true\n    sshKeys: []\n", nil},
		{"empty, as hardn wrote them", "username: \"\"\nsshKeys: []\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := hostfake.New(host.Options{})
			f.AddFile(path, []byte(tc.yml), 0o644, 0, 0)
			c, err := config.Read(context.Background(), f, path)
			if err != nil {
				t.Fatal(err)
			}
			w := strings.Join(strings.Fields(strings.ReplaceAll(loadWarnings(c), "\n# ", " ")), " ")
			for _, want := range tc.want {
				if strings.Count(w, want) != 1 {
					t.Errorf("warned:\n%s\nwant %q once", w, want)
				}
			}
			if n := strings.Count(w, "deprecated"); n != len(tc.want) {
				t.Errorf("%d deprecation warnings, want %d:\n%s", n, len(tc.want), w)
			}
		})
	}
}
