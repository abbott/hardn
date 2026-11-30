package config

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// usersYML is design-users-list.md §3's mock.
const usersYML = `users:
  - name: george
    sshKeys:
      - "ssh-ed25519 AAAA... george@example.com"
  - name: carol
    adminNoPassword: true             # carol's admin rights ask no password
    sshKeys:
      - "ssh-ed25519 AAAA... carol@laptop"
      - "ssh-ed25519 AAAA... carol@desk"
`

func loadUsers(t *testing.T, yml string) *Config {
	t.Helper()
	c := DefaultConfig()
	if err := yaml.Unmarshal([]byte(yml), c); err != nil {
		t.Fatalf("hardn.yml does not load: %v", err)
	}
	return c
}

func warnings(c *Config) []string {
	var out []string
	for _, d := range c.Deprecations() {
		out = append(out, d.String())
	}
	return out
}

// TestUsersAsked: users lists several users, each with their own keys and
// their own adminNoPassword (design-users-list.md, decisions 1 and 2), and
// warns of nothing.
func TestUsersAsked(t *testing.T) {
	c := loadUsers(t, usersYML)
	want := []User{
		{Name: "george", SshKeys: []string{"ssh-ed25519 AAAA... george@example.com"}},
		{Name: "carol", AdminNoPassword: true, SshKeys: []string{"ssh-ed25519 AAAA... carol@laptop", "ssh-ed25519 AAAA... carol@desk"}},
	}
	if got, err := c.UsersAsked(); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("UsersAsked = %+v, %v; want %+v", got, err, want)
	}
	if w := warnings(c); len(w) > 0 {
		t.Errorf("warnings %q", w)
	}
	for _, yml := range []string{"", "users: []\n", "users:\n", "sshPort: 2020\n"} {
		c := loadUsers(t, yml)
		if got, err := c.UsersAsked(); got != nil || err != nil || len(c.UserList()) != 0 {
			t.Errorf("%q: %+v, %v; want no user", yml, got, err)
		}
	}
	if got, err := (*Config)(nil).UsersAsked(); got != nil || err != nil {
		t.Errorf("nil: %+v, %v", got, err)
	}
}

// TestUsersNotValid: a name given twice, one that is no plain name, and
// root are ErrUsers, saying which; hardn.yml still loads, and UserList has
// the entries as written (design-users-list.md §7).
func TestUsersNotValid(t *testing.T) {
	for _, tt := range []struct{ name, yml, why string }{
		{"a name twice", "users:\n  - name: george\n  - name: carol\n  - name: george\n", "george is named twice"},
		{"a pattern", "users:\n  - name: george\n  - name: \"deploy*\"\n", "entry 2 is not a plain account name"},
		{"no name", "users:\n  - sshKeys: [\"ssh-ed25519 AAAA a@b\"]\n", "entry 1 is not a plain account name"},
		{"a space", "users:\n  - name: \"george smith\"\n", "entry 1 is not a plain account name"},
		{"root", "users:\n  - name: george\n  - name: root\n", "entry 2 is root"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := loadUsers(t, "sshPort: 2020\n"+tt.yml)
			got, err := c.UsersAsked()
			if got != nil || !errors.Is(err, ErrUsers) || !strings.HasSuffix(err.Error(), tt.why) {
				t.Errorf("%+v, %v; want ErrUsers, %q", got, err, tt.why)
			}
			if c.SshPort != 2020 || len(c.UserList()) == 0 {
				t.Errorf("sshPort %d, UserList %+v", c.SshPort, c.UserList())
			}
		})
	}
}

// TestUsersOldKeys: username, sshKeys and adminNoPassword are read as one
// entry where the file has no users, each with a warning to write users;
// where it has users too, users is used and the warnings say so
// (design-users-list.md, decision 1 (a) and §3's line). An empty old key
// warns of nothing.
func TestUsersOldKeys(t *testing.T) {
	const key = "ssh-ed25519 AAAA... george@example.com"
	old := "# hardn\nusername: george\nadminNoPassword: true\nsshKeys:\n  - \"" + key + "\"\n"
	for _, tt := range []struct {
		name, yml string
		want      []User
		warnings  []string
	}{
		{"the three keys", old, []User{{Name: "george", AdminNoPassword: true, SshKeys: []string{key}}},
			[]string{"username (line 2) is deprecated; write users, a list", "sshKeys (line 4) is deprecated; write users, a list",
				"adminNoPassword (line 3) is deprecated; write users, a list"}},
		{"username alone", "sshPort: 2020\nusername: george\n", []User{{Name: "george"}}, []string{"username (line 2) is deprecated; write users, a list"}},
		{"with users, users is used", old + "users:\n  - name: carol\n", []User{{Name: "carol"}},
			[]string{"username (line 2) is deprecated; users, which this file sets too, is used", "sshKeys (line 4) is deprecated; users, which this file sets too, is used",
				"adminNoPassword (line 3) is deprecated; users, which this file sets too, is used"}},
		{"with an empty users, the old keys are read", "username: george\nusers: []\n", []User{{Name: "george"}}, []string{"username (line 1) is deprecated; write users, a list"}},
		{"keys and no username: no user", "sshKeys:\n  - \"" + key + "\"\n", nil, []string{"sshKeys (line 1) is deprecated; write users, a list"}},
		{"as hardn wrote them, empty", "username: \"\"\nsshKeys: []\nadminNoPassword: false\n", nil, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := loadUsers(t, tt.yml)
			if got, err := c.UsersAsked(); err != nil || !reflect.DeepEqual(got, tt.want) {
				t.Errorf("UsersAsked = %+v, %v; want %+v", got, err, tt.want)
			}
			if got := warnings(c); !reflect.DeepEqual(got, tt.warnings) {
				t.Errorf("warnings %q, want %q", got, tt.warnings)
			}
		})
	}
}

// TestUsersEdit: users edited in place (Edit), comments kept
// (design-users-list.md §7 and §8): a save of another key leaves users and
// its entries' comments as they were; a key added to, and one taken from,
// a kept entry keeps that entry's comments and the other entries'; a user
// added takes the list's style; one removed goes with its lines.
func TestUsersEdit(t *testing.T) {
	const file = "# hardn\nsshPort: 22 # the port\n# the admins\nusers:\n" +
		"  # george is on call\n  - name: george # ops\n    sshKeys:\n      # his laptop\n      - \"ssh-ed25519 AAAA... george@example.com\"\n" +
		"  - name: carol\n    adminNoPassword: true             # carol's admin rights ask no password\n    sshKeys:\n" +
		"      - \"ssh-ed25519 AAAA... carol@laptop\" # laptop\n      - \"ssh-ed25519 AAAA... carol@desk\"\n" +
		"enableBackups: true\n"
	for _, tt := range []struct {
		name     string
		settings []string
		change   func(*Config)
		want     string
	}{
		{"another key saved", nil, func(c *Config) { c.SshPort = 2222 }, strings.Replace(file, "sshPort: 22 #", "sshPort: 2222 #", 1)},
		{"nothing changed", []string{UsersKey}, func(c *Config) {}, file},
		{"a key added to a kept entry", []string{UsersKey}, func(c *Config) {
			c.Users[0].SshKeys = append(c.Users[0].SshKeys, "ssh-ed25519 AAAA... george@desk")
		}, strings.Replace(file, "george@example.com\"\n", "george@example.com\"\n      - \"ssh-ed25519 AAAA... george@desk\"\n", 1)},
		{"a key taken from a kept entry", []string{UsersKey}, func(c *Config) { c.Users[1].SshKeys = c.Users[1].SshKeys[:1] },
			strings.Replace(file, "      - \"ssh-ed25519 AAAA... carol@desk\"\n", "", 1)},
		{"the last key taken: the entry's comments stay", []string{UsersKey}, func(c *Config) { c.Users[0].SshKeys = nil },
			strings.Replace(file, "    sshKeys:\n      # his laptop\n      - \"ssh-ed25519 AAAA... george@example.com\"\n", "", 1)},
		{"every key taken from the last entry", []string{UsersKey}, func(c *Config) { c.Users[1].SshKeys = nil },
			file[:strings.Index(file, "    sshKeys:\n      - \"ssh-ed25519 AAAA... carol@laptop")] + "enableBackups: true\n"},
		{"a user added", []string{UsersKey}, func(c *Config) {
			c.Users = append(c.Users, User{Name: "bob", SshKeys: []string{"ssh-ed25519 AAAA... bob@pc"}})
		}, strings.Replace(file, "enableBackups", "  - name: bob\n    sshKeys:\n      - \"ssh-ed25519 AAAA... bob@pc\"\nenableBackups", 1)},
		{"a user removed", []string{UsersKey}, func(c *Config) { c.Users = c.Users[:1] }, file[:strings.Index(file, "  - name: carol")] + "enableBackups: true\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := loadUsers(t, file)
			tt.change(c)
			out, err := Edit([]byte(file), c, tt.settings...)
			if err != nil || string(out) != tt.want {
				t.Errorf("Edit: %v\n%s\nwant:\n%s", err, out, tt.want)
			}
		})
	}
	// Keys in a flow list: the last one taken, the entry's comments stay.
	const flow = "users:\n  - name: george # ops\n    sshKeys: [\"ssh-ed25519 AAAA... george@example.com\"] # flow\n    adminNoPassword: true # no pw\n"
	c := loadUsers(t, flow)
	c.Users[0].SshKeys = nil
	if out, err := Edit([]byte(flow), c, UsersKey); err != nil || string(out) != "users:\n  - name: george # ops\n    adminNoPassword: true # no pw\n" {
		t.Errorf("the last flow key taken: %v\n%s", err, out)
	}
	// A file with the old keys and no users: a user saved is added as
	// users, the old keys left as they are.
	c = loadUsers(t, "username: george\n")
	c.Users = Users{{Name: "carol"}}
	if out, err := Edit([]byte("username: george\n"), c, UsersKey); err != nil || string(out) != "username: george\nusers:\n  - name: carol\n" {
		t.Errorf("users added to an old file: %v\n%s", err, out)
	}
}

// TestUsersOldNotChecked: the deprecated username is read as written, not
// checked as a users entry is (design-users-list.md §5).
func TestUsersOldNotChecked(t *testing.T) {
	for _, name := range []string{"root", "dave smith"} {
		c := loadUsers(t, "username: \""+name+"\"\n")
		if got, err := c.UsersAsked(); err != nil || len(got) != 1 || got[0].Name != name {
			t.Errorf("%q: %+v, %v", name, got, err)
		}
	}
}
