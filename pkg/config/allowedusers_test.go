package config

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// sshAllowedUsers (docs/engine/design-allowed-users.md, B1 and R1): a list
// of plain names, a field again and no longer retired; absent from the
// defaults, the example and a first-run file.

func TestPlainUser(t *testing.T) {
	for name, want := range map[string]bool{
		"george": true, "alice.b": true, "Alice": true, "svc-backup_1": true, "user$": true,
		"": false, "deploy*": false, "geor?e": false, "!root": false, "alice@10.0.0.0/8": false, "a,b": false,
		"a b": false, "a\tb": false, "a\nb": false, `a"b`: false, "a'b": false, "a#b": false, "a=b": false, `a\b`: false, "a\x00b": false, "a\x7fb": false,
	} {
		if got := PlainUser(name); got != want {
			t.Errorf("PlainUser(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestAllowedUsersResolve(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   AllowedUsers
		want []string
		why  string
	}{
		{"none", nil, nil, ""},
		{"empty", AllowedUsers{}, nil, ""},
		{"names, in order", AllowedUsers{"george", "alice"}, []string{"george", "alice"}, ""},
		{"a pattern", AllowedUsers{"george", "deploy*"}, nil, "entry 2 is not a plain account name"},
		{"USER@HOST", AllowedUsers{"alice@10.0.0.0/8"}, nil, "entry 1 is not a plain account name"},
		{"an empty entry", AllowedUsers{""}, nil, "entry 1 is not a plain account name"},
		{"two names in one entry", AllowedUsers{"george alice"}, nil, "entry 1 is not a plain account name"},
		{"twice", AllowedUsers{"george", "alice", "george"}, nil, "entry 3 is named twice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.in.Resolve()
			switch {
			case tc.why == "" && (err != nil || !slices.Equal(got, tc.want)):
				t.Errorf("Resolve = %q, %v; want %q", got, err, tc.want)
			case tc.why != "" && (!errors.Is(err, ErrAllowedUsers) || !strings.HasSuffix(err.Error(), tc.why) || got != nil):
				t.Errorf("Resolve = %q, %v; want ErrAllowedUsers, %q", got, err, tc.why)
			}
		})
	}
}

// TestAllowedUsersKey: the key loads as a field and is retired no more; a
// list survives a save of itself; and neither the defaults, the example
// file nor a file written from the defaults holds it.
func TestAllowedUsersKey(t *testing.T) {
	c := DefaultConfig()
	if err := yaml.Unmarshal([]byte("username: alice\nsshAllowedUsers: [george, alice]\n"), c); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.SshAllowedUsers, AllowedUsers{"george", "alice"}) || slices.Contains(c.Retired(), AllowedUsersKey) || !c.FileSets(AllowedUsersKey) {
		t.Errorf("loaded %q, retired %q, set %v", c.SshAllowedUsers, c.Retired(), c.FileSets(AllowedUsersKey))
	}
	if d := DefaultConfig(); d.SshAllowedUsers != nil {
		t.Errorf("the defaults hold %q", d.SshAllowedUsers)
	}
	repo, err := os.ReadFile(filepath.Join("..", "..", "hardn.yml.example"))
	if err != nil {
		t.Fatal(err)
	}
	saved := filepath.Join(t.TempDir(), "hardn.yml")
	if err := SaveConfig(DefaultConfig(), saved); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(saved)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"embedded": ExampleConfigContent, "hardn.yml.example": string(repo), "the first-run save": string(first)} {
		if strings.Contains(data, AllowedUsersKey) {
			t.Errorf("%s holds the key:\n%s", name, data)
		}
	}

	// Edited in place: added, changed and emptied. An emptied key stays,
	// as []: Edit removes no key, and an empty list is no list.
	const base = "username: alice\n"
	to := DefaultConfig()
	if err := yaml.Unmarshal([]byte(base), to); err != nil {
		t.Fatal(err)
	}
	to.SshAllowedUsers = AllowedUsers{"george"}
	added, err := Edit([]byte(base), to, AllowedUsersKey)
	if err != nil || string(added) != base+"sshAllowedUsers:\n  - george\n" {
		t.Fatalf("added: %v\n%s", err, added)
	}
	to.SshAllowedUsers = nil
	emptied, err := Edit(added, to, AllowedUsersKey)
	if err != nil || string(emptied) != base+"sshAllowedUsers: []\n" {
		t.Errorf("emptied: %v\n%s", err, emptied)
	}
	again := DefaultConfig()
	if err := yaml.Unmarshal(emptied, again); err != nil || len(again.SshAllowedUsers) != 0 {
		t.Errorf("an emptied key reads as %q, %v", again.SshAllowedUsers, err)
	}
}

// TestAllowedUsersAsked: the list hardn.yml asks for is the key's names
// and username (design-allowed-users.md, B3); username alone asks for no
// list, and an invalid key is its error.
func TestAllowedUsersAsked(t *testing.T) {
	for _, tt := range []struct {
		name     string
		key      AllowedUsers
		username string
		want     []string
		err      bool
	}{
		{name: "no key", username: "george"},
		{name: "the key alone", key: AllowedUsers{"alice"}, want: []string{"alice"}},
		{name: "username added", key: AllowedUsers{"alice"}, username: "george", want: []string{"alice", "george"}},
		{name: "username there already", key: AllowedUsers{"george", "alice"}, username: "george", want: []string{"george", "alice"}},
		{name: "an entry that is no name", key: AllowedUsers{"deploy*"}, username: "george", err: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := (&Config{SshAllowedUsers: tt.key, Username: tt.username}).AllowedUsersAsked()
			if (err != nil) != tt.err || tt.err && !errors.Is(err, ErrAllowedUsers) || !slices.Equal(got, tt.want) {
				t.Errorf("got %q, %v; want %q, error %v", got, err, tt.want, tt.err)
			}
		})
	}
	if got, err := (*Config)(nil).AllowedUsersAsked(); got != nil || err != nil {
		t.Errorf("nil: %q, %v", got, err)
	}
}

// TestAllowedUsersNotAList: the key was retired, when any value of it
// loaded, so a value that is no list still loads, and is not valid: a
// name alone, a mapping, a number; an entry that is no scalar is no plain
// name.
func TestAllowedUsersNotAList(t *testing.T) {
	for _, tt := range []struct{ name, yml, why string }{
		{"a name alone", "sshAllowedUsers: george\n", "it is not a list"},
		{"a mapping", "sshAllowedUsers: {a: b}\n", "it is not a list"},
		{"a number", "sshAllowedUsers: 7\n", "it is not a list"},
		{"a list in the list", "sshAllowedUsers: [george, [alice]]\n", "entry 2 is not a plain account name"},
		{"an empty entry", "sshAllowedUsers: [george, null]\n", "entry 2 is not a plain account name"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := DefaultConfig()
			if err := yaml.Unmarshal([]byte("username: alice\n"+tt.yml), c); err != nil {
				t.Fatalf("hardn.yml does not load: %v", err)
			}
			if c.Username != "alice" || len(c.SshAllowedUsers) == 0 {
				t.Errorf("username %q, key %q", c.Username, c.SshAllowedUsers)
			}
			for _, f := range []func() ([]string, error){c.SshAllowedUsers.Resolve, c.AllowedUsersAsked, c.AllowedUsersFile} {
				if got, err := f(); got != nil || !errors.Is(err, ErrAllowedUsers) || !strings.HasSuffix(err.Error(), tt.why) {
					t.Errorf("%q, %v; want ErrAllowedUsers, %q", got, err, tt.why)
				}
			}
		})
	}
}

// TestAllowedUsersFile: Run All's list has the user it creates, -u's too;
// the list hardn.yml itself asks for, the SSH screen's, has the file's
// username alone.
func TestAllowedUsersFile(t *testing.T) {
	c := DefaultConfig()
	if err := yaml.Unmarshal([]byte("username: alice\nsshAllowedUsers: [george]\n"), c); err != nil {
		t.Fatal(err)
	}
	c.Username = "bob" // -u bob
	if got, err := c.AllowedUsersAsked(); err != nil || !slices.Equal(got, []string{"george", "bob"}) {
		t.Errorf("Run All's list %q, %v", got, err)
	}
	if got, err := c.AllowedUsersFile(); err != nil || !slices.Equal(got, []string{"george", "alice"}) {
		t.Errorf("hardn.yml's list %q, %v; -u's name is not the file's", got, err)
	}
	if got, err := (*Config)(nil).AllowedUsersFile(); got != nil || err != nil {
		t.Errorf("nil: %q, %v", got, err)
	}
}
