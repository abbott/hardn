package config_test

import (
	"errors"
	"io/fs"
	"slices"
	"testing"

	"github.com/abbott/hardn/pkg/config"
)

func parsed(t *testing.T, yml string) *config.Config {
	t.Helper()
	c, err := config.Parse([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestTake: the settings two files give otherwise, and one of them given the
// other's: every other setting stays, permitRootLogin's string with its bool,
// so that Edit then changes those lines alone.
func TestTake(t *testing.T) {
	const old = "enableBackups: true\npermitRootLogin: prohibit-password\nnameservers: [\"192.0.2.1\"]\nstatusGroup: ops\n"
	const now = "# mine\nenableBackups: false\npermitRootLogin: \"no\"\nnameservers: [\"192.0.2.54\"]\n"
	then, c := parsed(t, old), parsed(t, now)
	keys, err := config.Changed(then, c)
	if want := []string{"enableBackups", "statusGroup", "nameservers", "permitRootLogin"}; err != nil || !sameKeys(keys, want) {
		t.Fatalf("Changed: %q, %v, want %q", keys, err, want)
	}
	if err := c.Take(then, "nameservers", "permitRootLogin"); err != nil {
		t.Fatal(err)
	}
	if c.EnableBackups || c.StatusGroup != "" || !slices.Equal(c.Nameservers, []string{"192.0.2.1"}) || c.RootLogin() != config.RootLoginProhibitPassword {
		t.Errorf("took backups %t, group %q, nameservers %q, root %q", c.EnableBackups, c.StatusGroup, c.Nameservers, c.RootLogin())
	}
	out, err := config.Edit([]byte(now), c, "nameservers", "permitRootLogin")
	if want := "# mine\nenableBackups: false\npermitRootLogin: \"prohibit-password\"\nnameservers: [\"192.0.2.1\"]\n"; err != nil || string(out) != want {
		t.Errorf("Edit: %v\n%s\nwant\n%s", err, out, want)
	}
	if err := c.Take(then, "nameserver"); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("a name that is no setting: %v", err)
	}
	if again, err := config.Changed(then, then); err != nil || len(again) != 0 {
		t.Errorf("a file against itself: %q, %v", again, err)
	}
	if _, err := config.Parse([]byte("nameservers: 3\n")); !errors.Is(err, config.ErrInvalidFile) {
		t.Errorf("bytes that do not decode: %v", err)
	}
}

// TestTakeNoRootLine: permitRootLogin taken from a file with no such line goes
// from the file, its comment beside it too, and the configuration saved asks
// nothing; one it cannot take out alone is refused; a copy made before keeps
// its own.
func TestTakeNoRootLine(t *testing.T) {
	const now = "# mine\nenableBackups: true\npermitRootLogin: \"no\"  # off\n# dns\nnameservers: [\"192.0.2.1\"]\n"
	then, c := parsed(t, "enableBackups: true\n"), parsed(t, now)
	was := *c
	if err := c.Take(then, "permitRootLogin"); err != nil {
		t.Fatal(err)
	}
	if r, asked := c.RootLoginAsked(); asked {
		t.Errorf("asks for %q", r)
	}
	if r, asked := was.RootLoginAsked(); !asked || r != config.RootLoginNo {
		t.Errorf("the copy made before asks for %q, %t", r, asked)
	}
	for _, tt := range []struct{ name, in, want string }{
		{"between others", now, "# mine\nenableBackups: true\n# dns\nnameservers: [\"192.0.2.1\"]\n"},
		{"last, with no line break", "enableBackups: true\npermitRootLogin: no", "enableBackups: true\n"},
		{"in braces", "{enableBackups: true, permitRootLogin: no}\n", ""},
	} {
		out, err := config.Edit([]byte(tt.in), c, "permitRootLogin")
		if tt.want == "" && !errors.Is(err, config.ErrNotEditable) || tt.want != "" && (err != nil || string(out) != tt.want) {
			t.Errorf("%s: %v\n%s\nwant\n%s", tt.name, err, out, tt.want)
		}
	}
	if err := c.SetRootLogin(config.RootLoginNo); err != nil {
		t.Fatal(err)
	}
	if out, err := config.Edit([]byte("enableBackups: true\n"), c, "permitRootLogin"); err != nil || string(out) != "enableBackups: true\npermitRootLogin: \"no\"\n" {
		t.Errorf("set again: %v\n%s", err, out)
	}
}

func sameKeys(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}
