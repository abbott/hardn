package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestStatusGroupAsked: no key, or an empty one, is root's group alone; a
// plain name is itself; a name with white space, a pattern character or a
// control character is ErrStatusGroup. The key loads from hardn.yml and
// is not written when unset.
func TestStatusGroupAsked(t *testing.T) {
	for _, tc := range []struct {
		value, want string
		bad         bool
	}{
		{"", "", false},
		{"monitor", "monitor", false},
		{"ops.team", "ops.team", false},
		{"two words", "", true},
		{"ops*", "", true},
		{"ops,adm", "", true},
		{"ops\x1b[31m", "", true},
	} {
		got, err := (&Config{StatusGroup: tc.value}).StatusGroupAsked()
		if got != tc.want || errors.Is(err, ErrStatusGroup) != tc.bad {
			t.Errorf("%q: %q, %v", tc.value, got, err)
		}
	}
	if got, err := (*Config)(nil).StatusGroupAsked(); got != "" || err != nil {
		t.Errorf("nil: %q, %v", got, err)
	}

	path := filepath.Join(t.TempDir(), "hardn.yml")
	if err := os.WriteFile(path, []byte("statusGroup: monitor\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadExisting(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.StatusGroupAsked(); got != "monitor" || err != nil || !c.FileSets(StatusGroupKey) {
		t.Errorf("loaded: %q, %v, set %v", got, err, c.FileSets(StatusGroupKey))
	}
}
