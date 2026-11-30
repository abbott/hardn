package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestExampleUsername: the example configuration, embedded and in the
// repository, names no default user (refactor plan §3.11, "george"
// dropped), as the first-run save writes it: no user listed (SaveConfig of
// the defaults), so that -c asks for -u. Each shows users, and none of
// username, sshKeys and adminNoPassword as keys of their own
// (_internal/docs/engineering/engine/design-users-list.md, decision 1 (a)); the two examples are
// the same text.
func TestExampleUsername(t *testing.T) {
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
		c := DefaultConfig()
		if err := yaml.Unmarshal([]byte(data), c); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(c.UserList()) != 0 || len(c.Deprecations()) != 0 {
			t.Errorf("%s: users %+v, deprecations %v; want none", name, c.UserList(), c.Deprecations())
		}
		if !strings.Contains(data, "users:") {
			t.Errorf("%s: no users", name)
		}
		for _, line := range strings.Split(data, "\n") {
			for _, old := range []string{"username:", "sshKeys:", "adminNoPassword:"} {
				if strings.HasPrefix(line, old) || strings.HasPrefix(line, "# "+old) {
					t.Errorf("%s: holds the old key %s", name, line)
				}
			}
		}
	}
	if string(repo) != ExampleConfigContent {
		t.Error("hardn.yml.example is not the embedded example")
	}
}
