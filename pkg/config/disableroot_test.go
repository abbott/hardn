package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestDisableRoot (refactor plan §3.11, approved 2026-11-04;
// _internal/docs/engineering/engine/design-root-login-key.md, decision 2 (a)): disableRootSSH is
// deprecated for permitRootLogin. True, it is read as permitRootLogin
// "no" where the file has no permitRootLogin line, with a warning to
// rename it; where the file has the line, that key is used, and the
// warning says so; false says nothing and asks nothing. v0.3.2's
// disableRoot is read as disableRootSSH; with both set, disableRootSSH
// wins, and a warning says so; a value that is not a bool is the bool
// field's error; a file without either records nothing.
func TestDisableRoot(t *testing.T) {
	const (
		write  = ` is deprecated; write permitRootLogin: "no", which means the same`
		used   = " is deprecated; permitRootLogin, which this file sets too, is used"
		shadow = " is now disableRootSSH, which this file sets too; disableRootSSH is used"
	)
	for _, tc := range []struct {
		name, yaml string
		want       bool      // DisableRootSSH
		asked      RootLogin // RootLoginAsked; "": nothing asked
		warnings   []string
		err        string
	}{
		{"disableRootSSH true", "sshPort: 2020\ndisableRootSSH: true\n", true, RootLoginNo, []string{"disableRootSSH (line 2)" + write}, ""},
		{"disableRootSSH false", "disableRootSSH: false\n", false, "", nil, ""},
		{"neither", "sshPort: 2020\n", false, "", nil, ""},
		{"with permitRootLogin yes", "disableRootSSH: true\npermitRootLogin: \"yes\"\n", true, RootLoginYes, []string{"disableRootSSH (line 1)" + used}, ""},
		{"with permitRootLogin true", "permitRootLogin: true\ndisableRootSSH: true\n", true, RootLoginYes, []string{"disableRootSSH (line 2)" + used}, ""},
		{"with permitRootLogin prohibit-password", "disableRootSSH: true\npermitRootLogin: prohibit-password\n", true, RootLoginProhibitPassword,
			[]string{"disableRootSSH (line 1)" + used}, ""},
		{"with a null permitRootLogin, no line", "disableRootSSH: true\npermitRootLogin:\n", true, RootLoginNo, []string{"disableRootSSH (line 1)" + write}, ""},
		{"false with permitRootLogin", "disableRootSSH: false\npermitRootLogin: \"no\"\n", false, RootLoginNo, nil, ""},
		{"disableRoot true", "sshPort: 2020\ndisableRoot: true\n", true, RootLoginNo, []string{"disableRoot (line 2)" + write}, ""},
		{"disableRoot false", "disableRoot: false\n", false, "", nil, ""},
		{"a YAML 1.1 spelling", "disableRoot: yes\n", true, RootLoginNo, []string{"disableRoot (line 1)" + write}, ""},
		{"both, disableRootSSH false wins", "disableRoot: true\ndisableRootSSH: false\n", false, "", []string{"disableRoot (line 1)" + shadow}, ""},
		{"both, disableRootSSH true wins", "disableRootSSH: true\ndisableRoot: false\n", true, RootLoginNo,
			[]string{"disableRoot (line 2)" + shadow, "disableRootSSH (line 1)" + write}, ""},
		{"not a bool", "disableRoot: sometimes\n", false, "", nil, "cannot unmarshal !!str `sometimes` into bool"},
		{"disableRootSSH not a bool", "disableRootSSH: sometimes\n", false, "", nil, "cannot unmarshal !!str `sometimes` into bool"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := DefaultConfig()
			err := yaml.Unmarshal([]byte(tc.yaml), c)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("Unmarshal = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c.DisableRootSSH != tc.want {
				t.Errorf("DisableRootSSH = %t, want %t", c.DisableRootSSH, tc.want)
			}
			if r, ok := c.RootLoginAsked(); r != tc.asked || ok != (tc.asked != "") {
				t.Errorf("RootLoginAsked = %q, %t; want %q", r, ok, tc.asked)
			}
			var got []string
			for _, d := range c.Deprecations() {
				got = append(got, d.String())
			}
			if strings.Join(got, "\n") != strings.Join(tc.warnings, "\n") {
				t.Errorf("deprecations %q, want %q", got, tc.warnings)
			}
		})
	}
}

// TestNoDisableRootSSHWritten: a hardn.yml hardn creates holds no
// disableRootSSH (decision 2 (a)), nor does the template; the file created
// holds permitRootLogin, so it asks "no".
func TestNoDisableRootSSHWritten(t *testing.T) {
	saved := filepath.Join(t.TempDir(), "hardn.yml")
	if err := SaveConfig(DefaultConfig(), saved); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(saved)
	if err != nil {
		t.Fatal(err)
	}
	repo, err := os.ReadFile(filepath.Join("..", "..", "hardn.yml.example"))
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"the first-run save": string(first), "embedded": ExampleConfigContent, "hardn.yml.example": string(repo)} {
		if strings.Contains(data, "disableRoot") {
			t.Errorf("%s holds disableRootSSH:\n%s", name, data)
		}
		c := load(t, data)
		if r, ok := c.RootLoginAsked(); !ok || r != RootLoginNo || len(c.Deprecations()) != 0 {
			t.Errorf("%s: RootLoginAsked = %q, %t, deprecations %v; want no", name, r, ok, c.Deprecations())
		}
	}
	for _, line := range []string{"permitRootLogin: \"no\"", "\"forced-commands-only\", or \"yes\" to leave it alone"} {
		if !strings.Contains(string(repo), line) || !strings.Contains(ExampleConfigContent, line) {
			t.Errorf("the template lacks %q", line)
		}
	}
}

// TestAutoUpdatesRenamed: enableUnattendedUpgrades is read as
// enableAutoUpdates, as disableRoot is (renamed), through a merge key too;
// with both set, enableAutoUpdates wins; with both old names set, two
// warnings.
func TestAutoUpdatesRenamed(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		want       bool
		warnings   []string
	}{
		{"old name true", "sshPort: 2020\nenableUnattendedUpgrades: true\n", true,
			[]string{"enableUnattendedUpgrades (line 2) is now enableAutoUpdates"}},
		{"both, enableAutoUpdates false wins", "enableUnattendedUpgrades: true\nenableAutoUpdates: false\n", false,
			[]string{"enableUnattendedUpgrades (line 1) is now enableAutoUpdates, which this file sets too; enableAutoUpdates is used"}},
		{"enableAutoUpdates alone", "enableAutoUpdates: true\n", true, nil},
		{"both old names", "enableUnattendedUpgrades: yes\ndisableRoot: true\n", true,
			[]string{"enableUnattendedUpgrades (line 1) is now enableAutoUpdates", `disableRoot (line 2) is deprecated; write permitRootLogin: "no", which means the same`}},
		{"old name by a merge key", "base: &b {enableUnattendedUpgrades: true}\n<<: *b\n", true,
			[]string{"enableUnattendedUpgrades (line 1) is now enableAutoUpdates"}},
		{"enableAutoUpdates by a merge key wins", "base: &b {enableAutoUpdates: false}\n<<: *b\nenableUnattendedUpgrades: true\n", false,
			[]string{"enableUnattendedUpgrades (line 3) is now enableAutoUpdates, which this file sets too; enableAutoUpdates is used"}},
		{"own key wins over a merged one", "base: &b {enableUnattendedUpgrades: false}\n<<: *b\nenableUnattendedUpgrades: true\n", true,
			[]string{"enableUnattendedUpgrades (line 3) is now enableAutoUpdates"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := DefaultConfig()
			if err := yaml.Unmarshal([]byte(tc.yaml), c); err != nil {
				t.Fatal(err)
			}
			if c.EnableAutoUpdates != tc.want {
				t.Errorf("EnableAutoUpdates = %t, want %t", c.EnableAutoUpdates, tc.want)
			}
			var got []string
			for _, d := range c.Deprecations() {
				got = append(got, d.String())
			}
			if strings.Join(got, "\n") != strings.Join(tc.warnings, "\n") {
				t.Errorf("deprecations %q, want %q", got, tc.warnings)
			}
		})
	}
	if c := DefaultConfig(); yaml.Unmarshal([]byte("enableUnattendedUpgrades: sometimes\n"), c) == nil {
		t.Error("enableUnattendedUpgrades: sometimes read with no error")
	}
}

// TestAutoUpdatesRenamedEdit: Edit of enableAutoUpdates on a file with
// only the old name adds the new key, which wins, so false reads back.
func TestAutoUpdatesRenamedEdit(t *testing.T) {
	c := load(t, "enableUnattendedUpgrades: true\n")
	c.EnableAutoUpdates = false
	out, err := Edit([]byte("enableUnattendedUpgrades: true\n"), c, autoUpdatesKey)
	if err != nil {
		t.Fatal(err)
	}
	if back := load(t, string(out)); back.EnableAutoUpdates || !strings.Contains(string(out), "enableAutoUpdates: false") {
		t.Errorf("Edit wrote %q, which reads back %t", out, back.EnableAutoUpdates)
	}
}
