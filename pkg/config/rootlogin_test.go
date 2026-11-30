package config

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

// TestPermitRootLogin reads each form of the key: the four strings, the
// bool, YAML 1.1's spellings the bool field took, sshd's old
// without-password as prohibit-password with a deprecation, and the errors
// the bool field gave. asked: the file has the line (RootLoginAsked); a
// file without it, or with a null, asks nothing.
func TestPermitRootLogin(t *testing.T) {
	tests := []struct {
		yaml string
		want RootLogin
		dep  string // Found, "" for no deprecation
		err  string
		none bool // nothing asked
	}{
		{yaml: "username: alice\n", want: RootLoginNo, none: true},
		{yaml: "permitRootLogin: forced-commands-only\n", want: RootLoginForcedCommandsOnly},
		{yaml: "permitRootLogin: \"forced-commands-only\"\n", want: RootLoginForcedCommandsOnly},
		{yaml: "permitRootLogin: without-password\n", want: RootLoginProhibitPassword, dep: "without-password"},
		{yaml: "permitRootLogin: \"without-password\"\n", want: RootLoginProhibitPassword, dep: "without-password"},
		{yaml: "permitRootLogin: Prohibit-Password\n", err: "line 1: cannot unmarshal !!str `Prohibi...` into bool"},
		{yaml: "permitRootLogin: sometimes\n", err: "line 1: cannot unmarshal !!str `sometimes` into bool"},
		{yaml: "permitRootLogin: no\n", want: RootLoginNo},
		{yaml: "permitRootLogin: yes\n", want: RootLoginYes},
		{yaml: "permitRootLogin: prohibit-password\n", want: RootLoginProhibitPassword},
		{yaml: "permitRootLogin: \"prohibit-password\"\n", want: RootLoginProhibitPassword},
		{yaml: "permitRootLogin: false\n", want: RootLoginNo},
		{yaml: "permitRootLogin: true\n", want: RootLoginYes},
		{yaml: "permitRootLogin: on\n", want: RootLoginYes},
		{yaml: "permitRootLogin: Off\n", want: RootLoginNo},
		{yaml: "permitRootLogin: Yes\n", want: RootLoginYes},
		{yaml: "permitRootLogin: ~\n", want: RootLoginNo, none: true},
		{yaml: "x: &a yes\npermitRootLogin: *a\n", want: RootLoginYes},
		{yaml: "permitRootLogin: [no]\n", err: "line 1: cannot unmarshal !!seq into bool"},
		{yaml: "permitRootLogin: no\npermitRootLogin: yes\n", err: "line 2: field permitRootLogin already set in type config.Config"},
		{yaml: "- a\n", err: "line 1: cannot unmarshal !!seq into config.Config"},
	}
	for _, tt := range tests {
		t.Run(tt.yaml, func(t *testing.T) {
			c := DefaultConfig()
			err := yaml.Unmarshal([]byte(tt.yaml), c)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("error %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c.RootLogin() != tt.want || c.PermitRootLogin != (tt.want == RootLoginYes) {
				t.Errorf("RootLogin() = %q, PermitRootLogin %v; want %q", c.RootLogin(), c.PermitRootLogin, tt.want)
			}
			if r, ok := c.RootLoginAsked(); ok == tt.none || (ok && r != tt.want) {
				t.Errorf("RootLoginAsked = %q, %t; want %q, asked %t", r, ok, tt.want, !tt.none)
			}
			deps := c.Deprecations()
			switch {
			case tt.dep == "" && len(deps) > 0:
				t.Errorf("deprecations %v, want none", deps)
			case tt.dep != "" && (len(deps) != 1 || deps[0].Found != tt.dep || deps[0].Use != string(tt.want) || deps[0].Line != 1 || deps[0].Key != "permitRootLogin"):
				t.Errorf("deprecations %+v, want %s → %q on line 1", deps, tt.dep, tt.want)
			}
			if want := `permitRootLogin: without-password (line 1) is deprecated; write "prohibit-password", which means the same`; tt.dep != "" && deps[0].String() != want {
				t.Errorf("deprecation text %q, want %q", deps[0], want)
			}
		})
	}
}

// TestOtherKeysUnchanged: the other keys decode, and fail, as before.
func TestOtherKeysUnchanged(t *testing.T) {
	c := DefaultConfig()
	err := yaml.Unmarshal([]byte("username: alice\nsshPort: twenty-two\npermitRootLogin: yes\n"), c)
	want := "yaml: unmarshal errors:\n  line 2: cannot unmarshal !!str `twenty-two` into int"
	if err == nil || err.Error() != want {
		t.Fatalf("error %q, want %q", err, want)
	}
	if c.Username != "alice" || !c.PermitRootLogin {
		t.Errorf("after a type error: username %q, PermitRootLogin %v", c.Username, c.PermitRootLogin)
	}
}

// TestSaveConfigUnchanged: the legacy SaveConfig's encoding is what it was
// (yaml.v3 over the fields), permitRootLogin a bool, except that a
// prohibit-password value is kept rather than written as false.
func TestSaveConfigUnchanged(t *testing.T) {
	for _, in := range []string{"", "permitRootLogin: true\nusername: alice\n", "permitRootLogin: no\nsshAllowedUsers: [alice, bob]\n"} {
		c := DefaultConfig()
		if err := yaml.Unmarshal([]byte(in), c); err != nil {
			t.Fatal(err)
		}
		got, err := yaml.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		want, err := yaml.Marshal((*plain)(c))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("SaveConfig's encoding of %q changed:\n%s\nwant\n%s", in, got, want)
		}
		if !bytes.Contains(got, []byte("permitRootLogin: false\n")) && !bytes.Contains(got, []byte("permitRootLogin: true\n")) {
			t.Errorf("SaveConfig wrote no bool permitRootLogin for %q:\n%s", in, got)
		}
	}
	c := DefaultConfig()
	if err := c.SetRootLogin(RootLoginProhibitPassword); err != nil {
		t.Fatal(err)
	}
	out, err := yaml.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out, []byte("permitRootLogin: prohibit-password\n")) {
		t.Errorf("prohibit-password not kept:\n%s", out)
	}
	back := DefaultConfig()
	if err := yaml.Unmarshal(out, back); err != nil || back.RootLogin() != RootLoginProhibitPassword || len(back.Deprecations()) > 0 {
		t.Errorf("read back: %v, %q, %v", err, back.RootLogin(), back.Deprecations())
	}
	if err := c.SetRootLogin("without-password"); err == nil {
		t.Error("SetRootLogin accepted without-password")
	}
	// forced-commands-only is kept as its string too.
	if err := c.SetRootLogin(RootLoginForcedCommandsOnly); err != nil {
		t.Fatal(err)
	}
	if out, err = yaml.Marshal(c); err != nil || !bytes.Contains(out, []byte("permitRootLogin: forced-commands-only\n")) {
		t.Errorf("forced-commands-only not kept: %v\n%s", err, out)
	}
	back = DefaultConfig()
	if err := yaml.Unmarshal(out, back); err != nil || back.RootLogin() != RootLoginForcedCommandsOnly || len(back.Deprecations()) > 0 {
		t.Errorf("read back: %v, %q, %v", err, back.RootLogin(), back.Deprecations())
	}
}

// TestRootLoginAsked: no permitRootLogin line, nothing asked (decision 3);
// SetRootLogin asks; and Save writes the value given, "no" too, into a
// file that has no line, where Edit writes no other default. A
// configuration that gives the key no value takes no line out.
func TestRootLoginAsked(t *testing.T) {
	if r, ok := DefaultConfig().RootLoginAsked(); ok || r != "" {
		t.Errorf("the defaults ask %q, %t", r, ok)
	}
	var none *Config
	if _, ok := none.RootLoginAsked(); ok {
		t.Error("a nil Config asks")
	}
	for _, v := range RootLogins() {
		const file = "username: alice\n"
		c := load(t, file)
		if _, ok := c.RootLoginAsked(); ok {
			t.Fatal("a file with no line asks")
		}
		if err := c.SetRootLogin(v); err != nil {
			t.Fatal(err)
		}
		if r, ok := c.RootLoginAsked(); !ok || r != v {
			t.Errorf("after SetRootLogin(%q): %q, %t", v, r, ok)
		}
		out, err := Edit([]byte(file), c, RootLoginKey)
		if err != nil {
			t.Fatal(err)
		}
		back := load(t, string(out))
		if r, ok := back.RootLoginAsked(); !ok || r != v || !strings.Contains(string(out), "permitRootLogin: ") {
			t.Errorf("Edit to %q wrote %q, which asks %q, %t", v, out, r, ok)
		}
		// The string form is kept by a save of another key.
		back.SshPort = 2020
		again, err := Edit(out, back)
		if err != nil {
			t.Fatal(err)
		}
		if kept := load(t, string(again)); kept.RootLogin() != v || kept.SshPort != 2020 || !bytes.Contains(again, bytes.TrimSpace(out[len(file):])) {
			t.Errorf("a save of sshPort changed permitRootLogin %q:\n%s", v, again)
		}
	}
	// A configuration with no value for the key leaves the file's line.
	const file = "permitRootLogin: \"forced-commands-only\"\n"
	c := DefaultConfig()
	c.SshPort = 2020
	out, err := Edit([]byte(file), c)
	if err != nil {
		t.Fatal(err)
	}
	if back := load(t, string(out)); back.RootLogin() != RootLoginForcedCommandsOnly || back.SshPort != 2020 {
		t.Errorf("Edit took the line out:\n%s", out)
	}
	// disableRootSSH: true alone asks "no"; "no" given then is written.
	old := load(t, "disableRootSSH: true\n")
	if err := old.SetRootLogin(RootLoginNo); err != nil {
		t.Fatal(err)
	}
	if out, err = Edit([]byte("disableRootSSH: true\n"), old, RootLoginKey); err != nil || !strings.Contains(string(out), `permitRootLogin: "no"`) {
		t.Errorf("Edit = %q, %v; want permitRootLogin written", out, err)
	}
}

// TestSave writes the loaded path atomically, keeping its mode and owner:
// the setting changed edited in place, the comment kept, a deprecated bool
// replaced by its string once its value changes; nothing written when
// nothing changed; refused for a Config loaded from no file, a file
// changed since it was read, and a symlink, writing nothing.
func TestSave(t *testing.T) {
	const path = "/etc/hardn/hardn.yml"
	ctx := context.Background()
	sys := hostfake.New(host.Options{})
	data := []byte("# comment\npermitRootLogin: false # old\n")
	sys.AddFile(path, data, 0o600, 0, 0)
	c := DefaultConfig()
	if err := yaml.Unmarshal(data, c); err != nil || len(c.Deprecations()) != 0 { // the bool is no deprecation (2026-11-07)
		t.Fatalf("load: %v, %v", err, c.Deprecations())
	}
	if err := Save(ctx, sys, c); !errors.Is(err, ErrNotLoaded) || len(sys.Calls()) != 0 {
		t.Fatalf("Save of a Config not loaded from a file = %v with %d calls, want ErrNotLoaded", err, len(sys.Calls()))
	}
	c.setLoaded(path, data) // as LoadConfig records it
	if err := Save(ctx, sys, c); err != nil {
		t.Fatal(err)
	}
	for _, call := range sys.Calls() {
		if call.Op != "read-nofollow" {
			t.Errorf("Save with nothing changed made %s", call)
		}
	}
	if err := c.SetRootLogin(RootLoginYes); err != nil {
		t.Fatal(err)
	}
	if err := Save(ctx, sys, c); err != nil {
		t.Fatal(err)
	}
	e, _ := sys.Entry(path)
	if e.Mode.Perm() != 0o600 || e.UID != 0 || string(e.Data) != "# comment\npermitRootLogin: \"yes\" # old\n" {
		t.Errorf("saved mode %v owner %d, content:\n%s", e.Mode, e.UID, e.Data)
	}
	var atomic bool
	for _, call := range sys.Calls() {
		atomic = atomic || call.Op == "write-atomic" && call.Path == path
		if call.Op == "write-in-place" {
			t.Errorf("Save wrote in place: %s", call)
		}
	}
	if !atomic {
		t.Error("Save did not write atomically")
	}
	back := DefaultConfig()
	if err := yaml.Unmarshal(e.Data, back); err != nil || back.RootLogin() != RootLoginYes || len(back.Deprecations()) != 0 || !c.LoadedFrom(e.Data) {
		t.Errorf("read back: %v, %q, %v; LoadedFrom the bytes saved %v", err, back.RootLogin(), back.Deprecations(), c.LoadedFrom(e.Data))
	}

	edited := []byte("permitRootLogin: \"no\"\n") // by hand, since
	sys.AddFile(path, edited, 0o600, 0, 0)
	c.SshPort = 2020
	if err := Save(ctx, sys, c); !errors.Is(err, ErrChanged) {
		t.Errorf("Save over a file changed since = %v, want ErrChanged", err)
	}
	sys.AddSymlink("/etc/hardn/link.yml", path)
	linked := DefaultConfig()
	linked.setLoaded("/etc/hardn/link.yml", edited)
	linked.SshPort = 2020
	if err := Save(ctx, sys, linked); !errors.Is(err, host.ErrSymlink) {
		t.Errorf("Save through a link = %v, want host.ErrSymlink", err)
	}
	if e, _ := sys.Entry(path); string(e.Data) != string(edited) {
		t.Errorf("written though refused:\n%s", e.Data)
	}
}

// TestLoadConfigRootLogin: the loader records the absolute path it read,
// and every value loads, prohibit-password too, no longer refused
// (decision 6 (a), adopted 2026-11-04), the bool too.
func TestLoadConfigRootLogin(t *testing.T) {
	dir := t.TempDir()
	for _, tt := range []struct {
		yaml string
		want RootLogin
		err  error
	}{
		{"permitRootLogin: prohibit-password\n", RootLoginProhibitPassword, nil},
		{"permitRootLogin: \"no\"\n", RootLoginNo, nil},
		{"permitRootLogin: yes\n", RootLoginYes, nil},
		{"permitRootLogin: false\n", RootLoginNo, nil},
	} {
		name := filepath.Join(dir, "hardn.yml")
		if err := os.WriteFile(name, []byte(tt.yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := LoadConfigWithEnvPriority(name)
		if !errors.Is(err, tt.err) {
			t.Errorf("%q: LoadConfigWithEnvPriority = %v, want %v", tt.yaml, err, tt.err)
			continue
		}
		if err != nil {
			continue
		}
		if c.RootLogin() != tt.want || c.Path() != name {
			t.Errorf("%q: RootLogin() %q, Path() %q; want %q, %q", tt.yaml, c.RootLogin(), c.Path(), tt.want, name)
		}
	}
}

// TestExampleRootLogin: the embedded example configuration gives
// permitRootLogin in its current form.
func TestExampleRootLogin(t *testing.T) {
	c := DefaultConfig()
	if err := yaml.Unmarshal([]byte(ExampleConfigContent), c); err != nil {
		t.Fatal(err)
	}
	if c.RootLogin() != RootLoginNo || len(c.Deprecations()) > 0 {
		t.Errorf("example: RootLogin() = %q, deprecations %v", c.RootLogin(), c.Deprecations())
	}
}
