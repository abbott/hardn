package config

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

// TestRetired: Retired names each retired key the file sets to a value
// other than its old default, in retired's order, read from the file's own
// keys: at the default, as origin/main's SaveConfig wrote it, null, or an
// empty list, none; a value the old field would have refused is set, and
// the file still loads.
func TestRetired(t *testing.T) {
	if keys := DefaultConfig().Retired(); keys != nil {
		t.Errorf("the defaults: %v", keys)
	}
	for _, tt := range []struct {
		yml  string
		want []string
	}{
		{"username: alice\n", nil},
		{"dmzSubnet: \"\"\nlinuxCorePackages: []\npythonPackages:\nalpineTestingRepo: false\nuseUvPackageManager: off\n" +
			"lang: \"\"\ntz:\npythonUnbuffered: \"1\"\n", nil},
		{"pythonUnbuffered: 1\n", nil},
		{"sshAllowedUsers: []\nsshKeyPath: .ssh_%u\nufwDefaultIncomingPolicy: \"\"\nufwAllowedPorts: []\nenableLynis: false\n", nil},
		{"enableLynis: true\nsshKeyPath: .ssh\nufwDefaultOutgoingPolicy: allow\n",
			[]string{"sshKeyPath", "ufwDefaultOutgoingPolicy", "enableLynis"}},
		// sshListenAddress is a field again (listenaddress.go).
		{"sshListenAddress: 192.0.2.10\n", nil},
		{"tz: UTC\ndmzSubnet: 192.0.2\npythonUnbuffered: \"\"\nalpineTestingRepo: true\n" +
			"debianRepos:\n  - deb http://192.0.2.1/debian trixie main\n",
			[]string{"dmzSubnet", "debianRepos", "alpineTestingRepo", "tz", "pythonUnbuffered"}},
		{"base: &b [git]\nlinuxCorePackages: *b\n", []string{"linuxCorePackages"}},
		{"tz: [UTC]\nuseUvPackageManager: maybe\n", []string{"useUvPackageManager", "tz"}},
		{"sshKeyPath: .ssh_%u\nlogsconfig:\n  logfilepath: /var/log/hardn.log\n", nil},
		{"logsconfig: {}\n", nil},
		// sudoNoPassword's old default is true, which every saved file
		// holds: only false is the file's own.
		{"sudoNoPassword: true\n", nil},
		{"sudoNoPassword:\n", nil},
		{"sudoNoPassword: false\n", []string{"sudoNoPassword"}},
		{"sshKeyPath: .ssh/authorized_keys\nlogsconfig:\n  logfilepath: /srv/log/hardn.log\n", []string{"sshKeyPath", "logsconfig"}},
	} {
		if keys := load(t, tt.yml).Retired(); !slices.Equal(keys, tt.want) {
			t.Errorf("%q: Retired = %v, want %v", tt.yml, keys, tt.want)
		}
	}
}

// TestDNSKeysNotUsed: with DNSSupport off, a file that sets configureDns
// or nameservers still loads, its fields filled, and is told the keys are
// not used, after the retired keys; at the old default, false and no
// list, nothing is said. With it on neither key is named.
func TestDNSKeysNotUsed(t *testing.T) {
	for _, tt := range []struct {
		yml  string
		want []string
	}{
		{"configureDns: false\nnameservers: []\n", nil},
		{"nameservers:\n", nil},
		{"nameservers: [192.0.2.53]\n", []string{"nameservers"}},
		{"tz: UTC\nnameservers: [192.0.2.53]\nconfigureDns: true\n", []string{"tz", "configureDns", "nameservers"}},
	} {
		c := load(t, tt.yml)
		want := tt.want
		if DNSSupport {
			want = slices.DeleteFunc(slices.Clone(want), func(k string) bool { return k == "configureDns" || k == "nameservers" })
		}
		if keys := c.Retired(); !slices.Equal(keys, want) {
			t.Errorf("%q: Retired = %v, want %v", tt.yml, keys, want)
		}
	}
	if c := load(t, "nameservers: [192.0.2.53]\nconfigureDns: true\n"); !c.ConfigureDns || !slices.Equal(c.Nameservers, []string{"192.0.2.53"}) {
		t.Errorf("the fields: configureDns %t, nameservers %q", c.ConfigureDns, c.Nameservers)
	}
}

// TestSaveKeepsRetired: a save edits only the settings it changes, so a
// retired key the file sets stays in it, its line as it was, and still
// warns when the file is read again.
func TestSaveKeepsRetired(t *testing.T) {
	ctx := context.Background()
	const path = "/etc/hardn/hardn.yml"
	data := "username: alice\n# old\ndmzSubnet: 192.0.2\ntz: UTC  # local\nnameservers:\n  - 192.0.2.53\n"
	sys := hostfake.New(host.Options{})
	sys.AddFile(path, []byte(data), 0o600, 0, 0)
	c, err := Read(ctx, sys, path)
	if err != nil {
		t.Fatal(err)
	}
	c.Nameservers = []string{"192.0.2.54"}
	if err := Save(ctx, sys, c); err != nil {
		t.Fatal(err)
	}
	saved, _ := sys.Entry(path)
	if want := strings.Replace(data, "192.0.2.53", "192.0.2.54", 1); string(saved.Data) != want {
		t.Errorf("saved:\n%s\nwant:\n%s", saved.Data, want)
	}
	again, err := Read(ctx, sys, path)
	want := []string{"dmzSubnet", "tz"}
	if !DNSSupport {
		want = append(want, "nameservers") // not used either (TestDNSKeysNotUsed)
	}
	if err != nil || !slices.Equal(again.Retired(), want) {
		t.Errorf("read again: Retired %v, %v", again.Retired(), err)
	}
}

// TestSaveConfigWritesNoRetired: the first-run save writes no retired key.
func TestSaveConfigWritesNoRetired(t *testing.T) {
	name := filepath.Join(t.TempDir(), "hardn.yml")
	if err := SaveConfig(DefaultConfig(), name); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range retired {
		if strings.Contains("\n"+string(out), "\n"+r.name+":") {
			t.Errorf("the defaults' save writes %s:\n%s", r.name, out)
		}
	}
	if !strings.Contains(string(out), "\nsshPort: 22\n") {
		t.Errorf("the save lost the other keys:\n%s", out)
	}
}

// TestAdminNoPassword: admin rights without a password are opt-in (the
// maintainer, 2026-11-11). adminNoPassword is false by default and loads
// as the file has it; sudoNoPassword: true, retired, is never taken for
// it; a save writes the key only when it is true.
func TestAdminNoPassword(t *testing.T) {
	if DefaultConfig().AdminNoPassword {
		t.Error("the defaults opt in")
	}
	for yml, want := range map[string]bool{
		"username: alice\n": false, "sudoNoPassword: true\n": false, "adminNoPassword: false\n": false,
		"adminNoPassword: true\n": true, "sudoNoPassword: false\nadminNoPassword: true\n": true,
	} {
		if got := load(t, yml).AdminNoPassword; got != want {
			t.Errorf("%q: AdminNoPassword %v, want %v", yml, got, want)
		}
	}
	for _, on := range []bool{false, true} {
		name := filepath.Join(t.TempDir(), "hardn.yml")
		c := DefaultConfig()
		c.AdminNoPassword = on
		if err := SaveConfig(c, name); err != nil {
			t.Fatal(err)
		}
		out, _ := os.ReadFile(name)
		if got := strings.Contains("\n"+string(out), "\nadminNoPassword: true\n"); got != on || strings.Contains(string(out), "adminNoPassword: false") {
			t.Errorf("AdminNoPassword %v saved:\n%s", on, out)
		}
	}
}
