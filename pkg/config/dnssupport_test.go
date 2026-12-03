package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestSaveConfigDNS: the first-run save (SaveConfig) writes hardn.yml's DNS
// keys only with DNSSupport on; off, the same text without their lines, set
// or not, and with permitRootLogin written as a bool or as its string.
func TestSaveConfigDNS(t *testing.T) {
	const withDNS = "dryRun: false\nenableBackups: true\nbackupPath: /var/backups/hardn\ncheckReleases: false\nnameservers: []\n" +
		"sshPort: 22\npermitRootLogin: false\nsshConfigFile: /etc/ssh/sshd_config.d/hardn.conf\nusers: []\nufwAppProfiles: []\n" +
		"enableAutoUpdates: false\nenableUfwSshPolicy: false\nconfigureDns: false\n"
	save := func(c *Config) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "hardn.yml")
		if err := SaveConfig(c, p); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	want := withDNS
	if !DNSSupport {
		want = strings.NewReplacer("nameservers: []\n", "", "configureDns: false\n", "").Replace(withDNS)
	}
	if got := save(DefaultConfig()); got != want {
		t.Errorf("the defaults, with DNSSupport %v:\n%s\nwant:\n%s", DNSSupport, got, want)
	}
	set := DefaultConfig()
	set.Nameservers, set.ConfigureDns = []string{"192.0.2.53"}, true
	if err := set.UnmarshalYAML(&yaml.Node{Kind: yaml.MappingNode, Content: []*yaml.Node{
		{Kind: yaml.ScalarNode, Value: rootLoginKey}, {Kind: yaml.ScalarNode, Value: "prohibit-password"}}}); err != nil {
		t.Fatal(err)
	}
	got := save(set)
	if has := strings.Contains(got, "nameservers:") || strings.Contains(got, "configureDns:"); has != DNSSupport {
		t.Errorf("set, with DNSSupport %v, the DNS keys written %v:\n%s", DNSSupport, has, got)
	}
	if !strings.Contains(got, "permitRootLogin: prohibit-password\n") {
		t.Errorf("set: permitRootLogin not written as its string:\n%s", got)
	}
}

// TestExampleDNS: the example hardn writes is ExampleConfigContent with
// DNSSupport off, and with it on the same text with the DNS keys, which is
// testdata/hardn.yml.example.dns: the example as it was before DNS support
// went off.
func TestExampleDNS(t *testing.T) {
	want, err := os.ReadFile(filepath.Join("testdata", "hardn.yml.example.dns"))
	if err != nil {
		t.Fatal(err)
	}
	if got := exampleWithDNS(ExampleConfigContent); got != string(want) {
		t.Errorf("the example with the DNS keys is not testdata/hardn.yml.example.dns:\n%s", got)
	}
	if got := Example(); got != map[bool]string{true: string(want), false: ExampleConfigContent}[DNSSupport] {
		t.Errorf("Example, with DNSSupport %v:\n%s", DNSSupport, got)
	}
}
