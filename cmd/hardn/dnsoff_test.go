package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/output"
)

// TestDNSOff: with config.DNSSupport off, -g is refused in one line, exit
// status 2, before the root check and hardn.yml's load, alone, under -n and
// beside another flag; the help names neither -g nor --configure-dns, and
// no refusal lists -g. With it on, the help has the flag.
func TestDNSOff(t *testing.T) {
	usage := rootCmd.UsageString()
	if config.DNSSupport {
		if !strings.Contains(usage, "--configure-dns") {
			t.Errorf("the help lacks --configure-dns:\n%s", usage)
		}
		t.Skip("DNS support is on")
	}
	if strings.Contains(usage, "configure-dns") || strings.Contains(usage, "-g") || strings.Contains(usage, "DNS") {
		t.Errorf("the help names -g or DNS:\n%s", usage)
	}
	if check, _, _ := rootCmd.Find([]string{"check"}); strings.Contains(check.Long, "nameservers") || !strings.Contains(check.Long, "lets in, automatic updates") {
		t.Errorf("check's help:\n%s", check.Long)
	}
	if s := operationFlags(true) + errRunAllAlone.Error() + outputNoOperation + outputOneOperation; strings.Contains(s, "-g") {
		t.Errorf("a refusal lists -g: %q", s)
	}
	dnsOffRuns = true
	t.Cleanup(func() { dnsOffRuns = false })
	for _, args := range [][]string{{"-g"}, {"--configure-dns"}, {"-n", "-g"}, {"--yes", "-c", "-u", "carol", "-g"}, {"-g", "-r"}, {"-g", "--output", "json"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			r := runHardn(t, hostUnreachable, args...)
			if !r.ended || r.code != output.ExitUsage || len(r.reached) != 0 || r.stderr != config.DNSOff+"\n" || r.stdout != "" {
				t.Errorf("ended %v with %d after %v; stdout %q, stderr %q; want %q alone, exit status 2", r.ended, r.code, r.reached, r.stdout, r.stderr, config.DNSOff)
			}
		})
	}
}

// TestCollectionDNSOff: the Ansible collection has no switch of its own.
// Its dns control fails on hardn's refusal of -g, and the refusal its tests'
// fake hardn prints is hardn's.
func TestCollectionDNSOff(t *testing.T) {
	dir := filepath.Join("..", "..", "ansible_collections", "hardn", "linux")
	stderr, err := os.ReadFile(filepath.Join(dir, "tests", "documents", "hand-dns-off.stderr"))
	if err != nil {
		t.Fatal(err)
	}
	if string(stderr) != config.DNSOff+"\n" {
		t.Errorf("the fake hardn's refusal is %q, hardn's %q", stderr, config.DNSOff)
	}
	for _, name := range []string{filepath.Join("roles", "apply", "vars", "main.yml"), filepath.Join("roles", "apply", "tasks", "main.yml")} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "dns_support") {
			t.Errorf("%s has a DNS switch of its own: pkg/config's DNSSupport is the one flag", name)
		}
	}
}
