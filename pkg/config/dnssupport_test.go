package config

import (
	"os"
	"path/filepath"
	"testing"
)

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
