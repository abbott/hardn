package config

import (
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// DNSSupport: DISABLED 2026-11-30. Flip to true to restore. It is hardn's
// DNS support: the DNS Settings screen, -g, Run All's DNS row, hardn.yml's
// configureDns and nameservers, and the nameservers in the status, hardn
// check and the Ansible collection's dns control, and the DNS keys in the
// hardn.yml the first-run save writes (withoutDNSKeys). It is off because setting
// nameservers is a network function, not hardening. Every gate reads this
// one flag; the code, tests and goldens behind it stay. The Ansible
// collection has no switch: its dns control fails on -g's refusal.
//
// On, the tests compare the screens that show DNS with testdata/golden-dns,
// the goldens as they were (pkg/ui/uitest's Variant), and hardn writes the
// example with the DNS keys (Example). No flag reaches the files a person
// reads: hardn.yml.example (testdata/hardn.yml.example.dns is the text),
// ExampleConfigContent, the docs and the release notes are put back by hand.
const DNSSupport = false

// DNSOff says that DNS support is off: what -g answers with.
const DNSOff = "DNS support is off."

// dnsKeys are hardn.yml's DNS keys. With DNSSupport off nothing reads them,
// so a file that sets one is told so, as for a retired key (retiredKeys).
// Config keeps its fields for them.
var dnsKeys = []retiredKey{{name: "configureDns", kind: retiredFlag}, {name: "nameservers"}}

// retiredKeys are retired, and with DNSSupport off the DNS keys after them.
func retiredKeys() []retiredKey {
	if DNSSupport {
		return retired
	}
	return append(retired[:len(retired):len(retired)], dnsKeys...)
}

// withoutDNSKeys takes hardn.yml's DNS keys out of n, the mapping SaveConfig
// writes, while DNSSupport is off: the first-run save writes neither.
func withoutDNSKeys(n *yaml.Node) {
	if DNSSupport || n.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(n.Content); {
		if k := n.Content[i].Value; slices.ContainsFunc(dnsKeys, func(r retiredKey) bool { return r.name == k }) {
			n.Content = slices.Delete(n.Content, i, i+2)
			continue
		}
		i += 2
	}
}

// Example is the example configuration hardn writes: ExampleConfigContent,
// and with DNSSupport on the DNS keys in it (exampleWithDNS).
func Example() string {
	if DNSSupport {
		return exampleWithDNS(ExampleConfigContent)
	}
	return ExampleConfigContent
}

// The example's DNS lines, which ExampleConfigContent and hardn.yml.example
// leave out while DNSSupport is off.
const (
	exampleSSH         = "#################################################\n# SSH Configuration\n"
	exampleNameservers = "#################################################\n# Network Configuration\n#################################################\n" +
		"nameservers:                      # DNS servers to configure\n  - \"1.1.1.1\"\n  - \"1.0.0.1\"\n\n"
	exampleConfigureDns = "configureDns: false               # Configure DNS settings\n"
)

// exampleWithDNS is example with the DNS keys: nameservers above the SSH
// keys, configureDns last, and the Configuration screen's item numbers with
// DNS Settings back as item 2 (NTP Settings 3, Syslog Settings 4).
// testdata/hardn.yml.example.dns is the result.
func exampleWithDNS(example string) string {
	example = strings.Replace(example, exampleSSH, exampleNameservers+exampleSSH, 1)
	example = strings.Replace(example, "(main menu 8, then 3)", "(main menu 8, then 4)", 1)
	example = strings.Replace(example, "(main menu 8, then 2)", "(main menu 8, then 3)", 1)
	return example + exampleConfigureDns
}
