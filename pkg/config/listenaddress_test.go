package config

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// sshListenAddress (_internal/docs/engineering/engine/design-ssh-listen-address.md, decisions 2
// and 3): one address or a list, a field again and no longer retired;
// absent from the defaults, the example and a first-run file.

func TestParseListenAddress(t *testing.T) {
	for in, why := range map[string]string{
		"192.0.2.10": "", "0.0.0.0": "", "::": "", "2001:db8::10": "", "2001:DB8::10": "", "127.0.0.1": "",
		"192.0.2.10:22":        "has a port, which is sshPort's",
		"[2001:db8::10]:22":    "has a port, which is sshPort's",
		"[2001:db8::10]":       "is not an IPv4 or IPv6 address",
		"host.example":         "is not an IPv4 or IPv6 address",
		"localhost":            "is not an IPv4 or IPv6 address",
		"192.0.2.10 rdomain x": "is not an IPv4 or IPv6 address",
		"192.0.2.0/24":         "is not an IPv4 or IPv6 address",
		"*":                    "is not an IPv4 or IPv6 address",
		"":                     "is not an IPv4 or IPv6 address",
		" 192.0.2.10":          "is not an IPv4 or IPv6 address",
		"2001:db8::10%eth0":    "has a zone",
		"fe80::1%eth0":         "has a zone",
		"fe80::1":              "is a link-local address, which needs a zone",
		"::ffff:192.0.2.10":    "is an IPv4 address written as IPv6",
	} {
		a, err := ParseListenAddress(in)
		switch {
		case why == "" && (err != nil || !a.IsValid()):
			t.Errorf("%q: %v, %v", in, a, err)
		case why != "" && (!errors.Is(err, ErrListenAddress) || !strings.Contains(err.Error(), why)):
			t.Errorf("%q: %v; want ErrListenAddress, %q", in, err, why)
		}
	}
}

// TestListenAddressKey: one address and a list both load, as netip writes
// them; no line, a null and an empty list ask nothing; the key is retired
// no more; and neither the defaults, the example file nor a file written
// from the defaults holds it.
func TestListenAddressKey(t *testing.T) {
	addrs := func(ss ...string) []netip.Addr {
		var out []netip.Addr
		for _, s := range ss {
			out = append(out, netip.MustParseAddr(s))
		}
		return out
	}
	for _, tt := range []struct {
		yml  string
		want []netip.Addr
	}{
		{"", nil}, {"sshListenAddress:\n", nil}, {"sshListenAddress: []\n", nil}, {"sshListenAddress: ~\n", nil},
		{"sshListenAddress: 192.0.2.10\n", addrs("192.0.2.10")},
		{"sshListenAddress: \"192.0.2.10\"\n", addrs("192.0.2.10")},
		// v0.3.x wrote this into every file: IPv4 only, as sshd reads it (decision 3 (a)).
		{"sshListenAddress: 0.0.0.0\n", addrs("0.0.0.0")},
		{"sshListenAddress: \"::\"\n", addrs("::")},
		{"sshListenAddress:\n  - \"192.0.2.10\"\n  - \"2001:DB8::10\"\n", addrs("192.0.2.10", "2001:db8::10")},
		{"sshListenAddress: [0.0.0.0, \"::\"]\n", addrs("0.0.0.0", "::")},
		{"a: &a 192.0.2.10\nsshListenAddress: *a\n", addrs("192.0.2.10")},
	} {
		c := DefaultConfig()
		if err := yaml.Unmarshal([]byte("username: alice\n"+tt.yml), c); err != nil {
			t.Errorf("%q: %v", tt.yml, err)
			continue
		}
		got, ok := c.ListenAsked()
		if !slices.Equal(got, tt.want) || ok != (len(tt.want) > 0) || slices.Contains(c.Retired(), ListenAddressKey) {
			t.Errorf("%q: asked %v, %v; retired %q; want %v", tt.yml, got, ok, c.Retired(), tt.want)
		}
	}
	if got, ok := (*Config)(nil).ListenAsked(); got != nil || ok {
		t.Errorf("no configuration asks %v, %v", got, ok)
	}
	if d := DefaultConfig(); d.SshListenAddress != nil {
		t.Errorf("the defaults hold %q", d.SshListenAddress)
	}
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
		// The examples name it in a comment alone.
		if strings.HasPrefix(data, ListenAddressKey+":") || strings.Contains(data, "\n"+ListenAddressKey+":") {
			t.Errorf("%s sets the key:\n%s", name, data)
		}
	}
}

// TestListenAddressUnreadable: a value hardn can't read stops the load,
// naming the key and the value's line (design §5).
func TestListenAddressUnreadable(t *testing.T) {
	for _, tt := range []struct{ name, yml, want string }{
		{"a port", "sshListenAddress: 192.0.2.10:22\n", `line 2: sshListenAddress: "192.0.2.10:22" has a port, which is sshPort's`},
		{"a host name", "sshListenAddress: host.example\n", `line 2: sshListenAddress: "host.example" is not an IPv4 or IPv6 address`},
		{"an empty string", "sshListenAddress: \"\"\n", `line 2: sshListenAddress: "" is not an IPv4 or IPv6 address`},
		{"a routing domain", "sshListenAddress: 192.0.2.10 rdomain mgmt\n", `line 2: sshListenAddress: "192.0.2.10 rdomain mgmt" is not an IPv4 or IPv6 address`},
		{"a zone", "sshListenAddress: fe80::1%eth0\n", `line 2: sshListenAddress: "fe80::1%eth0" has a zone`},
		{"a number", "sshListenAddress: 7\n", `line 2: sshListenAddress: "7" is not an IPv4 or IPv6 address`},
		{"a mapping", "sshListenAddress: {a: b}\n", "line 2: sshListenAddress: write one address, or a list of addresses"},
		{"a list in the list", "sshListenAddress:\n  - 192.0.2.10\n  - [192.0.2.11]\n", "line 4: sshListenAddress: write one address, or a list of addresses"},
		{"an empty entry", "sshListenAddress:\n  - 192.0.2.10\n  -\n", "line 4: sshListenAddress: write one address, or a list of addresses"},
		{"the second entry", "sshListenAddress:\n  - 192.0.2.10\n  - host.example\n", `line 4: sshListenAddress: "host.example" is not an IPv4 or IPv6 address`},
		{"beside 0.0.0.0", "sshListenAddress: [0.0.0.0, 192.0.2.10]\n", `line 2: sshListenAddress: "192.0.2.10" is one of 0.0.0.0's already`},
		{"before ::", "sshListenAddress:\n  - 2001:db8::10\n  - 192.0.2.10\n  - \"::\"\n", `line 5: sshListenAddress: "::" holds 2001:db8::10 already`},
		{"twice", "sshListenAddress:\n  - 2001:db8::10\n  - 192.0.2.10\n  - 2001:DB8::10\n", `line 5: sshListenAddress: "2001:DB8::10" is listed twice`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := yaml.Unmarshal([]byte("username: alice\n"+tt.yml), DefaultConfig())
			var te *yaml.TypeError
			if !errors.As(err, &te) || len(te.Errors) != 1 || te.Errors[0] != tt.want {
				t.Errorf("%v; want %q", err, tt.want)
			}
		})
	}
}

// TestListenAddressEdit: the key is saved by a save of itself, edited in
// place: added as a list, a list changed, one address written over a
// scalar, and emptied to [], as Edit removes no key.
func TestListenAddressEdit(t *testing.T) {
	const base = "username: alice\n"
	for _, tt := range []struct {
		name, from string
		to         []string
		want       string
	}{
		{"added", base, []string{"192.0.2.10"}, base + "sshListenAddress:\n  - 192.0.2.10\n"},
		{"a list grows", base + "sshListenAddress:\n  - \"192.0.2.10\" # lan\n", []string{"192.0.2.10", "2001:db8::10"},
			base + "sshListenAddress:\n  - \"192.0.2.10\" # lan\n  - \"2001:db8::10\"\n"},
		{"a list shrinks", base + "sshListenAddress: [0.0.0.0, \"::\"]\n", []string{"0.0.0.0"}, base + "sshListenAddress: [0.0.0.0]\n"},
		{"the same, a scalar", base + "sshListenAddress: 0.0.0.0\n", []string{"0.0.0.0"}, base + "sshListenAddress: 0.0.0.0\n"},
		{"a scalar, one more", base + "sshListenAddress: 192.0.2.10\n", []string{"192.0.2.10", "2001:db8::10"}, base + "sshListenAddress: [192.0.2.10, '2001:db8::10']\n"},
		{"emptied", base + "sshListenAddress:\n  - 192.0.2.10\n", nil, base + "sshListenAddress: []\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := load(t, tt.from)
			var addrs []netip.Addr
			for _, s := range tt.to {
				addrs = append(addrs, netip.MustParseAddr(s))
			}
			if err := c.SetListen(addrs); err != nil {
				t.Fatal(err)
			}
			got, err := Edit([]byte(tt.from), c, ListenAddressKey)
			if err != nil || string(got) != tt.want {
				t.Fatalf("%v\n%s\nwant\n%s", err, got, tt.want)
			}
			again, ok := load(t, string(got)).ListenAsked()
			if !slices.Equal(again, addrs) || ok != (len(addrs) > 0) {
				t.Errorf("read back %v, %v", again, ok)
			}
		})
	}
	// One address written as a scalar, changed: a list on its line.
	const scalar = base + "sshListenAddress: 0.0.0.0\n"
	c := load(t, scalar)
	if err := c.SetListen([]netip.Addr{netip.MustParseAddr("192.0.2.10")}); err != nil {
		t.Fatal(err)
	}
	if got, err := Edit([]byte(scalar), c, ListenAddressKey); err != nil || string(got) != base+"sshListenAddress: [192.0.2.10]\n" {
		t.Errorf("a scalar changed: %v\n%s", err, got)
	}
	if err := c.SetListen([]netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.10")}); !errors.Is(err, ErrListenAddress) {
		t.Errorf("twice: %v", err)
	}
	if err := c.SetListen([]netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("0.0.0.0")}); !errors.Is(err, ErrListenAddress) {
		t.Errorf("beside 0.0.0.0: %v", err)
	}
	if err := c.SetListen([]netip.Addr{netip.MustParseAddr("2001:db8::10"), netip.MustParseAddr("0.0.0.0")}); err != nil {
		t.Errorf("0.0.0.0 and an IPv6 address: %v", err)
	}
	if err := c.SetListen([]netip.Addr{netip.MustParseAddr("fe80::1")}); !errors.Is(err, ErrListenAddress) {
		t.Errorf("link-local: %v", err)
	}
}
