package main

import (
	"context"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"github.com/abbott/hardn/pkg/ui/component"
)

// The pending reboot's mocks (reboot.go), drawn through the real
// view-models; nothing here reads a host or the clock.

// TestRebootGolden pins each mock on the core set and under LANG=C.
func TestRebootGolden(t *testing.T) { goldenListing(t, rebootListing) }

// TestRebootMocks holds each mock to the maintainer's words (2026-12-14),
// plain at 80 columns.
func TestRebootMocks(t *testing.T) {
	const (
		title  = "   # Warning: Pending reboot status unknown\n"
		plugin = title + "   # Install dnf-plugins-core.\n"
		row    = "  [ ] dnf-plugins-core     Not installed\n"
	)
	want := map[string][]string{
		"menu-no-plugin": {plugin + "   # Select option: 5) Auto Updates\n\n----"},
		"menu-no-check":  {title + "   # Not supported on Arch Linux.\n\n----"},
		"menu-unread":    {title + "   # See /var/log/hardn.log.\n\n----"},
		"menu-with-cve":  {"   # Select option: 5) Auto Updates\n\n" + plugin + "   # Select option: 5) Auto Updates\n\n----"},
		"menu-all": {"# Warning: CVE-2026-123158", "# Warning: 12 CVEs fixed by updates", "# Warning: Pending reboot status unknown\n   # See /var/log/hardn.log.\n\n",
			"# Warning: Alpine 3.22 support ends"},
		"updates-enable-fixes": {plugin + "   # Select option: 3) Reboot check\n", row + "  [ ] Security Fixes ", "   1) Enable updates", "   2) Security fixes",
			"   3) Reboot check         Install dnf-plugins-core\n\n   0) Return"},
		"updates-neither":   {plugin + "   # Select option: 1) Reboot check\n", row, "   1) Reboot check         Install dnf-plugins-core\n\n   0) Return"},
		"updates-installed": {"   1) Enable updates"},
		"plan":              {"# Reboot check #", "dnf-plugins-core     Installed", "Install dnf-plugins-core", "installed, with python3-dnf-plugins-core", "Install dnf-plugins-core? [y/N"},
	}
	c := component.NewCtx(plainOff())
	mocks := rebootMocks()
	if len(mocks) != len(want) {
		t.Fatalf("%d mocks, %d tested", len(mocks), len(want))
	}
	for _, m := range mocks {
		out, err := m.draw(context.Background(), c)
		if err != nil {
			t.Fatalf("%s: %v", m.name, err)
		}
		out = ansi.Strip(out)
		last := -1
		for _, w := range want[m.name] {
			i := strings.Index(out, w)
			if i <= last {
				t.Errorf("%s: %q not after %d in\n%s", m.name, w, last, out)
				break
			}
			last = i
		}
		if m.name == "updates-installed" && (strings.Contains(out, "dnf-plugins-core") || strings.Contains(out, "Warning")) {
			t.Errorf("%s: drawn\n%s", m.name, out)
		}
	}
}
