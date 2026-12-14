package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/prompt"
)

// The CVE check's mocks (cve.go), drawn through the real view-models with
// mock data. Nothing here reads a host or the clock.

// TestCVEGolden pins each mock on the core set and under LANG=C.
func TestCVEGolden(t *testing.T) { goldenListing(t, cveListing) }

// TestCVEMocks holds each mock to the approved words it shows, plain at 80
// columns, and to what it must not show.
func TestCVEMocks(t *testing.T) {
	const (
		row    = "Security Fixes       "
		option = ") Security fixes       List CVEs and updates"
		warn   = "   # Warning: 12 CVEs fixed by updates\n   # Install updates.\n   # Select option: 5) Auto Updates\n"
	)
	tests := []struct {
		mock      string
		want, not []string
	}{
		{"updates-count", []string{"[ ] " + row + "12 CVEs in 3 packages", "2" + option}, nil},
		{"updates-one", []string{"[ ] " + row + "1 CVE in 1 package", "2" + option}, nil},
		{"updates-none", []string{" -  " + row + "None waiting"}, []string{option}},
		{"updates-lists-old", []string{"[ ] " + row + "Package lists 9 days old"}, []string{option}},
		{"updates-data-old", []string{"[ ] " + row + "CVE data 4 days old"}, []string{option}},
		{"updates-failed", []string{"[ ] " + row + "Check failed"}, []string{option}},
		{"updates-no-data", []string{" -  " + row + "No data for Debian 11"}, []string{option}},
		{"updates-not-covered", []string{" -  " + row + "Not covered on CentOS Stream 10"}, []string{option}},
		{"updates-system", []string{"[ ] " + row + "4 CVEs in 2 packages", "1" + option}, nil},
		{"updates-off", nil, []string{row, option}},
		{"updates-no-result", []string{" -  " + row + "Not checked yet"}, []string{option}},
		{"updates-no-lists", []string{"[ ] " + row + "No package lists"}, []string{option}},
		{"updates-not-checked", []string{"[ ] " + row + "4 packages not checked", "2" + option}, nil},
		{"updates-not-checked-one", []string{"[ ] " + row + "1 package not checked", "2" + option}, nil},
		{"updates-count-not-checked", []string{"[ ] " + row + "12 CVEs in 3 packages", "2" + option}, []string{"not checked"}},
		{"updates-lists-expired", []string{"[ ] " + row + "Package lists expired"}, []string{option, "days old"}},
		{"updates-one-day", []string{"[ ] " + row + "CVE data 1 day old\n"}, []string{option}},
		{"updates-fixes", []string{"[ ] " + row + "3 fixes in 2 packages", "2" + option}, []string{"CVEs in"}},
		{"fixes-apt", []string{"CVE-2026-0003 and 6 more", "Reboot               Needed after the update", "Hold                 On",
			"\n\n  Install with apt upgrade, or turn on Auto Updates.\n\n   0) Return"}, nil},
		{"fixes-apt-reboot", []string{"  openssl ---", "Reboot               Needed\n", "  Install with apt upgrade.\n"}, []string{"Reboot to use"}},
		{"fixes-reboot-only", []string{"Reboot               Needed\n", "\n\n  Reboot to use the installed kernel.\n\n   0) Return"}, []string{"Install with", "or turn on"}},
		{"fixes-apk", []string{"  Install with apk -U upgrade.\n"}, nil},
		{"fixes-apk-openssh", []string{"  openssh ---", "Upgrade openssh on SSH.\n\n  xen ---", "Other IDs            XSA-238 and 2 more", "CVEs                 CVE-2026-0031\n"}, nil},
		{"fixes-not-checked", []string{"  Not checked ---", "zoom                 Not from Debian", "libfoo1              Version not read",
			"kernel               Kernel not recognized", "curl                 Fix newer than the data", "libbar2              Install not finished",
			"python3.13           Not read", "Not read\n\n  Install with apt upgrade, or turn on Auto Updates."}, []string{"Use Upgrade openssh"}},
		{"fixes-not-checked-only", []string{"Security Fixes ###", "libssh-4             Ubuntu Pro fix", "zoom                 Not from Ubuntu"}, []string{"Installed"}},
		{"fixes-not-carried", []string{"  Not checked ---", "lxc                  Update not in repositories"}, nil},
		{"fixes-dnf", []string{"  openssl ---", "Installed            1:3.2.2-16.el10_0.2", "  Install with dnf upgrade --security, or turn on Auto Updates.\n"}, []string{"RLSA-"}},
		{"menu-warning", []string{"Review\n\n" + warn + "\n----"}, nil},
		{"menu-warning-one", []string{"Review\n\n   # Warning: 1 CVE fixed by updates\n   # Install updates.\n   # Select option: 5) Auto Updates\n\n----"}, nil},
		{"menu-warning-reboot", []string{"Review\n\n   # Warning: 338 CVEs fixed by a reboot\n   # Reboot.\n   # Select option: 5) Auto Updates\n\n----"}, nil},
		{"menu-warning-both", []string{"Review\n\n   # Warning: 350 CVEs fixed by updates and a reboot\n   # Install updates, then reboot.\n   # Select option: 5) Auto Updates\n\n----"}, nil},
		{"menu-all", []string{"# Select option: 2) SSH\n\n" + warn + "\n   # Warning: Alpine 3.22 support ends"}, nil},
		{"menu-zero", nil, []string{"Warning:"}},
	}
	mocks := cveMocks()
	if len(tests) != len(mocks) {
		t.Fatalf("%d mocks tested, %d mocks", len(tests), len(mocks))
	}
	c := component.NewCtx(plainOff())
	for i, tt := range tests {
		m := mocks[i]
		if m.name != tt.mock {
			t.Fatalf("mock %d: %s, want %s", i, m.name, tt.mock)
		}
		s, err := m.draw(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		out := ansi.Strip(s)
		for _, w := range tt.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: no %q in\n%s", tt.mock, w, out)
			}
		}
		for _, n := range tt.not {
			if strings.Contains(out, n) {
				t.Errorf("%s: %q in\n%s", tt.mock, n, out)
			}
		}
	}
}

// TestCVEUsage: the listing refuses a mock that is not one, and play has no
// cve screen: status 2, nothing on stdout.
func TestCVEUsage(t *testing.T) {
	for _, args := range [][]string{{"cve", "nope"}, {"play", "cve"}} {
		var out, errs bytes.Buffer
		code := run(args, func() *prompt.Reader { return noInput() }, offTerminal, &out, &errs)
		if code != exitUsage || out.Len() != 0 || errs.Len() == 0 {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out.String(), errs.String())
		}
	}
}
