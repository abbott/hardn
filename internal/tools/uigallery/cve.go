package main

import (
	"context"
	"fmt"

	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/screen"
)

// The CVE check's mocks (design-cve.md §4, unit U1;
// _internal/docs/engineering/engine/gallery-cve.md): "uigallery cve" lists them. Each
// is drawn through the real view-models, mock data only: the Auto Updates
// screen with its Security Fixes row in each state (screen.Fixes), the
// Security Fixes screen (screen.SecurityFixes) on apt, apk and dnf, and the
// main menu's warning (screen.FixesAlert). The words and markers are the
// maintainer's (2026-12-13, the second and third batches 2026-12-14).

// cvePrefix names the listing and its goldens.
const cvePrefix = "cve"

// cveLabel is the source label every mock's note opens with.
const cveLabel = "Proposed: no Figma frame."

// cveMarker is the notes' line on the row's marker (approved 2026-12-14).
const cveMarker = " The marker: [ ] for a count, an age, expired package lists, a failed check, no package lists, packages not checked and fixes of other ids; the plain bullet otherwise."

// cveIDs are n CVE ids from CVE-2026-<from>.
func cveIDs(from, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("CVE-2026-%04d", from+i)
	}
	return out
}

// cveUpdates is the Debian 13 screen of updatesrow.go (on by hardn, so
// Disable updates is 1) with the check's result f; nil is checkCVEs off.
func cveUpdates(f *screen.Fixes) func() screen.Updates {
	return func() screen.Updates {
		u := urDebian(urPoint)
		u.Fixes = f
		return u
	}
}

// cveSystem is Ubuntu 26.04 on by the package: no item of its own, so
// Security fixes is 1.
func cveSystem(f *screen.Fixes) func() screen.Updates {
	return func() screen.Updates {
		u := urUbuntu(urSecurity)
		u.Fixes = f
		return u
	}
}

// cveStream is a dnf host's screen, as rocky10, with f: CentOS Stream 10.
func cveStream(f *screen.Fixes) func() screen.Updates {
	return func() screen.Updates {
		u := urRocky()
		u.Fixes = f
		return u
	}
}

// cveAptGroups are Debian 13's sections: openssl, a kernel whose fix is a
// new kernel package, with a long list, and a held package.
func cveAptGroups() []screen.FixGroup {
	return []screen.FixGroup{
		{Title: "openssl", Installed: "3.5.1-1", Update: "3.5.4-1~deb13u1", Packages: []string{"libssl3t64", "openssl"}, CVEs: cveIDs(1, 2)},
		{Title: "linux", Installed: "6.12.41-1", Update: "6.12.57-1", Packages: []string{"linux-image-amd64"}, CVEs: cveIDs(3, 7), Reboot: screen.FixRebootAfter},
		{Title: "libxml2", Installed: "2.12.7+dfsg-3", Update: "2.12.7+dfsg-3+deb13u1", Packages: []string{"libxml2"}, CVEs: cveIDs(10, 3), Held: true},
	}
}

// cveNotChecked is a Not checked section with each reason once, as
// Debian's: Debian names the vendor.
func cveNotChecked() []screen.FixNotChecked {
	return []screen.FixNotChecked{
		{Name: "zoom", Reason: screen.FixNotFromVendor},
		{Name: "libfoo1", Reason: screen.FixVersionNotRead},
		{Name: "kernel", Reason: screen.FixKernelNotRecognized},
		{Name: "curl", Reason: screen.FixNewerThanData},
		{Name: "libbar2", Reason: screen.FixIncomplete},
		{Name: "python3.13", Reason: screen.FixNotRead},
	}
}

// cveMenu is the main menu of the fixture's host with hardn's own items
// (the fixture leaves out 5, Auto Updates, which the warning routes to)
// and the warning for updates CVEs fixed by updates and reboot fixed by a
// reboot.
func cveMenu(updates, reboot int) screen.MainMenu {
	vm := mainFixture()
	vm.Context = component.ContextBar{Name: "Debian", Version: "13", Codename: "Trixie"}
	vm.Menu.Items = mainItems(screen.MainMenuItems(false, false, ""))
	vm.Fixes = screen.FixesAlert(updates, reboot)
	return vm
}

// cveKernelNow is Debian 13's kernel whose fixed version is installed and
// not running.
func cveKernelNow() screen.FixGroup {
	return screen.FixGroup{Title: "linux", Installed: "6.12.41-1", Update: "6.12.57-1", Packages: []string{"linux-image-amd64"}, CVEs: cveIDs(3, 2), Reboot: screen.FixRebootNow}
}

// cveAllThree is eol's with-cve mock (Alpine 3.22, the sshd CVE alert and
// the end-of-support notice) with hardn's own items and the warning.
func cveAllThree() screen.MainMenu {
	for _, m := range eolMocks() {
		if m.name == "with-cve" {
			vm := m.view()
			vm.Menu.Items = mainItems(screen.MainMenuItems(false, false, ""))
			vm.Fixes = screen.FixesAlert(12, 0)
			return vm
		}
	}
	panic("eol has no with-cve mock")
}

// cveMocks are the listing's mocks, in order.
func cveMocks() []listMock {
	const (
		deb = hostFQDN + " runs Debian 13, Auto Updates on: Disable updates is 1."
		on  = " checkCVEs is on."
	)
	updates := func(name, note string, u func() screen.Updates) listMock {
		return listMock{name: name, note: note, draw: func(_ context.Context, c component.Ctx) (string, error) {
			return u().SubMenu().Render(c), nil
		}}
	}
	fixes := func(name, note string, s screen.SecurityFixes) listMock {
		return listMock{name: name, note: note, draw: func(_ context.Context, c component.Ctx) (string, error) {
			return s.SubMenu().Render(c), nil
		}}
	}
	menu := func(name, note string, vm func() screen.MainMenu) listMock {
		return listMock{name: name, note: note, draw: func(_ context.Context, c component.Ctx) (string, error) {
			return vm().Render(c), nil
		}}
	}
	return []listMock{
		updates("updates-count", deb+on+" 12 CVEs have a fix in the host's repositories: the row, at the end of the section, and the option, 2."+cveMarker,
			cveUpdates(&screen.Fixes{CVEs: 12, Packages: 3})),
		updates("updates-one", deb+on+" One CVE: the singular forms; the option, 2.",
			cveUpdates(&screen.Fixes{CVEs: 1, Packages: 1})),
		updates("updates-none", deb+on+" Nothing waiting: the row, no option.",
			cveUpdates(&screen.Fixes{})),
		updates("updates-lists-old", deb+on+" apt's package lists are past 7 days old: the row says so, no option.",
			cveUpdates(&screen.Fixes{State: screen.FixesListsOld, Days: 9})),
		updates("updates-data-old", deb+on+" The CVE data is past 3 days old: the row says so, no option.",
			cveUpdates(&screen.Fixes{State: screen.FixesDataOld, Days: 4})),
		updates("updates-failed", deb+on+" The last check failed: the row says so, no option.",
			cveUpdates(&screen.Fixes{State: screen.FixesFailed})),
		updates("updates-no-data", hostFQDN+" runs Debian 11, whose vendor serves no CVE data."+on+" No option.",
			cveUpdates(&screen.Fixes{State: screen.FixesNoData, Release: "Debian 11"})),
		updates("updates-not-covered", hostFQDN+" runs CentOS Stream 10, which the check does not cover."+on+" No option.",
			cveStream(&screen.Fixes{State: screen.FixesNotCovered, Release: "CentOS Stream 10"})),
		updates("updates-system", hostFQDN+" runs Ubuntu 26.04, Auto Updates on by the package: the screen has no other option, so Security fixes is 1.",
			cveSystem(&screen.Fixes{CVEs: 4, Packages: 2})),
		updates("updates-off", deb+" checkCVEs is off: no row, no option; the screen as today.",
			cveUpdates(nil)),
		updates("updates-no-result", deb+on+" No check has finished yet: the row says so, no option.",
			cveUpdates(&screen.Fixes{State: screen.FixesNoResult})),
		updates("updates-no-lists", deb+on+" The host has never refreshed its package lists: the row says so, no option.",
			cveUpdates(&screen.Fixes{State: screen.FixesNoLists})),
		updates("updates-not-checked", deb+on+" Nothing to fix, 4 packages not checked: the row, and the option, 2, to the list's Not checked section.",
			cveUpdates(&screen.Fixes{State: screen.FixesUnread, NotChecked: 4})),
		updates("updates-not-checked-one", deb+on+" As updates-not-checked with 1 package: the singular form.",
			cveUpdates(&screen.Fixes{State: screen.FixesUnread, NotChecked: 1})),
		updates("updates-count-not-checked", deb+on+" Fixes and some packages not checked: the row keeps the count form; the list says which.",
			cveUpdates(&screen.Fixes{CVEs: 12, Packages: 3, NotChecked: 4})),
		updates("updates-lists-expired", deb+on+" apt's package lists are past their valid-until date: the row says so whatever their age, no option.",
			cveUpdates(&screen.Fixes{State: screen.FixesListsExpired})),
		updates("updates-one-day", deb+on+" As updates-data-old at 1 day: the singular form, as for package lists.",
			cveUpdates(&screen.Fixes{State: screen.FixesDataOld, Days: 1})),
		updates("updates-fixes", deb+on+" Updates whose fixes name no CVE id, only ids such as XSA-: the row counts fixes; the option, 2. The main menu shows no warning.",
			cveUpdates(&screen.Fixes{State: screen.FixesNoCVE, Fixes: 3, Packages: 2})),
		fixes("fixes-apt", "Security fixes on "+hostFQDN+", Debian 13, Auto Updates off: a section per source package; a kernel whose fix is a new kernel package, its long list cut; a held package. The closing line's second clause shows while Auto Updates is off.",
			screen.SecurityFixes{Family: screen.FixesApt, Groups: cveAptGroups()}),
		fixes("fixes-apt-reboot", "Debian 13, Auto Updates on: an update, and the fixed kernel installed but not running. The closing line has no second clause.",
			screen.SecurityFixes{Family: screen.FixesApt, AutoUpdates: true, Groups: []screen.FixGroup{cveAptGroups()[0], cveKernelNow()}}),
		fixes("fixes-reboot-only", "Debian 13, Auto Updates off: only the fixed kernel, installed but not running; nothing to install, so the closing line says to reboot.",
			screen.SecurityFixes{Family: screen.FixesApt, Groups: []screen.FixGroup{cveKernelNow()}}),
		fixes("fixes-apk", "Alpine 3.23, Auto Updates on: a section per origin package, apk's route.",
			screen.SecurityFixes{Family: screen.FixesApk, AutoUpdates: true, Groups: []screen.FixGroup{
				{Title: "openssl", Installed: "3.5.1-r0", Update: "3.5.4-r0", Packages: []string{"libcrypto3", "libssl3", "openssl"}, CVEs: cveIDs(1, 2)},
				{Title: "busybox", Installed: "1.37.0-r19", Update: "1.37.0-r20", Packages: []string{"busybox", "busybox-binsh", "ssl_client"}, CVEs: cveIDs(11, 1)},
			}}),
		fixes("fixes-apk-openssh", "Alpine 3.23, Auto Updates on: the openssh origin's section is followed by its route to SSH; ids that are not CVEs on their own row.",
			screen.SecurityFixes{Family: screen.FixesApk, AutoUpdates: true, Groups: []screen.FixGroup{
				{Title: "openssh", Installed: "10.0_p1-r9", Update: "10.0_p1-r10", Packages: []string{"openssh", "openssh-server"}, CVEs: cveIDs(21, 1)},
				{Title: "xen", Installed: "4.20.1-r0", Update: "4.20.1-r2", Packages: []string{"xen-libs"}, CVEs: cveIDs(31, 1), Other: []string{"XSA-238", "XSA-239", "XSA-240"}},
			}}),
		fixes("fixes-not-checked", "Debian 13, Auto Updates off: one fix, then the Not checked section, a row per package and why.",
			screen.SecurityFixes{Family: screen.FixesApt, Vendor: "Debian", Groups: cveAptGroups()[:1], NotChecked: cveNotChecked()}),
		fixes("fixes-not-checked-only", "Ubuntu 26.04, Auto Updates on: nothing to fix, the Not checked section alone; Ubuntu Pro's fix.",
			screen.SecurityFixes{Family: screen.FixesApt, AutoUpdates: true, Vendor: "Ubuntu", NotChecked: []screen.FixNotChecked{
				{Name: "libssh-4", Reason: screen.FixProFix}, {Name: "zoom", Reason: screen.FixNotFromVendor},
			}}),
		fixes("fixes-not-carried", "Ubuntu 26.04, Auto Updates on: the vendor has published a fix the host's repositories do not offer.",
			screen.SecurityFixes{Family: screen.FixesApt, AutoUpdates: true, Vendor: "Ubuntu", NotChecked: []screen.FixNotChecked{
				{Name: "lxc", Reason: screen.FixNotCarried},
			}}),
		fixes("fixes-dnf", "Rocky Linux 10, Auto Updates off: a section per source package, with its installed version, as on apt.",
			screen.SecurityFixes{Family: screen.FixesDnf, Groups: []screen.FixGroup{
				{Title: "openssl", Installed: "1:3.2.2-16.el10_0.2", Update: "1:3.2.2-16.el10_0.4", Packages: []string{"openssl", "openssl-libs"}, CVEs: cveIDs(1, 2)},
			}}),
		menu("menu-warning", "The main menu with checkCVEs on and 12 CVEs fixed by updates: the warning, routed to Auto Updates. No row, no risk change.",
			func() screen.MainMenu { return cveMenu(12, 0) }),
		menu("menu-warning-one", "As menu-warning with 1 CVE: the singular form.",
			func() screen.MainMenu { return cveMenu(1, 0) }),
		menu("menu-warning-reboot", "As menu-warning with 338 CVEs whose fix is installed and needs only a reboot.",
			func() screen.MainMenu { return cveMenu(0, 338) }),
		menu("menu-warning-both", "As menu-warning with 12 CVEs fixed by updates and 338 by a reboot: one count, both steps.",
			func() screen.MainMenu { return cveMenu(12, 338) }),
		menu("menu-all", "Alpine 3.22 with all three: the sshd CVE warning, then this one, then end of support.",
			cveAllThree),
		menu("menu-zero", "checkCVEs on and no CVE waiting: no warning; the main menu as today.",
			func() screen.MainMenu { return cveMenu(0, 0) }),
	}
}

// cveUsage is the listing's usage line.
const cveUsage = "usage: go run ./internal/tools/uigallery cve [flags] [mock | all]..."

// cveListing is the CVE check's listing.
var cveListing = listing{prefix: cvePrefix, usage: cveUsage, label: cveLabel, mocks: cveMocks}
