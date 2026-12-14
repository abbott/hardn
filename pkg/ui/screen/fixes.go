package screen

import (
	"strconv"
	"strings"

	"github.com/abbott/hardn/pkg/ui/component"
)

// The CVE check's surfaces (design-cve.md §4, unit U1; the words approved
// by the maintainer on 2026-12-13; _internal/docs/engineering/engine/gallery-cve.md): the
// Auto Updates screen's Security Fixes row and option (Updates.Fixes), the
// Security Fixes screen it opens (SecurityFixes), and the main menu's
// warning (FixesAlert, MainMenu.Fixes). Nothing here reads a host: the
// real unit (U9) fills them from the check's cached result. Here with no
// colour and ASCII glyphs, the row with a count, the screen's first
// section and its closing line, and the warning:
//
//	  [ ] Security Fixes       12 CVEs in 3 packages
//
//	  openssl ------------------------------------------------------
//
//	   -  Installed            3.5.1-1
//	   -  Update               3.5.4-1~deb13u1
//	   -  Packages             libssl3t64, openssl
//	   -  CVEs                 CVE-2026-0001, CVE-2026-0002
//
//	  Install with apt upgrade, or turn on Auto Updates.
//
//	   # Warning: 12 CVEs fixed by updates
//	   # Install updates.
//	   # Select option: 5) Auto Updates

// The words, approved 2026-12-13; the second batch (Not checked yet,
// No package lists, packages not checked, Other IDs, the Not checked
// section and its reasons, the openssh line), approved 2026-12-14; and the
// third, after the first run on real hosts (the reboot and mixed warnings,
// the reboot-only closing line, Update not in repositories, Package lists
// expired, the singular day, fixes of other ids), approved 2026-12-14.
const (
	// FixesKey is the Auto Updates row's label.
	FixesKey      = "Security Fixes"
	fixesTitle    = "Security Fixes"
	fixesLabel    = "Security fixes"
	fixesDesc     = "List CVEs and updates"
	fixesNone     = "None waiting"
	fixesListsOld = "Package lists "
	fixesDataOld  = "CVE data "
	fixesDaysOld  = " days old"
	fixesFailed   = "Check failed"
	fixesNoData   = "No data for "
	fixesNotOn    = "Not covered on "
	fixesNoResult = "Not checked yet"
	fixesNoLists  = "No package lists"
	fixesUnread   = " not checked"
	fixesDayOld   = " day old"
	fixesExpired  = "Package lists expired"

	fixesInstalled = "Installed"
	fixesUpdate    = "Update"
	fixesPackages  = "Packages"
	fixesCVEs      = "CVEs"
	fixesOtherIDs  = "Other IDs"
	fixesReboot    = "Reboot"
	fixesHold      = "Hold"
	fixesAfter     = "Needed after the update"
	fixesNeeded    = "Needed"
	fixesHoldOn    = "On"
	fixesMore      = " more"
	fixesAnd       = " and "

	fixesInstall  = "Install with "
	fixesTurnOn   = ", or turn on Auto Updates"
	fixesOpenssh  = "Use Upgrade openssh on SSH."
	fixesRebootTo = "Reboot to use the installed kernel."

	fixesNotChecked = "Not checked"
	fixesNotFrom    = "Not from "
	fixesProFix     = "Ubuntu Pro fix"
	fixesVersion    = "Version not read"
	fixesKernel     = "Kernel not recognized"
	fixesNewer      = "Fix newer than the data"
	fixesIncomplete = "Install not finished"
	fixesNotRead    = "Not read"
	fixesNotCarried = "Update not in repositories"

	fixesWarning = " fixed by updates"
	fixesFix     = "Install updates."

	fixesWarningReboot = " fixed by a reboot"
	fixesFixReboot     = "Reboot."
	fixesWarningBoth   = " fixed by updates and a reboot"
	fixesFixBoth       = "Install updates, then reboot."
)

// FixesState is what the CVE check's last result says, as the Security
// Fixes row words it.
type FixesState uint8

// The row's states, one value each.
const (
	// FixesCount is CVEs counted: "12 CVEs in 3 packages", or "None
	// waiting" for no CVE and no package. Packages not checked beside a
	// count keep the count; the list says which.
	FixesCount FixesState = iota
	// FixesListsOld is the package lists past their age: "Package lists 9
	// days old".
	FixesListsOld
	// FixesDataOld is the CVE data past its age: "CVE data 4 days old".
	FixesDataOld
	// FixesFailed is the check failing: "Check failed".
	FixesFailed
	// FixesNoData is a release whose vendor serves no data: "No data for
	// Debian 11".
	FixesNoData
	// FixesNotCovered is a release the check does not cover: "Not covered
	// on CentOS Stream 10".
	FixesNotCovered
	// FixesNoResult is the check on and none finished yet: "Not checked
	// yet".
	FixesNoResult
	// FixesNoLists is a host that has never refreshed its package lists:
	// "No package lists".
	FixesNoLists
	// FixesUnread is nothing to fix and some packages not checked: "4
	// packages not checked" (NotChecked).
	FixesUnread
	// FixesListsExpired is the package lists past their valid-until date,
	// whatever their age: "Package lists expired".
	FixesListsExpired
	// FixesNoCVE is updates listed whose fixes name no CVE id, only ids of
	// other kinds ("XSA-238") or none: "3 fixes in 2 packages" (Fixes,
	// Packages). The main menu shows no warning for it.
	FixesNoCVE
)

// Fixes is the CVE check's result as the Auto Updates screen shows it:
// one row, and the Security fixes option while there is a list.
type Fixes struct {
	State FixesState
	// CVEs and Packages are the counts: CVEs fixed by an available
	// update, and the source packages (origins on apk) they are in.
	CVEs, Packages int
	// Fixes is FixesNoCVE's count: the fixes listed, none naming a CVE id.
	Fixes int
	// NotChecked is how many packages were not checked: FixesUnread's
	// number, and with a count, what the list's Not checked section holds.
	NotChecked int
	// Days is the age FixesListsOld and FixesDataOld name.
	Days int
	// Release is the release FixesNoData and FixesNotCovered name:
	// "Debian 11".
	Release string
}

// Listed reports whether there is a list to show: a count above zero, or
// packages not checked.
func (f Fixes) Listed() bool {
	switch f.State {
	case FixesCount:
		return f.CVEs > 0 || f.Packages > 0
	case FixesUnread:
		return f.NotChecked > 0
	case FixesNoCVE:
		return f.Fixes > 0 || f.Packages > 0
	}
	return false
}

// Row is the Auto Updates screen's row. A count, a stale age, expired
// package lists, a failed check, no package lists, packages not checked
// and fixes of other ids take the attention marker (ValueWarn); "None
// waiting", no data, not covered and not checked yet the plain bullet
// (approved 2026-12-14).
func (f Fixes) Row() component.KeyValue {
	kv := component.KeyValue{Key: FixesKey, State: component.ValueWarn}
	switch f.State {
	case FixesCount:
		if f.CVEs == 0 && f.Packages == 0 {
			kv.Value, kv.State = fixesNone, component.ValuePlain
		} else {
			kv.Value = plural(f.CVEs, "CVE", "CVEs") + " in " + plural(f.Packages, "package", "packages")
		}
	case FixesListsOld:
		kv.Value = fixesListsOld + daysOld(f.Days)
	case FixesDataOld:
		kv.Value = fixesDataOld + daysOld(f.Days)
	case FixesListsExpired:
		kv.Value = fixesExpired
	case FixesNoCVE:
		kv.Value = plural(f.Fixes, "fix", "fixes") + " in " + plural(f.Packages, "package", "packages")
	case FixesFailed:
		kv.Value = fixesFailed
	case FixesNoData:
		kv.Value, kv.State = fixesNoData+f.Release, component.ValuePlain
	case FixesNotCovered:
		kv.Value, kv.State = fixesNotOn+f.Release, component.ValuePlain
	case FixesNoResult:
		kv.Value, kv.State = fixesNoResult, component.ValuePlain
	case FixesNoLists:
		kv.Value = fixesNoLists
	case FixesUnread:
		kv.Value = plural(f.NotChecked, "package", "packages") + fixesUnread
	}
	return kv
}

// daysOld is an age: "1 day old", "9 days old".
func daysOld(n int) string {
	if n == 1 {
		return "1" + fixesDayOld
	}
	return strconv.Itoa(n) + fixesDaysOld
}

// FixesAlert is the main menu's warning, its route to Auto Updates, for
// updates CVEs an update fixes and reboot CVEs whose fix is installed and
// needs only a reboot (distinct ids, none in both): "12 CVEs fixed by
// updates", "338 CVEs fixed by a reboot", or with some of each "350 CVEs
// fixed by updates and a reboot", their sum; nil for none. MainMenu.Fixes
// draws it between Alert and Notice.
func FixesAlert(updates, reboot int) *Alert {
	updates, reboot = max(updates, 0), max(reboot, 0)
	title, fix := fixesWarning, fixesFix
	switch {
	case updates == 0 && reboot == 0:
		return nil
	case updates == 0:
		title, fix = fixesWarningReboot, fixesFixReboot
	case reboot > 0:
		title, fix = fixesWarningBoth, fixesFixBoth
	}
	return &Alert{Title: plural(updates+reboot, "CVE", "CVEs") + title, Fix: fix, Item: updatesTitle}
}

// FixesFamily is the host's package tool, which names the closing line's
// command.
type FixesFamily uint8

// The families.
const (
	FixesApt FixesFamily = iota
	FixesApk
	FixesDnf
)

// command is the family's own upgrade route.
func (f FixesFamily) command() string {
	switch f {
	case FixesApk:
		return "apk -U upgrade"
	case FixesDnf:
		return "dnf upgrade --security"
	}
	return "apt upgrade"
}

// FixReboot is what a kernel's fix needs.
type FixReboot uint8

// The reboot lines; the zero value is none.
const (
	FixNoReboot FixReboot = iota
	// FixRebootAfter is a fix in a new kernel package: "Needed after the
	// update".
	FixRebootAfter
	// FixRebootNow is the fixed kernel installed but not running:
	// "Needed".
	FixRebootNow
)

// FixGroup is one section of the Security Fixes screen: a source package
// (Alpine's origin).
type FixGroup struct {
	// Title is the section's title: the source package (on dnf, a binary
	// package whose source rpm does not name), the origin on apk.
	Title string
	// Installed and Update are the installed version and the version the
	// host's repositories would install; an empty Installed, a dnf package
	// rpm did not answer for, is left out.
	Installed, Update string
	// Packages are the installed binary packages, in order.
	Packages []string
	// CVEs are the CVE ids the update fixes, in order.
	CVEs []string
	// Other are the fixed ids that are not CVE ids ("XSA-238"), in order:
	// the Other IDs row, left out for none.
	Other  []string
	Reboot FixReboot
	// Held is a package on hold.
	Held bool
}

// fixesShown is how many CVE ids a section lists whole; past it, the
// first and how many more.
const fixesShown = 2

// cveList is ids as the CVEs and Other IDs rows show them: up to
// fixesShown joined, else "CVE-2026-0003 and 6 more".
func cveList(ids []string) string {
	if len(ids) <= fixesShown {
		return strings.Join(ids, ", ")
	}
	return ids[0] + fixesAnd + strconv.Itoa(len(ids)-1) + fixesMore
}

// section is g's section: Installed, Update, Packages, CVEs, then Other
// IDs, Reboot and Hold where they apply.
func (g FixGroup) section() Section {
	var rows []component.KeyValue
	add := func(key, value string) {
		if value != "" {
			rows = append(rows, component.KeyValue{Key: key, Value: value})
		}
	}
	add(fixesInstalled, g.Installed)
	add(fixesUpdate, g.Update)
	add(fixesPackages, strings.Join(g.Packages, ", "))
	add(fixesCVEs, cveList(g.CVEs))
	add(fixesOtherIDs, cveList(g.Other))
	switch g.Reboot {
	case FixRebootAfter:
		add(fixesReboot, fixesAfter)
	case FixRebootNow:
		add(fixesReboot, fixesNeeded)
	}
	if g.Held {
		add(fixesHold, fixesHoldOn)
	}
	return Section{Header: component.SectionHeader{Title: g.Title}, Rows: component.BulletList{Items: rows}}
}

// FixReason is why a package was not checked, as the Not checked
// section words it. The zero value is the catch-all, "Not read".
type FixReason uint8

// The reasons (approved 2026-12-14).
const (
	// FixNotRead: anything else: "Not read".
	FixNotRead FixReason = iota
	// FixNotFromVendor: not from the vendor's repositories: "Not from
	// Debian" (SecurityFixes.Vendor).
	FixNotFromVendor
	// FixProFix: the fix is in Ubuntu Pro alone: "Ubuntu Pro fix".
	FixProFix
	// FixVersionNotRead: "Version not read".
	FixVersionNotRead
	// FixKernelNotRecognized: "Kernel not recognized".
	FixKernelNotRecognized
	// FixNewerThanData: the update is newer than every fix the data
	// names: "Fix newer than the data".
	FixNewerThanData
	// FixIncomplete: on disk, not fully installed: "Install not
	// finished".
	FixIncomplete
	// FixNotCarried: the vendor has published a fix the host's
	// repositories do not offer: "Update not in repositories".
	FixNotCarried
)

// FixNotChecked is one row of the Not checked section: a package, a
// source package, a repository or the kernel, and why.
type FixNotChecked struct {
	Name   string
	Reason FixReason
}

// value is the reason as the row shows it, vendor naming the
// distribution FixNotFromVendor names.
func (r FixReason) value(vendor string) string {
	switch r {
	case FixNotFromVendor:
		return fixesNotFrom + vendor
	case FixProFix:
		return fixesProFix
	case FixVersionNotRead:
		return fixesVersion
	case FixKernelNotRecognized:
		return fixesKernel
	case FixNewerThanData:
		return fixesNewer
	case FixIncomplete:
		return fixesIncomplete
	case FixNotCarried:
		return fixesNotCarried
	}
	return fixesNotRead
}

// SecurityFixes is the Security Fixes screen, opened from Auto Updates'
// Security fixes option: a section per group, the Not checked section,
// the closing line, Return.
type SecurityFixes struct {
	Family FixesFamily
	// AutoUpdates is whether Auto Updates is on, which drops the closing
	// line's second clause.
	AutoUpdates bool
	Groups      []FixGroup
	// NotChecked are the Not checked section's rows, in order; with none
	// the section is left out.
	NotChecked []FixNotChecked
	// Vendor is the distribution "Not from" names: "Debian".
	Vendor string
}

// Foot is the closing line: "Install with apt upgrade, or turn on Auto
// Updates.", the second clause only while Auto Updates is off; where every
// section needs only a reboot, nothing to install, "Reboot to use the
// installed kernel.".
func (s SecurityFixes) Foot() string {
	if s.rebootOnly() {
		return fixesRebootTo
	}
	out := fixesInstall + s.Family.command()
	if !s.AutoUpdates {
		out += fixesTurnOn
	}
	return out + "."
}

// rebootOnly reports sections, every one of which needs only a reboot.
func (s SecurityFixes) rebootOnly() bool {
	if len(s.Groups) == 0 {
		return false
	}
	for _, g := range s.Groups {
		if g.Reboot != FixRebootNow {
			return false
		}
	}
	return true
}

// SubMenu is the Security Fixes screen. On Alpine, the openssh origin's
// section is followed by its route, "Use Upgrade openssh on SSH.".
func (s SecurityFixes) SubMenu() SubMenu {
	var sections []Section
	for _, g := range s.Groups {
		sec := g.section()
		if s.Family == FixesApk && g.Title == "openssh" {
			sec.Foot = fixesOpenssh
		}
		sections = append(sections, sec)
	}
	if len(s.NotChecked) > 0 {
		rows := make([]component.KeyValue, 0, len(s.NotChecked))
		for _, n := range s.NotChecked {
			rows = append(rows, component.KeyValue{Key: n.Name, Value: n.Reason.value(s.Vendor)})
		}
		sections = append(sections, Section{Header: component.SectionHeader{Title: fixesNotChecked}, Rows: component.BulletList{Items: rows}})
	}
	return SubMenu{
		Title:    trail(updatesTitle, fixesTitle),
		Sections: sections,
		Foot:     s.Foot(),
		Menu:     component.Menu{Exit: returnItem()},
		Prompt:   menuPrompt,
	}
}

// fixesItem is Auto Updates' Security fixes option, with key.
func fixesItem(key string) component.MenuItem {
	return component.MenuItem{Key: key, Label: fixesLabel, Description: fixesDesc}
}
