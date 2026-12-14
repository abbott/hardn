// Package cvefixes maps the CVE check's saved result
// (design-cve.md §4, unit U9; _internal/docs/engineering/engine/gallery-cve.md)
// to what pkg/ui draws: the Auto Updates screen's Security Fixes row and
// the Security Fixes screen (pkg/screens/updates), and the main menu's
// warning (pkg/screens/mainmenu). The words are pkg/ui/screen's
// (fixes.go): every Show value maps to one row state and every Reason to
// one reason.
//
// It is the one screens package that links pkg/cve: the Auto Updates
// screen and the main menu get its readers from cmd/hardn as functions of
// pkg/ui/screen's types, so that they, and the gallery that plays them,
// never link the check's fetch (internal/tools/uigallery's
// TestPlayTouchesNothing). It reads only through the load function it is
// given, and never runs the check.
package cvefixes

import (
	"context"
	"strings"
	"time"

	"github.com/abbott/hardn/pkg/cve"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/ui/screen"
)

// Load reads the saved result: cve.Load on the host and cache cmd/hardn
// gives; false for none.
type Load func(ctx context.Context) (cve.Result, bool)

// view is what load reads, as cve.View decides it on facts at now, with
// checkCVEs on; and the result read, nil for none.
func view(ctx context.Context, load Load, facts detect.Facts, now time.Time) (cve.Display, *cve.Result) {
	var saved *cve.Result
	if r, ok := load(ctx); ok {
		saved = &r
	}
	return cve.View(saved, facts, now, true), saved
}

// Updates is the Auto Updates screen's reader (updates.Options.Fixes) over
// load: on each draw, the Security Fixes row, and with a list the Security
// Fixes screen, autoUpdates picking its closing line; nil where load is
// nil, checkCVEs off.
func Updates(load Load) func(ctx context.Context, facts detect.Facts, now time.Time, autoUpdates bool) (*screen.Fixes, *screen.SecurityFixes) {
	if load == nil {
		return nil
	}
	return func(ctx context.Context, facts detect.Facts, now time.Time, autoUpdates bool) (*screen.Fixes, *screen.SecurityFixes) {
		d, saved := view(ctx, load, facts, now)
		f := FixesOf(d)
		if f == nil || !f.Listed() || saved == nil {
			return f, nil
		}
		s := SecurityFixesOf(*saved, autoUpdates)
		return f, &s
	}
}

// Alert is the main menu's reader (mainmenu.StatusOptions.Fixes) over
// load: on each pass, the warning for a count above zero (AlertOf); nil
// where load is nil, checkCVEs off.
func Alert(load Load) func(ctx context.Context, facts detect.Facts, now time.Time) *screen.Alert {
	if load == nil {
		return nil
	}
	return func(ctx context.Context, facts detect.Facts, now time.Time) *screen.Alert {
		d, _ := view(ctx, load, facts, now)
		return AlertOf(d)
	}
}

// FixesOf is d as the Auto Updates screen's Security Fixes row; nil for
// ShowOff, checkCVEs off: no row, no option.
func FixesOf(d cve.Display) *screen.Fixes {
	f := &screen.Fixes{}
	switch d.Show {
	case cve.ShowOff:
		return nil
	case cve.ShowNotCovered:
		f.State, f.Release = screen.FixesNotCovered, releaseName(d.Release)
	case cve.ShowNoData:
		f.State, f.Release = screen.FixesNoData, releaseName(d.Release)
	case cve.ShowFailed:
		f.State = screen.FixesFailed
	case cve.ShowNoLists:
		f.State = screen.FixesNoLists
	case cve.ShowNoResult:
		f.State = screen.FixesNoResult
	case cve.ShowListsExpired:
		f.State = screen.FixesListsExpired
	case cve.ShowListsOld:
		f.State, f.Days = screen.FixesListsOld, d.Days
	case cve.ShowDataOld:
		f.State, f.Days = screen.FixesDataOld, d.Days
	case cve.ShowCount:
		f.CVEs, f.Packages, f.NotChecked = d.CVEs, d.Groups, d.NotChecked
		if d.CVEs == 0 {
			// Fixes of other ids alone: "1 fix in 1 package".
			f.State, f.Fixes = screen.FixesNoCVE, d.Fixes
		}
	case cve.ShowNone:
		// FixesCount at zero: "None waiting".
	case cve.ShowSomeNotChecked:
		f.State, f.NotChecked = screen.FixesUnread, d.NotChecked
	default:
		f.State = screen.FixesNoResult
	}
	return f
}

// AlertOf is the main menu's warning for d: CVEs counted above zero, in
// the form what they need takes (screen.FixesAlert: updates, a reboot, or
// both), nil otherwise.
func AlertOf(d cve.Display) *screen.Alert {
	if d.Show != cve.ShowCount {
		return nil
	}
	return screen.FixesAlert(d.UpdateCVEs, d.RebootCVEs)
}

// releaseName is the release as the row names it: "Debian 11"; the
// os-release name where hardn names none; else detect's id.
func releaseName(r cve.Release) string {
	switch {
	case r.Name != "":
		return strings.TrimSpace(r.Name + " " + r.Version)
	case r.Pretty != "":
		return r.Pretty
	}
	return strings.TrimSpace(r.Distro + " " + r.Version)
}

// familyOf is the closing line's family: dnf's, apk's, else apt's.
func familyOf(f cve.Family) screen.FixesFamily {
	switch f {
	case cve.FamilyAlpine:
		return screen.FixesApk
	case cve.FamilyDNF:
		return screen.FixesDnf
	}
	return screen.FixesApt
}

// vendorOf is the distribution "Not from" names: the family's vendor,
// else the release's name.
func vendorOf(r cve.Result) string {
	switch r.Family {
	case cve.FamilyDebian:
		return "Debian"
	case cve.FamilyUbuntu:
		return "Ubuntu"
	case cve.FamilyAlpine:
		return "Alpine"
	}
	return r.Release.Name
}

// reasons maps each Reason to its row's reason; any other is Not read.
var reasons = map[cve.Reason]screen.FixReason{
	cve.NotFromVendor:       screen.FixNotFromVendor,
	cve.ProFix:              screen.FixProFix,
	cve.VersionNotRead:      screen.FixVersionNotRead,
	cve.KernelNotRecognised: screen.FixKernelNotRecognized,
	cve.NotInData:           screen.FixNewerThanData,
	cve.NotCarried:          screen.FixNotCarried,
	cve.Incomplete:          screen.FixIncomplete,
	cve.Other:               screen.FixNotRead,
}

// rebootOf maps a group's reboot.
func rebootOf(r cve.Reboot) screen.FixReboot {
	switch r {
	case cve.RebootAfterUpdate:
		return screen.FixRebootAfter
	case cve.RebootNeeded:
		return screen.FixRebootNow
	}
	return screen.FixNoReboot
}

// SecurityFixesOf is r as the Security Fixes screen draws it, autoUpdates
// whether Auto Updates is on: its groups in r's order, then what was not
// checked, one row per name and reason in r's order (a name with several
// CVEs not established, all for one reason, is one row).
func SecurityFixesOf(r cve.Result, autoUpdates bool) screen.SecurityFixes {
	s := screen.SecurityFixes{Family: familyOf(r.Family), AutoUpdates: autoUpdates, Vendor: vendorOf(r)}
	for _, g := range r.Groups {
		s.Groups = append(s.Groups, screen.FixGroup{Title: g.Title, Installed: g.Installed, Update: g.Update,
			Packages: g.Packages, CVEs: g.CVEs, Other: g.Other, Reboot: rebootOf(g.Reboot), Held: g.Held})
	}
	seen := map[screen.FixNotChecked]bool{}
	for _, n := range r.NotChecked {
		row := screen.FixNotChecked{Name: n.Name, Reason: reasons[n.Reason]}
		if !seen[row] {
			seen[row] = true
			s.NotChecked = append(s.NotChecked, row)
		}
	}
	return s
}
