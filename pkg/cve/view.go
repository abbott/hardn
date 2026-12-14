package cve

import (
	"time"

	"github.com/abbott/hardn/pkg/host/detect"
)

// The ages past which View shows a Result's age rather than its count
// (design-cve.md §4, "Age, so stale never reads as clean"): Debian's
// security Release is valid 7 days.
const (
	ListsMaxAge = 7 * 24 * time.Hour
	DataMaxAge  = 3 * 24 * time.Hour
)

// Shown is what a screen shows for the CVE check.
type Shown uint8

// The displays, in View's precedence.
const (
	// ShowOff: checkCVEs is off. Nothing is shown.
	ShowOff Shown = iota
	// ShowNotCovered: the release is not covered (Display.Release).
	ShowNotCovered
	// ShowNoData: no data for the release (Display.Release).
	ShowNoData
	// ShowFailed: the check failed (Display.Fail).
	ShowFailed
	// ShowNoLists: the host has no package lists.
	ShowNoLists
	// ShowNoResult: the check is on, and none has finished yet.
	ShowNoResult
	// ShowListsExpired: the package lists are past their Valid-Until,
	// whatever their age.
	ShowListsExpired
	// ShowListsOld: the package lists are older than ListsMaxAge
	// (Display.Days).
	ShowListsOld
	// ShowDataOld: the data is older than DataMaxAge (Display.Days).
	ShowDataOld
	// ShowCount: updates fix CVEs, or fixes of ids that are not CVE ids
	// (Display.CVEs, UpdateCVEs, RebootCVEs, Fixes, Groups, NotChecked).
	ShowCount
	// ShowNone: nothing to fix, and everything was checked: the one
	// display that may say none are waiting.
	ShowNone
	// ShowSomeNotChecked: nothing listed, and some things were not checked
	// (Display.NotChecked).
	ShowSomeNotChecked
)

// Display is View's decision: typed values only, no words.
type Display struct {
	Show Shown
	// Release is the host's release, for ShowNotCovered and ShowNoData.
	Release Release
	// Fail is why, for ShowFailed.
	Fail Fail
	// Days is the age in whole days, for ShowListsOld and ShowDataOld.
	Days int
	// CVEs is the number of distinct CVE ids listed and Groups the number
	// of distinct group titles, source packages or origins (ShowCount,
	// titles); NotChecked the number of distinct names not
	// checked (ShowCount, ShowSomeNotChecked).
	CVEs, Groups, NotChecked int
	// UpdateCVEs and RebootCVEs split CVEs by what fixes them (ShowCount,
	// splitCVEs): RebootCVEs are the CVE ids only groups of RebootNeeded
	// list, whose fix is installed and needs only a reboot; UpdateCVEs the
	// rest, which need an update (a CVE in both kinds is one of these).
	UpdateCVEs, RebootCVEs int
	// Fixes is the number of groups that list no CVE id: only ids of other
	// kinds, or none (ShowCount).
	Fixes int
}

// View is what a screen shows for r, the saved Result (nil for none), on
// the host whose facts detect established now, at now, with checkCVEs on
// or off. A Result of another release than the host's (Release, as Run
// records it), or of another family where it names one, is no result: one
// saved before a release upgrade never reads as the host's. Its
// precedence: off; not covered; no data; failed; no package lists; no
// result yet; package lists past their Valid-Until; package lists past
// ListsMaxAge; data past DataMaxAge; a count above zero; nothing listed and nothing not
// checked; nothing listed and some not checked. An age is shown before the
// count, so stale data never reads as a count, or as none. It is pure.
func View(r *Result, facts detect.Facts, now time.Time, on bool) Display {
	switch {
	case !on:
		return Display{Show: ShowOff}
	case r == nil, r.Release != releaseOf(facts), r.Family != "" && r.Family != familyOf(facts.Platform.Distro):
		return Display{Show: ShowNoResult}
	}
	switch r.State {
	case NotCovered:
		return Display{Show: ShowNotCovered, Release: r.Release}
	case NoData:
		return Display{Show: ShowNoData, Release: r.Release}
	case Failed:
		return Display{Show: ShowFailed, Fail: r.Fail}
	case NoLists:
		return Display{Show: ShowNoLists}
	case Listed:
	default:
		return Display{Show: ShowNoResult}
	}
	if !r.ValidUntil.IsZero() && now.After(r.ValidUntil) {
		return Display{Show: ShowListsExpired}
	}
	if age := now.Sub(r.ListsRefreshed); !r.ListsRefreshed.IsZero() && age > ListsMaxAge {
		return Display{Show: ShowListsOld, Days: days(now, r.ListsRefreshed)}
	}
	if age := now.Sub(r.DataGenerated); !r.DataGenerated.IsZero() && age > DataMaxAge {
		return Display{Show: ShowDataOld, Days: days(now, r.DataGenerated)}
	}
	n := r.NotCheckedNames()
	switch cves := r.CVEs(); {
	case cves > 0 || len(r.Groups) > 0:
		update, reboot := splitCVEs(r.Groups)
		return Display{Show: ShowCount, CVEs: cves, Groups: titles(r.Groups), NotChecked: n,
			UpdateCVEs: update, RebootCVEs: reboot, Fixes: noCVE(r.Groups)}
	case n == 0:
		return Display{Show: ShowNone}
	}
	return Display{Show: ShowSomeNotChecked, NotChecked: n}
}

// titles is the number of distinct titles of gs: the packages counted. A
// source package with one group for its update and one for its kernel's
// reboot (one title, two Reboot values) is one package.
func titles(gs []Group) int {
	seen := map[string]bool{}
	for _, g := range gs {
		seen[g.Title] = true
	}
	return len(seen)
}

// splitCVEs is the distinct CVE ids of gs that need an update, in a group
// of RebootNone or RebootAfterUpdate, and those that need only a reboot,
// listed by RebootNeeded groups alone. Together they are Result.CVEs.
func splitCVEs(gs []Group) (update, reboot int) {
	needs := map[string]bool{} // true: an update
	for _, g := range gs {
		for _, c := range g.CVEs {
			needs[c] = needs[c] || g.Reboot != RebootNeeded
		}
	}
	for _, u := range needs {
		if u {
			update++
		} else {
			reboot++
		}
	}
	return update, reboot
}

// noCVE is the number of groups of gs that list no CVE id.
func noCVE(gs []Group) int {
	n := 0
	for _, g := range gs {
		if len(g.CVEs) == 0 {
			n++
		}
	}
	return n
}

// days is the whole days from then to now; 0 for a time not set or ahead
// of now.
func days(now, then time.Time) int {
	if then.IsZero() || !now.After(then) {
		return 0
	}
	return int(now.Sub(then) / (24 * time.Hour))
}
