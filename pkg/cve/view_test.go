package cve

import (
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/host/detect"
)

// TestView is View's precedence, a row each, and the ages' boundaries; a
// Result of another release or family than the host's is no result.
func TestView(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	pve := detect.Facts{Platform: detect.Platform{Distro: detect.DistroProxmox, Version: "9"}}
	rel := releaseOf(pve)
	deb13 := debianFacts()
	deb12 := deb13
	deb12.Platform.Version = "12"
	fresh := func(r Result) *Result {
		r.State, r.Family, r.Format, r.Checked = Listed, FamilyDebian, Format, now
		if r.ListsRefreshed.IsZero() {
			r.ListsRefreshed = now.Add(-time.Hour)
		}
		if r.DataGenerated.IsZero() {
			r.DataGenerated = now.Add(-time.Hour)
		}
		return &r
	}
	group := Group{Title: "openssh", Update: "1:10.0p1-7+deb13u4", Packages: []string{"openssh-server"}, CVEs: []string{"CVE-2026-3497", "CVE-2025-61984"}, Reboot: RebootNone}
	other := Group{Title: "mistral", Update: "20.0.0-2+deb13u1", Packages: []string{"mistral"}, Other: []string{"TEMP-1138849-FDBA9E"}, Reboot: RebootNone}
	notChecked := []NotChecked{{Name: "nginx", Reason: NotFromVendor}, {Name: "linux-image-x", Reason: Other, CVE: "CVE-2026-1"}, {Name: "linux-image-x", Reason: Other, CVE: "CVE-2026-2"}}
	day := 24 * time.Hour
	// The host of each row is deb13, but these.
	rocky := detect.Facts{Platform: detect.Platform{Distro: detect.DistroRocky, Version: "9"}}
	hosts := map[string]detect.Facts{"not covered": pve, "no data": pve, "dnf: no data time": rocky}
	for _, tc := range []struct {
		name string
		r    *Result
		on   bool
		want Display
	}{
		{"off, a result", fresh(Result{Groups: []Group{group}}), false, Display{Show: ShowOff}},
		{"off, none", nil, false, Display{Show: ShowOff}},
		{"not covered", &Result{State: NotCovered, Release: rel}, true, Display{Show: ShowNotCovered, Release: rel}},
		{"no data", &Result{State: NoData, Release: rel}, true, Display{Show: ShowNoData, Release: rel}},
		{"no data, no family, the host's release", &Result{State: NoData}, true, Display{Show: ShowNoData, Release: releaseOf(deb13)}},
		{"a count from before a release upgrade", fresh(Result{Release: releaseOf(deb12), Groups: []Group{group}}), true, Display{Show: ShowNoResult}},
		{"none waiting from before a release upgrade", fresh(Result{Release: releaseOf(deb12)}), true, Display{Show: ShowNoResult}},
		{"failed, another release", &Result{State: Failed, Fail: FailFetch, Release: releaseOf(deb12)}, true, Display{Show: ShowNoResult}},
		{"not covered, another distribution", &Result{State: NotCovered, Release: rel}, true, Display{Show: ShowNoResult}},
		{"another family, the host's release", func() *Result { r := fresh(Result{}); r.Family = FamilyAlpine; return r }(), true, Display{Show: ShowNoResult}},
		{"failed", &Result{State: Failed, Fail: FailFetch}, true, Display{Show: ShowFailed, Fail: FailFetch}},
		{"no package lists", &Result{State: NoLists}, true, Display{Show: ShowNoLists}},
		{"no result yet", nil, true, Display{Show: ShowNoResult}},
		{"a state not known", &Result{State: "later"}, true, Display{Show: ShowNoResult}},
		{"lists 9 days old, before data and count", fresh(Result{ListsRefreshed: now.Add(-9 * day), DataGenerated: now.Add(-5 * day), Groups: []Group{group}}), true,
			Display{Show: ShowListsOld, Days: 9}},
		{"lists exactly 7 days old", fresh(Result{ListsRefreshed: now.Add(-7 * day)}), true, Display{Show: ShowNone}},
		{"lists 7 days and a second old", fresh(Result{ListsRefreshed: now.Add(-7*day - time.Second)}), true, Display{Show: ShowListsOld, Days: 7}},
		{"lists past Valid-Until, 2 days old", fresh(Result{ListsRefreshed: now.Add(-2 * day), ValidUntil: now.Add(-time.Minute)}), true,
			Display{Show: ShowListsExpired}},
		{"lists past Valid-Until and 9 days old: expiry first", fresh(Result{ListsRefreshed: now.Add(-9 * day), ValidUntil: now.Add(-time.Minute), Groups: []Group{group}}), true,
			Display{Show: ShowListsExpired}},
		{"lists at Valid-Until", fresh(Result{ValidUntil: now}), true, Display{Show: ShowNone}},
		{"data 4 days old, before the count", fresh(Result{DataGenerated: now.Add(-4 * day), Groups: []Group{group}}), true, Display{Show: ShowDataOld, Days: 4}},
		{"data exactly 3 days old", fresh(Result{DataGenerated: now.Add(-3 * day)}), true, Display{Show: ShowNone}},
		{"data 3 days and a second old", fresh(Result{DataGenerated: now.Add(-3*day - time.Second)}), true, Display{Show: ShowDataOld, Days: 3}},
		{"a count", fresh(Result{Groups: []Group{group, other}, NotChecked: notChecked}), true, Display{Show: ShowCount, CVEs: 2, Groups: 2, NotChecked: 2, UpdateCVEs: 2, Fixes: 1}},
		{"a group of other ids only", fresh(Result{Groups: []Group{other}}), true, Display{Show: ShowCount, Groups: 1, Fixes: 1}},
		{"none waiting", fresh(Result{}), true, Display{Show: ShowNone}},
		{"none listed, some not checked", fresh(Result{NotChecked: notChecked}), true, Display{Show: ShowSomeNotChecked, NotChecked: 2}},
		{"apk with local repositories only: no lists' time", func() *Result {
			r := fresh(Result{})
			r.ListsRefreshed = time.Time{}
			return r
		}(), true, Display{Show: ShowNone}},
		{"dnf: no data time", func() *Result {
			r := fresh(Result{})
			r.Family, r.DataGenerated = FamilyDNF, time.Time{}
			return r
		}(), true, Display{Show: ShowNone}},
	} {
		host, ok := hosts[tc.name]
		if !ok {
			host = deb13
		}
		if tc.r != nil && tc.r.Release == (Release{}) {
			tc.r.Release = releaseOf(host)
		}
		if got := View(tc.r, host, now, tc.on); got != tc.want {
			t.Errorf("%s: %+v\nwant %+v", tc.name, got, tc.want)
		}
	}
}

// TestViewSplit: a count's CVEs split by what fixes them, each distinct id
// once; a CVE a reboot-only group and an update both list needs the update.
// Groups with no CVE id are Fixes.
func TestViewSplit(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	g := func(title string, reboot Reboot, ids ...string) Group {
		return Group{Title: title, Update: "2", Packages: []string{title}, CVEs: ids, Reboot: reboot}
	}
	for _, tc := range []struct {
		name                  string
		groups                []Group
		update, reboot, fixes int
	}{
		{"updates only", []Group{g("openssl", RebootNone, "CVE-2026-0001", "CVE-2026-0002"), g("linux", RebootAfterUpdate, "CVE-2026-0002", "CVE-2026-0003")}, 3, 0, 0},
		{"a reboot only", []Group{g("linux", RebootNeeded, "CVE-2026-0001", "CVE-2026-0002")}, 0, 2, 0},
		{"one of each", []Group{g("openssl", RebootNone, "CVE-2026-0001"), g("linux", RebootNeeded, "CVE-2026-0002")}, 1, 1, 0},
		{"in both: the update", []Group{g("linux", RebootAfterUpdate, "CVE-2026-0001"), g("linux", RebootNeeded, "CVE-2026-0001", "CVE-2026-0002")}, 1, 1, 0},
		{"other ids only", []Group{{Title: "xen", Update: "2", Packages: []string{"xen"}, Other: []string{"XSA-1"}, Reboot: RebootNone}, g("kernel", RebootNone)}, 0, 0, 2},
	} {
		r := &Result{Format: Format, State: Listed, Family: FamilyDebian, Release: releaseOf(debianFacts()), Checked: now,
			ListsRefreshed: now.Add(-time.Hour), DataGenerated: now.Add(-time.Hour), Groups: tc.groups}
		d := View(r, debianFacts(), now, true)
		if d.Show != ShowCount || d.UpdateCVEs != tc.update || d.RebootCVEs != tc.reboot || d.Fixes != tc.fixes || d.CVEs != tc.update+tc.reboot {
			t.Errorf("%s: %+v", tc.name, d)
		}
	}
}
