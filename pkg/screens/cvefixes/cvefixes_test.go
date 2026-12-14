package cvefixes_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/cve"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/screens/cvefixes"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/screen"
)

// The mapping (cvefixes.go) as a table: every Show value, every Reason, the
// singulars. Synthetic values only. The screens it feeds are pinned by
// pkg/screens/updates' and pkg/screens/mainmenu's goldens.

// TestFixesOf maps every Show value to exactly one row value, its marker
// and whether the Security fixes option is offered; the singulars too.
func TestFixesOf(t *testing.T) {
	warn, plain := component.ValueWarn, component.ValuePlain
	deb11 := cve.Release{Distro: "debian", Name: "Debian", Version: "11"}
	tests := []struct {
		d      cve.Display
		value  string
		state  component.ValueState
		listed bool
	}{
		{cve.Display{Show: cve.ShowNotCovered, Release: cve.Release{Distro: "centos", Name: "CentOS Stream", Version: "10"}}, "Not covered on CentOS Stream 10", plain, false},
		{cve.Display{Show: cve.ShowNotCovered, Release: cve.Release{Distro: "arch", Pretty: "Arch Linux"}}, "Not covered on Arch Linux", plain, false},
		{cve.Display{Show: cve.ShowNoData, Release: deb11}, "No data for Debian 11", plain, false},
		{cve.Display{Show: cve.ShowFailed, Fail: cve.FailFetch}, "Check failed", warn, false},
		{cve.Display{Show: cve.ShowNoLists}, "No package lists", warn, false},
		{cve.Display{Show: cve.ShowNoResult}, "Not checked yet", plain, false},
		{cve.Display{Show: cve.ShowListsOld, Days: 9}, "Package lists 9 days old", warn, false},
		{cve.Display{Show: cve.ShowDataOld, Days: 4}, "CVE data 4 days old", warn, false},
		{cve.Display{Show: cve.ShowListsOld, Days: 1}, "Package lists 1 day old", warn, false},
		{cve.Display{Show: cve.ShowDataOld, Days: 1}, "CVE data 1 day old", warn, false},
		{cve.Display{Show: cve.ShowListsExpired}, "Package lists expired", warn, false},
		{cve.Display{Show: cve.ShowCount, Groups: 1, Fixes: 1}, "1 fix in 1 package", warn, true},
		{cve.Display{Show: cve.ShowCount, Groups: 2, Fixes: 3, NotChecked: 1}, "3 fixes in 2 packages", warn, true},
		{cve.Display{Show: cve.ShowCount, CVEs: 12, Groups: 3}, "12 CVEs in 3 packages", warn, true},
		{cve.Display{Show: cve.ShowCount, CVEs: 1, Groups: 1}, "1 CVE in 1 package", warn, true},
		{cve.Display{Show: cve.ShowCount, CVEs: 12, Groups: 3, NotChecked: 4}, "12 CVEs in 3 packages", warn, true},
		{cve.Display{Show: cve.ShowNone}, "None waiting", plain, false},
		{cve.Display{Show: cve.ShowSomeNotChecked, NotChecked: 4}, "4 packages not checked", warn, true},
		{cve.Display{Show: cve.ShowSomeNotChecked, NotChecked: 1}, "1 package not checked", warn, true},
	}
	seen := map[cve.Shown]bool{}
	for _, tt := range tests {
		seen[tt.d.Show] = true
		f := cvefixes.FixesOf(tt.d)
		if f == nil {
			t.Fatalf("%+v: no row", tt.d)
		}
		want := component.KeyValue{Key: screen.FixesKey, Value: tt.value, State: tt.state}
		if got := f.Row(); got != want {
			t.Errorf("%+v: row %+v, want %+v", tt.d, got, want)
		}
		if f.Listed() != tt.listed {
			t.Errorf("%+v: listed %v, want %v", tt.d, f.Listed(), tt.listed)
		}
	}
	if f := cvefixes.FixesOf(cve.Display{Show: cve.ShowOff}); f != nil {
		t.Errorf("off: %+v, want no row", f)
	}
	for s := cve.ShowNotCovered; s <= cve.ShowSomeNotChecked; s++ {
		if !seen[s] {
			t.Errorf("Show %d not mapped in the table", s)
		}
	}
}

// TestAlertOf: the main menu's warning for a count above zero alone, in
// the form what the CVEs need takes; none for fixes of other ids alone.
func TestAlertOf(t *testing.T) {
	const updates, reboot, both = "Install updates.", "Reboot.", "Install updates, then reboot."
	tests := []struct {
		d         cve.Display
		want, fix string
	}{
		{cve.Display{Show: cve.ShowCount, CVEs: 12, Groups: 3, UpdateCVEs: 12}, "12 CVEs fixed by updates", updates},
		{cve.Display{Show: cve.ShowCount, CVEs: 1, Groups: 1, UpdateCVEs: 1}, "1 CVE fixed by updates", updates},
		{cve.Display{Show: cve.ShowCount, CVEs: 338, Groups: 1, RebootCVEs: 338}, "338 CVEs fixed by a reboot", reboot},
		{cve.Display{Show: cve.ShowCount, CVEs: 1, Groups: 1, RebootCVEs: 1}, "1 CVE fixed by a reboot", reboot},
		{cve.Display{Show: cve.ShowCount, CVEs: 350, Groups: 4, UpdateCVEs: 12, RebootCVEs: 338}, "350 CVEs fixed by updates and a reboot", both},
		{cve.Display{Show: cve.ShowCount, Groups: 1, Fixes: 1}, "", ""},
		{cve.Display{Show: cve.ShowOff}, "", ""},
		{cve.Display{Show: cve.ShowNone}, "", ""},
		{cve.Display{Show: cve.ShowSomeNotChecked, NotChecked: 2}, "", ""},
		{cve.Display{Show: cve.ShowDataOld, Days: 4, CVEs: 3}, "", ""},
		{cve.Display{Show: cve.ShowListsExpired}, "", ""},
	}
	for _, tt := range tests {
		a := cvefixes.AlertOf(tt.d)
		got := ""
		if a != nil {
			got = a.Title
			if a.Fix != tt.fix || a.Item != "Auto Updates" {
				t.Errorf("%+v: %+v", tt.d, a)
			}
		}
		if got != tt.want {
			t.Errorf("%+v: warning %q, want %q", tt.d, got, tt.want)
		}
	}
}

// TestSecurityFixesOf: groups in the result's order, every Reason to one
// reason, each name and reason once, the vendor and the family's route.
func TestSecurityFixesOf(t *testing.T) {
	reasons := []struct {
		r    cve.Reason
		want string
	}{
		{cve.NotFromVendor, "Not from Ubuntu"},
		{cve.ProFix, "Ubuntu Pro fix"},
		{cve.VersionNotRead, "Version not read"},
		{cve.KernelNotRecognised, "Kernel not recognized"},
		{cve.NotInData, "Fix newer than the data"},
		{cve.NotCarried, "Update not in repositories"},
		{cve.Incomplete, "Install not finished"},
		{cve.Other, "Not read"},
	}
	r := cve.Result{Family: cve.FamilyUbuntu, Groups: []cve.Group{
		{Title: "zlib", Update: "2", Packages: []string{"zlib1g"}, CVEs: []string{"CVE-2026-0002"}, Reboot: cve.RebootNone},
		{Title: "linux", Installed: "1", Update: "2", Packages: []string{"linux-image-generic"}, CVEs: []string{"CVE-2026-0001"}, Other: []string{"TEMP-1"}, Reboot: cve.RebootNeeded, Held: true},
	}}
	var want []component.KeyValue
	for i, rs := range reasons {
		name := fmt.Sprintf("pkg%d", i)
		r.NotChecked = append(r.NotChecked, cve.NotChecked{Name: name, Reason: rs.r, CVE: "CVE-2026-1000"},
			cve.NotChecked{Name: name, Reason: rs.r, CVE: "CVE-2026-1001"})
		want = append(want, component.KeyValue{Key: name, Value: rs.want})
	}
	s := cvefixes.SecurityFixesOf(r, true)
	if s.Family != screen.FixesApt || !s.AutoUpdates || s.Vendor != "Ubuntu" {
		t.Errorf("%+v", s)
	}
	if s.Groups[0].Title != "zlib" || s.Groups[1].Title != "linux" || s.Groups[1].Reboot != screen.FixRebootNow || !s.Groups[1].Held ||
		!slices.Equal(s.Groups[1].Other, []string{"TEMP-1"}) {
		t.Errorf("groups %+v", s.Groups)
	}
	secs := s.SubMenu().Sections
	if last := secs[len(secs)-1]; last.Header.Title != "Not checked" || !slices.Equal(last.Rows.Items, want) {
		t.Errorf("Not checked %+v, want %+v", last.Rows.Items, want)
	}
	for fam, want := range map[cve.Family]screen.FixesFamily{cve.FamilyDebian: screen.FixesApt, cve.FamilyAlpine: screen.FixesApk, cve.FamilyDNF: screen.FixesDnf} {
		if got := cvefixes.SecurityFixesOf(cve.Result{Family: fam}, false).Family; got != want {
			t.Errorf("family %s: %d, want %d", fam, got, want)
		}
	}
	for fam, want := range map[cve.Family]string{cve.FamilyDebian: "Debian", cve.FamilyAlpine: "Alpine"} {
		if got := cvefixes.SecurityFixesOf(cve.Result{Family: fam}, false).Vendor; got != want {
			t.Errorf("family %s: vendor %q, want %q", fam, got, want)
		}
	}
}

// TestSecurityFixesDnf: a dnf result grouped by source package (pkg/cve's
// addDnf): one section per source and reboot, titled by the source, with
// its installed version and the reboot each needs; no advisory id. The
// row counts source packages: kernel's update and its kernel's reboot are
// one package.
func TestSecurityFixesDnf(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	facts := detect.Facts{OS: detect.OSRelease{ID: "rocky", VersionID: "9.8"},
		Platform: detect.Platform{Distro: detect.DistroRocky, Version: "9", Support: detect.Supported, Ends: "2032-05-31"}}
	r := cve.Result{Format: cve.Format, State: cve.Listed, Family: cve.FamilyDNF,
		Release: cve.Release{Distro: "rocky", Name: "Rocky Linux", Version: "9"}, ListsRefreshed: now.Add(-time.Hour), Checked: now,
		Groups: []cve.Group{
			{Title: "curl", Installed: "7.76.1-31.el9", Update: "7.76.1-43.el9", Packages: []string{"curl", "libcurl"},
				CVEs: []string{"CVE-2022-22576", "CVE-2023-38545"}, Reboot: cve.RebootNone},
			{Title: "kernel", Installed: "5.14.0-687.10.1.el9_8.0.1", Update: "5.14.0-741.33.1.el9_9", Packages: []string{"kernel-tools"},
				CVEs: []string{"CVE-2026-64366"}, Reboot: cve.RebootNone},
			{Title: "kernel", Installed: "5.14.0-687.10.1.el9_8.0.1", Update: "5.14.0-741.33.1.el9_9", Packages: []string{"kernel-core"},
				CVEs: []string{"CVE-2026-64366", "CVE-2026-68454"}, Reboot: cve.RebootNeeded},
		}}
	f := cvefixes.FixesOf(cve.View(&r, facts, now, true))
	if want := (component.KeyValue{Key: screen.FixesKey, Value: "4 CVEs in 2 packages", State: component.ValueWarn}); f == nil || f.Row() != want {
		t.Fatalf("row %+v, want %+v", f, want)
	}
	s := cvefixes.SecurityFixesOf(r, false)
	var got []string
	for _, g := range s.Groups {
		got = append(got, fmt.Sprintf("%s %s>%s %d", g.Title, g.Installed, g.Update, g.Reboot))
	}
	want := []string{
		fmt.Sprintf("curl 7.76.1-31.el9>7.76.1-43.el9 %d", screen.FixNoReboot),
		fmt.Sprintf("kernel 5.14.0-687.10.1.el9_8.0.1>5.14.0-741.33.1.el9_9 %d", screen.FixNoReboot),
		fmt.Sprintf("kernel 5.14.0-687.10.1.el9_8.0.1>5.14.0-741.33.1.el9_9 %d", screen.FixRebootNow),
	}
	if s.Family != screen.FixesDnf || s.Vendor != "Rocky Linux" || !slices.Equal(got, want) {
		t.Errorf("%d %q: %q, want %q", s.Family, s.Vendor, got, want)
	}
	if secs := s.SubMenu().Sections; len(secs) != 3 || secs[0].Rows.Items[0] != (component.KeyValue{Key: "Installed", Value: "7.76.1-31.el9"}) {
		t.Errorf("sections %+v", secs)
	}
}
