package screen

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/ui/component"
)

// The CVE check's surfaces (fixes.go) as values: the words are the
// maintainer's (2026-12-13), pinned here as written. Synthetic values only.

// fixesTestIDs are n CVE ids from CVE-2026-0001.
func fixesTestIDs(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("CVE-2026-%04d", i+1)
	}
	return out
}

// TestFixesRow: the Security Fixes row in each state, its value and
// marker, and whether there is a list.
func TestFixesRow(t *testing.T) {
	tests := []struct {
		name   string
		f      Fixes
		value  string
		state  component.ValueState
		listed bool
	}{
		{"none", Fixes{}, "None waiting", component.ValuePlain, false},
		{"one", Fixes{CVEs: 1, Packages: 1}, "1 CVE in 1 package", component.ValueWarn, true},
		{"many", Fixes{CVEs: 12, Packages: 3}, "12 CVEs in 3 packages", component.ValueWarn, true},
		{"one package", Fixes{CVEs: 2, Packages: 1}, "2 CVEs in 1 package", component.ValueWarn, true},
		{"lists old", Fixes{State: FixesListsOld, Days: 9}, "Package lists 9 days old", component.ValueWarn, false},
		{"data old", Fixes{State: FixesDataOld, Days: 4}, "CVE data 4 days old", component.ValueWarn, false},
		{"failed", Fixes{State: FixesFailed}, "Check failed", component.ValueWarn, false},
		{"no data", Fixes{State: FixesNoData, Release: "Debian 11"}, "No data for Debian 11", component.ValuePlain, false},
		{"not covered", Fixes{State: FixesNotCovered, Release: "CentOS Stream 10"}, "Not covered on CentOS Stream 10", component.ValuePlain, false},
		{"no result", Fixes{State: FixesNoResult}, "Not checked yet", component.ValuePlain, false},
		{"no lists", Fixes{State: FixesNoLists}, "No package lists", component.ValueWarn, false},
		{"not checked", Fixes{State: FixesUnread, NotChecked: 4}, "4 packages not checked", component.ValueWarn, true},
		{"one not checked", Fixes{State: FixesUnread, NotChecked: 1}, "1 package not checked", component.ValueWarn, true},
		{"count and not checked", Fixes{CVEs: 12, Packages: 3, NotChecked: 4}, "12 CVEs in 3 packages", component.ValueWarn, true},
		{"lists 1 day old", Fixes{State: FixesListsOld, Days: 1}, "Package lists 1 day old", component.ValueWarn, false},
		{"lists 2 days old", Fixes{State: FixesListsOld, Days: 2}, "Package lists 2 days old", component.ValueWarn, false},
		{"data 1 day old", Fixes{State: FixesDataOld, Days: 1}, "CVE data 1 day old", component.ValueWarn, false},
		{"data 2 days old", Fixes{State: FixesDataOld, Days: 2}, "CVE data 2 days old", component.ValueWarn, false},
		{"lists expired", Fixes{State: FixesListsExpired, Days: 9}, "Package lists expired", component.ValueWarn, false},
		{"one fix", Fixes{State: FixesNoCVE, Fixes: 1, Packages: 1}, "1 fix in 1 package", component.ValueWarn, true},
		{"fixes", Fixes{State: FixesNoCVE, Fixes: 3, Packages: 2}, "3 fixes in 2 packages", component.ValueWarn, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := component.KeyValue{Key: "Security Fixes", Value: tt.value, State: tt.state}
			if got := tt.f.Row(); got != want {
				t.Errorf("Row() = %+v, want %+v", got, want)
			}
			if got := tt.f.Listed(); got != tt.listed {
				t.Errorf("Listed() = %v, want %v", got, tt.listed)
			}
		})
	}
}

// TestFixesAlert: the main menu's warning in its three forms, by what the
// CVEs need: updates, a reboot, or some of each (their sum); none at zero,
// the singular at one, routed to Auto Updates.
func TestFixesAlert(t *testing.T) {
	const updates, reboot, both = "Install updates.", "Reboot.", "Install updates, then reboot."
	tests := []struct {
		updates, reboot int
		title, fix      string
	}{
		{-1, 0, "", ""},
		{0, 0, "", ""},
		{0, -1, "", ""},
		{1, 0, "1 CVE fixed by updates", updates},
		{12, 0, "12 CVEs fixed by updates", updates},
		{0, 1, "1 CVE fixed by a reboot", reboot},
		{0, 338, "338 CVEs fixed by a reboot", reboot},
		{12, 338, "350 CVEs fixed by updates and a reboot", both},
		{1, 1, "2 CVEs fixed by updates and a reboot", both},
	}
	for _, tt := range tests {
		got := FixesAlert(tt.updates, tt.reboot)
		var want *Alert
		if tt.title != "" {
			want = &Alert{Title: tt.title, Fix: tt.fix, Item: "Auto Updates"}
		}
		if (got == nil) != (want == nil) || got != nil && *got != *want {
			t.Errorf("FixesAlert(%d, %d) = %+v, want %+v", tt.updates, tt.reboot, got, want)
		}
	}
}

// TestFixesCVEList: the CVEs row lists two ids whole; past two, the first
// and how many more; with none the row is left out.
func TestFixesCVEList(t *testing.T) {
	tests := []struct {
		n    int
		want string
	}{
		{0, ""},
		{1, "CVE-2026-0001"},
		{2, "CVE-2026-0001, CVE-2026-0002"},
		{3, "CVE-2026-0001 and 2 more"},
		{7, "CVE-2026-0001 and 6 more"},
	}
	for _, tt := range tests {
		ids := fixesTestIDs(tt.n)
		if got := cveList(ids); got != tt.want {
			t.Errorf("cveList(%d ids) = %q, want %q", tt.n, got, tt.want)
		}
		var row string
		for _, kv := range (FixGroup{Title: "openssl", CVEs: ids}).section().Rows.Items {
			if kv.Key == "CVEs" {
				row = kv.Value
			}
		}
		if row != tt.want {
			t.Errorf("section's CVEs row with %d ids = %q, want %q", tt.n, row, tt.want)
		}
	}
}

// TestFixesFoot: the closing line names each family's command, its second
// clause only while Auto Updates is off.
func TestFixesFoot(t *testing.T) {
	tests := []struct {
		family FixesFamily
		on     bool
		want   string
	}{
		{FixesApt, false, "Install with apt upgrade, or turn on Auto Updates."},
		{FixesApt, true, "Install with apt upgrade."},
		{FixesApk, false, "Install with apk -U upgrade, or turn on Auto Updates."},
		{FixesApk, true, "Install with apk -U upgrade."},
		{FixesDnf, false, "Install with dnf upgrade --security, or turn on Auto Updates."},
		{FixesDnf, true, "Install with dnf upgrade --security."},
	}
	for _, tt := range tests {
		s := SecurityFixes{Family: tt.family, AutoUpdates: tt.on}
		if got := s.Foot(); got != tt.want {
			t.Errorf("family %d, Auto Updates %v: Foot() = %q, want %q", tt.family, tt.on, got, tt.want)
		}
		if got := s.SubMenu().Foot; got != tt.want {
			t.Errorf("family %d, Auto Updates %v: SubMenu().Foot = %q, want %q", tt.family, tt.on, got, tt.want)
		}
	}
}

// TestFixesFootReboot: where every section needs only a reboot, the
// closing line says to reboot, on each family, Auto Updates on or off; a
// section with an update to install keeps the install line.
func TestFixesFootReboot(t *testing.T) {
	now := FixGroup{Title: "linux", Update: "2", Packages: []string{"linux-image-amd64"}, CVEs: fixesTestIDs(2), Reboot: FixRebootNow}
	after := now
	after.Reboot = FixRebootAfter
	plain := FixGroup{Title: "openssl", Update: "2", Packages: []string{"openssl"}, CVEs: fixesTestIDs(1)}
	for _, fam := range []FixesFamily{FixesApt, FixesApk, FixesDnf} {
		for _, on := range []bool{false, true} {
			s := SecurityFixes{Family: fam, AutoUpdates: on, Groups: []FixGroup{now, now}}
			if got := s.SubMenu().Foot; got != "Reboot to use the installed kernel." {
				t.Errorf("family %d, Auto Updates %v, reboot only: %q", fam, on, got)
			}
			for _, mixed := range [][]FixGroup{{plain, now}, {after, now}} {
				s.Groups = mixed
				want := (SecurityFixes{Family: fam, AutoUpdates: on}).Foot()
				if got := s.Foot(); got != want || !strings.HasPrefix(got, "Install with ") {
					t.Errorf("family %d, Auto Updates %v, mixed: %q, want %q", fam, on, got, want)
				}
			}
		}
	}
}

// TestFixesItemKey: the Security fixes option takes 2 beside the screen's
// own item, 1 where there is none; it is listed only with a list.
func TestFixesItemKey(t *testing.T) {
	tests := []struct {
		item UpdatesItem
		want string
	}{
		{UpdatesEnable, "2"},
		{UpdatesDisable, "2"},
		{UpdatesOutside, "1"},
		{UpdatesPVE, "1"},
	}
	for _, tt := range tests {
		u := Updates{Item: tt.item, Fixes: &Fixes{CVEs: 4, Packages: 2}}
		if got := u.FixesItemKey(); got != tt.want {
			t.Errorf("item %d: FixesItemKey() = %q, want %q", tt.item, got, tt.want)
		}
		want := component.MenuItem{Key: tt.want, Label: "Security fixes", Description: "List CVEs and updates"}
		if items := u.SubMenu().Menu.Items; !slices.Contains(items, want) {
			t.Errorf("item %d: menu %+v has no %+v", tt.item, items, want)
		}
		u.Fixes = &Fixes{}
		for _, it := range u.SubMenu().Menu.Items {
			if it.Label == "Security fixes" {
				t.Errorf("item %d with none waiting: menu lists %+v", tt.item, it)
			}
		}
	}
}

// TestFixGroupSection: a section's rows in order, Reboot and Hold
// together, and an unknown Installed (a dnf package rpm did not answer
// for) left out.
func TestFixGroupSection(t *testing.T) {
	base := FixGroup{Title: "linux", Installed: "6.12.41-1", Update: "6.12.57-1", Packages: []string{"linux-image-amd64", "linux-headers-amd64"},
		CVEs: fixesTestIDs(2), Held: true}
	head := []component.KeyValue{
		{Key: "Installed", Value: "6.12.41-1"}, {Key: "Update", Value: "6.12.57-1"},
		{Key: "Packages", Value: "linux-image-amd64, linux-headers-amd64"}, {Key: "CVEs", Value: "CVE-2026-0001, CVE-2026-0002"},
	}
	hold := component.KeyValue{Key: "Hold", Value: "On"}
	tests := []struct {
		name   string
		reboot FixReboot
		want   []component.KeyValue
	}{
		{"held, no reboot", FixNoReboot, append(slices.Clip(head), hold)},
		{"held, reboot after", FixRebootAfter, append(slices.Clip(head), component.KeyValue{Key: "Reboot", Value: "Needed after the update"}, hold)},
		{"held, reboot now", FixRebootNow, append(slices.Clip(head), component.KeyValue{Key: "Reboot", Value: "Needed"}, hold)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := base
			g.Reboot = tt.reboot
			s := g.section()
			if s.Header.Title != "linux" {
				t.Errorf("title %q, want linux", s.Header.Title)
			}
			if got := s.Rows.Items; !slices.Equal(got, tt.want) {
				t.Errorf("rows\n%+v\nwant\n%+v", got, tt.want)
			}
		})
	}
	t.Run("no installed", func(t *testing.T) {
		g := FixGroup{Title: "openssl", Update: "1:3.2.2-16.el10_0.4", Packages: []string{"openssl"}, CVEs: fixesTestIDs(1)}
		want := []component.KeyValue{{Key: "Update", Value: "1:3.2.2-16.el10_0.4"}, {Key: "Packages", Value: "openssl"}, {Key: "CVEs", Value: "CVE-2026-0001"}}
		if got := g.section().Rows.Items; !slices.Equal(got, want) {
			t.Errorf("rows\n%+v\nwant\n%+v", got, want)
		}
	})
}

// TestFixesNotChecked: the Not checked section, last, a row per entry, the
// name its label and each reason in its words; with none, no section.
func TestFixesNotChecked(t *testing.T) {
	s := SecurityFixes{Vendor: "Alpine", Groups: []FixGroup{{Title: "openssl", Update: "3.5.4-r0", Packages: []string{"openssl"}}},
		NotChecked: []FixNotChecked{
			{Name: "a", Reason: FixNotFromVendor}, {Name: "b", Reason: FixProFix}, {Name: "c", Reason: FixVersionNotRead},
			{Name: "d", Reason: FixKernelNotRecognized}, {Name: "e", Reason: FixNewerThanData}, {Name: "f", Reason: FixIncomplete},
			{Name: "g", Reason: FixNotRead}, {Name: "h", Reason: FixNotCarried},
		}}
	want := []component.KeyValue{
		{Key: "a", Value: "Not from Alpine"}, {Key: "b", Value: "Ubuntu Pro fix"}, {Key: "c", Value: "Version not read"},
		{Key: "d", Value: "Kernel not recognized"}, {Key: "e", Value: "Fix newer than the data"}, {Key: "f", Value: "Install not finished"},
		{Key: "g", Value: "Not read"}, {Key: "h", Value: "Update not in repositories"},
	}
	secs := s.SubMenu().Sections
	if len(secs) != 2 || secs[1].Header.Title != "Not checked" || !slices.Equal(secs[1].Rows.Items, want) {
		t.Fatalf("sections %+v", secs)
	}
	s.NotChecked = nil
	if secs := s.SubMenu().Sections; len(secs) != 1 {
		t.Errorf("with nothing not checked: %d sections", len(secs))
	}
}

// TestFixesOpenssh: on Alpine alone, the openssh origin's section is
// followed by its route; Other IDs follows CVEs, by the same list rule.
func TestFixesOpenssh(t *testing.T) {
	g := FixGroup{Title: "openssh", Update: "10.0_p1-r10", Packages: []string{"openssh"}, CVEs: fixesTestIDs(1), Other: []string{"XSA-1", "XSA-2", "XSA-3"}}
	for _, tt := range []struct {
		family FixesFamily
		want   string
	}{{FixesApk, "Use Upgrade openssh on SSH."}, {FixesApt, ""}, {FixesDnf, ""}} {
		sec := SecurityFixes{Family: tt.family, Groups: []FixGroup{g}}.SubMenu().Sections[0]
		if sec.Foot != tt.want {
			t.Errorf("family %d: foot %q, want %q", tt.family, sec.Foot, tt.want)
		}
		rows := sec.Rows.Items
		if last := rows[len(rows)-1]; last != (component.KeyValue{Key: "Other IDs", Value: "XSA-1 and 2 more"}) {
			t.Errorf("family %d: last row %+v", tt.family, last)
		}
	}
	other := SecurityFixes{Family: FixesApk, Groups: []FixGroup{{Title: "openssl", Update: "1", Packages: []string{"openssl"}}}}
	if f := other.SubMenu().Sections[0].Foot; f != "" {
		t.Errorf("openssl's section: foot %q", f)
	}
}
