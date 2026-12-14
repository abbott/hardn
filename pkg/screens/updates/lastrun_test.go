package updates_test

import (
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	updatesctl "github.com/abbott/hardn/pkg/engine/controls/updates"
	updscreen "github.com/abbott/hardn/pkg/screens/updates"
	"github.com/abbott/hardn/pkg/ui/component"
)

// sectionLine is a row of the section, plain: its key and value.
var sectionLine = regexp.MustCompile(`(?m)^ +(?:-|\[.\]) +(\S.*?) {2,}(\S.*?)\s*$`)

// TestLastRunRow: the Last Run row (gallery-last-run.md) in its place on
// each family, after Updates and after Restarts where dnf has it, before
// Turned on by and Proxmox VE; its words by the last run, Never where it
// ran only before updates were turned on; no row where the tool is not
// installed.
func TestLastRunRow(t *testing.T) {
	for _, tt := range []struct {
		name             string
		host             func(*testing.T) *model
		value            string // "" no row
		before, afterKey string
	}{
		{"Debian", func(t *testing.T) *model { return newHost(t, "debian13") }, "Today", "Updates", "Turned on by"},
		{"Ubuntu", func(t *testing.T) *model { return newHost(t, "ubuntu2604") }, "Today", "Updates", "Turned on by"},
		{"Debian, by hardn", func(t *testing.T) *model { return newHost(t, "by-hardn-debian") }, "Today", "Updates", "Turned on by"},
		{"Debian, failed yesterday", func(t *testing.T) *model {
			m := newHost(t, "debian-installer").appliedAt(morning.AddDate(0, 0, -7)).ran(morning.AddDate(0, 0, -2))
			m.starts["apt-daily-upgrade.service"] = morning.AddDate(0, 0, -1) // the stamp left
			return m
		}, "Failed yesterday", "Updates", "Turned on by"},
		{"Debian, 4 days ago", func(t *testing.T) *model {
			return newHost(t, "debian-installer").appliedAt(morning.AddDate(0, 0, -7)).ran(morning.AddDate(0, 0, -4))
		}, "4 days ago", "Updates", "Turned on by"},
		// Starts before updates were turned on are not runs (the record,
		// here at the clock): by-hardn-debian's run of this morning, then
		// hardn's Enable; a failed run before it.
		{"Debian, by hardn after this morning's run", func(t *testing.T) *model {
			return newHost(t, "debian-installer").ran(morning).appliedAt(clock())
		}, "Never", "Updates", "Turned on by"},
		{"Debian, by hardn after a failed run", func(t *testing.T) *model {
			m := newHost(t, "debian-installer").ran(morning.AddDate(0, 0, -20))
			m.starts["apt-daily-upgrade.service"] = morning // the stamp left
			return m.appliedAt(clock())
		}, "Never", "Updates", "Turned on by"},
		{"Debian, never", func(t *testing.T) *model { return newHost(t, "debian-off") }, "Never", "Updates", ""},
		{"Proxmox VE with the package", func(t *testing.T) *model { return aptHost(t, pve9(), autoOn).ran(morning) }, "Today", "Updates", "Proxmox VE"},
		{"Alpine", func(t *testing.T) *model {
			return newHost(t, "alpine323").appliedAt(morning.AddDate(0, 0, -7)).ran(morning.AddDate(0, 0, -1))
		}, "Yesterday", "Updates", "Turned on by"},
		{"Alpine, by hardn after yesterday's run", func(t *testing.T) *model { return newHost(t, "by-hardn-alpine") }, "Never", "Updates", "Turned on by"},
		{"Rocky, by hardn after a failed run", func(t *testing.T) *model {
			m := newHost(t, "rocky102")
			m.journal["dnf-automatic-install.service"] = morning.Format("2006-01-02T15:04:05-07:00") + " rocky10-test-110 systemd[1]: Starting dnf-automatic-install.service - dnf-automatic-install...\n" +
				morning.Add(time.Minute).Format("2006-01-02T15:04:05-07:00") + " rocky10-test-110 systemd[1]: dnf-automatic-install.service: Failed with result 'exit-code'.\n"
			return m.appliedAt(clock())
		}, "Never", "Updates", "Turned on by"},
		{"Rocky", func(t *testing.T) *model { return newHost(t, "by-hardn-rocky") }, "Today", "Updates", "Turned on by"},
		{"Rocky, restarts", func(t *testing.T) *model { return newHost(t, "rocky-reboot").ran(morning) }, "Today", "Restarts", ""},
		{"Debian, restarts", func(t *testing.T) *model { return newHost(t, "debian-restarts") }, "Today", "Restarts", "Turned on by"},
		{"no unattended-upgrades", func(t *testing.T) *model { return newHost(t, "debian-installer") }, "", "", ""},
		{"Proxmox VE as installed", func(t *testing.T) *model { return newHost(t, "pve9") }, "", "", ""},
		{"no apk-cron", func(t *testing.T) *model { return newHost(t, "alpine323") }, "", "", ""},
		{"no dnf-automatic", func(t *testing.T) *model { return newHost(t, "rocky102") }, "", "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := play(tt.host(t), false)
			first := screens(p.out)
			if len(first) == 0 {
				t.Fatalf("no screen:\n%s", p.out)
			}
			var keys, values []string
			for _, m := range sectionLine.FindAllStringSubmatch(first[0], -1) {
				keys, values = append(keys, m[1]), append(values, m[2])
			}
			i := slices.Index(keys, "Last Run")
			switch {
			case tt.value == "" && i >= 0:
				t.Fatalf("a Last Run row:\n%s", first[0])
			case tt.value == "":
				return
			case i < 1:
				t.Fatalf("no Last Run row:\n%s", first[0])
			}
			if values[i] != tt.value || keys[i-1] != tt.before || (i+1 < len(keys)) != (tt.afterKey != "") || (tt.afterKey != "" && keys[i+1] != tt.afterKey) {
				t.Errorf("Last Run %q between %q and %v; want %q between %q and %q:\n%s", values[i], keys[i-1], keys[i+1:], tt.value, tt.before, tt.afterKey, first[0])
			}
			if strings.Contains(first[0], "last run failed") || strings.Contains(first[0], "no run in") {
				t.Errorf("the screen's status row draws the main menu's line:\n%s", first[0])
			}
		})
	}
}

// TestLastRunWords: the row's words and colour by the reading: the age by
// calendar day, "Failed" before it in the warning colour, an overdue age
// and an overdue Never in the warning colour, Can't read unknown; no row
// where not read.
func TestLastRunWords(t *testing.T) {
	for _, tt := range []struct {
		age   updatesctl.RunAge
		value string
		state component.ValueState
	}{
		{updatesctl.RunAge{Kind: updatesctl.RunWorked, Days: 0}, "Today", component.ValuePlain},
		{updatesctl.RunAge{Kind: updatesctl.RunWorked, Days: 1}, "Yesterday", component.ValuePlain},
		{updatesctl.RunAge{Kind: updatesctl.RunWorked, Days: 3}, "3 days ago", component.ValuePlain},
		{updatesctl.RunAge{Kind: updatesctl.RunWorked, Days: 4, Overdue: true}, "4 days ago", component.ValueWarn},
		{updatesctl.RunAge{Kind: updatesctl.RunFailed, Days: 0}, "Failed today", component.ValueWarn},
		{updatesctl.RunAge{Kind: updatesctl.RunFailed, Days: 1}, "Failed yesterday", component.ValueWarn},
		{updatesctl.RunAge{Kind: updatesctl.RunFailed, Days: 3}, "Failed 3 days ago", component.ValueWarn},
		{updatesctl.RunAge{Kind: updatesctl.RunNever, Days: -1}, "Never", component.ValuePlain},
		{updatesctl.RunAge{Kind: updatesctl.RunNever, Days: 3, Overdue: true}, "Never", component.ValueWarn},
		{updatesctl.RunAge{Kind: updatesctl.RunUnread, Days: -1}, "Can't read", component.ValueUnknown},
	} {
		kv, ok := updscreen.LastRunRow(tt.age)
		if !ok || kv.Key != "Last Run" || kv.Value != tt.value || kv.State != tt.state || kv.Note != "" {
			t.Errorf("%+v: %+v %v, want %q %v", tt.age, kv, ok, tt.value, tt.state)
		}
	}
	if kv, ok := updscreen.LastRunRow(updatesctl.RunAge{}); ok {
		t.Errorf("not read: %+v", kv)
	}
}
