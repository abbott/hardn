package main

import (
	"context"
	"slices"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/updates"
	"github.com/abbott/hardn/pkg/engine/risk"
	"github.com/abbott/hardn/pkg/output"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/screen"
)

// The Updates row's mocks (_internal/docs/engineering/engine/gallery-updates-row.md): the Auto
// Updates screen with a row saying what the host's automatic updates
// install, on every family, in the words the maintainer decided on
// 2026-11-18. Rocky Linux, AlmaLinux and RHEL have the row already
// (pkg/screens/updates' dnfRows). Each mock is drawn through the real
// screen (screen.Updates) and its status row through the main menu's
// mapping (output.StatusViewOf). The section's rows, the Updates row with
// them, are written here as pkg/screens/updates reads them from the host;
// TestUpdatesRowAsScreen holds each mock to the real screen.

// urPrefix names the listing and its goldens.
const urPrefix = "updates-row"

// urLabel is the source label every mock's note opens with.
const urLabel = "Proposed: no Figma frame."

// The new row's values, as decided (2026-11-18). No note.
const (
	urSecurity = "Security only"
	urPoint    = "Security, point releases"
	urAll      = "All updates"
	urCustom   = "Custom"
)

// The rows' other words, pkg/screens/updates' (rows.go).
const (
	urCantRead  = "Can't read"
	urInstalled = "Installed"
	urDaily     = "Daily"
	urOn        = "On"
	urHardn     = "hardn"
	urNotHardn  = "Not hardn"
	urRecordOf  = "record of 2026-11-05"
	urBy        = "by "
	urHardnFile = "52hardn-auto-upgrades"
	urAutoFile  = "20auto-upgrades"
	urUnread    = "Can't read apt's settings"
)

// urStatus is the Auto Updates row as the screen draws it: the control's
// status through the main menu's mapping, its row alone, assessed over a
// host up two days (mlHeader), as play's hosts are.
func urStatus(st engine.Status) component.StatusList {
	reports := []engine.Report{{Control: updates.ID, Title: updates.Auto{}.Title(), Status: st}}
	view := output.StatusViewOf(reports, risk.Assess(reports, mlHeader())).Status
	view.Rows = slices.DeleteFunc(view.Rows, func(r component.StatusRow) bool { return r.Label != updates.Auto{}.Title() })
	return view
}

// urKV is a row with no state.
func urKV(key, value, note string) component.KeyValue {
	return component.KeyValue{Key: key, Value: value, Note: note}
}

// urUpdates is the new row: decided words, no note.
func urUpdates(value string) component.KeyValue { return urKV(screen.UpdatesTypeKey, value, "") }

// urApt are apt's rows with unattended-upgrades on, both APT::Periodic
// values set by file, and the new row after the timers (where dnf has it,
// after Install Timer); then extra, then Turned on by, where by is not "".
func urApt(file, value string, extra []component.KeyValue, by ...string) []component.KeyValue {
	rows := []component.KeyValue{
		urKV(screen.UpdatesPackageKey, urInstalled, ""),
		urKV(screen.UpdatesUpgradesKey, urDaily, urBy+file),
		urKV(screen.UpdatesListsKey, urDaily, urBy+file),
		urKV(screen.UpdatesUpTimerKey, urOn, "apt-daily-upgrade.timer"),
		urKV(screen.UpdatesLsTimerKey, urOn, "apt-daily.timer"),
		urUpdates(value),
	}
	rows = append(rows, extra...)
	if len(by) == 2 {
		rows = append(rows, urKV(screen.UpdatesByKey, by[0], by[1]))
	}
	return rows
}

// urByHardn is Turned on by: hardn's record.
var urByHardn = []string{urHardn, urRecordOf}

// urConfigured is the row of a host whose updates run.
func urConfigured(detail string) component.StatusList {
	return urStatus(engine.Status{State: engine.Configured, Detail: detail})
}

// urDebian is Debian 13 turned on by hardn, as the maintainer's screenshot
// (2026-11-18), what its origins install being value.
func urDebian(value string) screen.Updates {
	return screen.Updates{Status: urConfigured(updates.DetailUnattended), Rows: urApt(urHardnFile, value, nil, urByHardn...), Item: screen.UpdatesDisable}
}

// urUbuntu is Ubuntu 26.04 as the VM, on by the package.
func urUbuntu(value string) screen.Updates {
	return screen.Updates{Status: urConfigured(updates.DetailUnattended), Rows: urApt(urAutoFile, value, nil, urNotHardn, ""), Item: screen.UpdatesOutside}
}

// urPVE is a Proxmox VE 9 node whose administrator installed
// unattended-upgrades: the row, then Proxmox VE's own.
func urPVE() screen.Updates {
	pve := []component.KeyValue{urKV(screen.UpdatesPVEKey, "Updates by hand", "apt full-upgrade")}
	return screen.Updates{Status: urStatus(engine.Status{State: engine.NotApplicable, Detail: updates.DetailByHand}),
		Rows: urApt(urAutoFile, urPoint, pve), Item: screen.UpdatesPVE}
}

// urAlpine is Alpine 3.23 turned on by hardn: apk-cron, its script, crond,
// then the new row after crond, Alpine's timer.
func urAlpine() screen.Updates {
	return screen.Updates{Status: urConfigured(updates.DetailApkCron), Apk: true, Item: screen.UpdatesDisable, Rows: []component.KeyValue{
		urKV(screen.UpdatesApkCronKey, urInstalled, ""),
		urKV(screen.UpdatesScriptKey, "In place", "/etc/periodic/daily/apk"),
		urKV(screen.UpdatesCrondKey, "Running", "starts at boot"),
		urUpdates(urAll),
		urKV(screen.UpdatesByKey, urHardn, urRecordOf),
	}}
}

// urRocky is Rocky Linux 10 turned on by hardn: dnfRows as they are.
func urRocky() screen.Updates {
	return screen.Updates{Status: urConfigured(updates.DetailDnfSecurity), Dnf: true, Item: screen.UpdatesDisable, Rows: []component.KeyValue{
		urKV(screen.UpdatesDnfAutoKey, urInstalled, ""),
		urKV(screen.UpdatesInTimerKey, urOn, "dnf-automatic-install.timer"),
		urKV(screen.UpdatesTypeKey, urSecurity, urBy+"automatic.conf"),
		urKV(screen.UpdatesByKey, urHardn, urRecordOf),
	}}
}

// urNotRead is Debian 13 with apt-config dump failing: what it would read
// is Can't read, the origins too.
func urNotRead() screen.Updates {
	unread := func(key string) component.KeyValue {
		return component.KeyValue{Key: key, Value: urCantRead, State: component.ValueUnknown}
	}
	return screen.Updates{Status: urStatus(engine.Status{State: engine.Unknown, Detail: updates.DetailCantRead}),
		Rows:    []component.KeyValue{unread(screen.UpdatesUpgradesKey), unread(screen.UpdatesListsKey), unread(screen.UpdatesTypeKey)},
		Blocked: urUnread}
}

// urMock is one mock: its name, note and screen.
type urMock struct {
	name, note string
	screen     func() screen.Updates
}

// urScreens are the mocks' screens, in order.
func urScreens() []urMock {
	const (
		deb = hostFQDN + " runs Debian 13. "
		ubu = hostFQDN + " runs Ubuntu 26.04. "
	)
	return []urMock{
		{"debian13", deb + "As the maintainer's screenshot: turned on by hardn, Debian's stock origins, which hardn keeps. Security fixes and the point releases, which carry Debian's minor security fixes. The row comes after the timers, as dnf's after Install Timer.",
			func() screen.Updates { return urDebian(urPoint) }},
		{"ubuntu2604", ubu + "As the VM: on by the package, Ubuntu's stock origins, the release and -security pockets (and ESM's, where enabled). The release pocket gets nothing after release, so security only.",
			func() screen.Updates { return urUbuntu(urSecurity) }},
		{"ubuntu-updates", ubu + "ubuntu2604 with the -updates pocket allowed in 50unattended-upgrades: every update.",
			func() screen.Updates { return urUbuntu(urAll) }},
		{"pve9", deb + "A Proxmox VE 9 node with unattended-upgrades installed by its administrator, Debian's stock origins: the row, then Proxmox VE's own, updated by hand. As installed, a node has no unattended-upgrades, and so no row.",
			urPVE},
		{"alpine323", hostFQDN + " runs Alpine 3.23 (OpenRC). Turned on by hardn: apk-cron's daily script runs apk -U upgrade, every update. The row comes after crond, which runs it.",
			urAlpine},
		{"rocky10", hostFQDN + " runs Rocky Linux 10. Turned on by hardn: dnf-automatic's rows as they are, for comparison. The same on AlmaLinux and RHEL.",
			urRocky},
		{"custom", deb + "debian13 with an origin hardn doesn't recognise also allowed, such as trixie-backports or a third-party repository: Custom.",
			func() screen.Updates { return urDebian(urCustom) }},
		{"not-read", deb + "A file in apt.conf.d with a syntax error: apt-config dump fails, so the origins can't be read either. Three rows say so.",
			urNotRead},
	}
}

// urMocks are the listing's mocks, in order.
func urMocks() []listMock {
	var out []listMock
	for _, m := range urScreens() {
		out = append(out, listMock{name: m.name, note: m.note, draw: func(_ context.Context, c component.Ctx) (string, error) {
			return m.screen().SubMenu().Render(c), nil
		}})
	}
	return out
}

// urUsage is the listing's usage line.
const urUsage = "usage: go run ./internal/tools/uigallery updates-row [flags] [mock | all]..."

// urListing is the Updates row's listing.
var urListing = listing{prefix: urPrefix, usage: urUsage, label: urLabel, mocks: urMocks}
