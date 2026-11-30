package main

import (
	"context"
	"slices"

	"github.com/abbott/hardn/pkg/engine/controls/updates"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/screen"
)

// The Last Run row's mocks (_internal/docs/engineering/engine/gallery-last-run.md): the Auto
// Updates screen with a row saying when the automatic updates last ran and
// whether that run worked, and the main menu's Auto Updates row with a
// warning line where the run failed or is overdue. The screens are the
// Updates row's (updatesrow.go), the Last Run row written in; the main
// menu is menu-layout's (mlMenu), the line written in.
// TestLastRunAsScreen holds each screen, but for the new row, to the real
// screen; TestLastRunMainMenu holds main-ok to menu-layout's menu.

// lrPrefix names the listing and its goldens.
const lrPrefix = "last-run"

// lrLabel is the source label every mock's note opens with.
const lrLabel = "Proposed: no Figma frame."

// lrKey is the new row's key.
const lrKey = "Last Run"

// The new row's values and the main menu's lines, as proposed. No note.
const (
	lrToday       = "Today"
	lrYesterday   = "Yesterday"
	lrFailed      = "Failed yesterday"
	lrOverdue     = "4 days ago"
	lrNever       = "Never"
	lrFailedLine  = "last run failed"
	lrOverdueLine = "no run in 4 days"
)

// lrRecordToday is Turned on by's record dated the mocks' today,
// 2026-11-19: hardn turned the updates on this morning.
const lrRecordToday = "record of 2026-11-19"

// lrDaily is a daily run's interval in days: Upgrades as hardn sets it,
// apk-cron's daily job, dnf-automatic's timer.
const lrDaily = 1

// lrAge is the colour of an age in days on a run every interval days
// (decision 2): the last run's, or for Never hardn's record's. Plain
// within the interval plus one day, warning past it.
func lrAge(days, interval int) component.ValueState {
	if days > interval+1 {
		return component.ValueWarn
	}
	return component.ValuePlain
}

// lrLine is the main menu's line under Auto Updates: failed wins over
// overdue; "" for a run that worked.
func lrLine(failed, overdue bool) string {
	switch {
	case failed:
		return lrFailedLine
	case overdue:
		return lrOverdueLine
	}
	return ""
}

// lrRow is the Last Run row: value in state, no note.
func lrRow(value string, state component.ValueState) component.KeyValue {
	return component.KeyValue{Key: lrKey, Value: value, State: state}
}

// lrWith is s with row after Updates, and after Restarts where dnf has
// it: what the timer installs and how it restarts, then when it last ran.
func lrWith(s screen.Updates, row component.KeyValue) screen.Updates {
	at := len(s.Rows)
	for i, kv := range s.Rows {
		if kv.Key == screen.UpdatesTypeKey || kv.Key == screen.UpdatesRebootKey {
			at = i + 1
		}
	}
	s.Rows = slices.Insert(slices.Clone(s.Rows), at, row)
	return s
}

// lrDebian is updates-row's debian13 with the Last Run row.
func lrDebian(value string, state component.ValueState) func() screen.Updates {
	return func() screen.Updates { return lrWith(urDebian(urPoint), lrRow(value, state)) }
}

// lrNeverScreen is updates-row's debian13 turned on by hardn today, its
// timer not yet fired: Never, plain, the record's age within the span.
func lrNeverScreen() screen.Updates {
	s := urDebian(urPoint)
	s.Rows = slices.Clone(s.Rows)
	for i, kv := range s.Rows {
		if kv.Key == screen.UpdatesByKey {
			s.Rows[i].Note = lrRecordToday
		}
	}
	return lrWith(s, lrRow(lrNever, lrAge(0, lrDaily)))
}

// lrMenu is menu-layout's menu, a Debian 12 host with everything
// configured, with line under the Auto Updates row where it is not "".
func lrMenu(line string) screen.MainMenu {
	vm := mlMenu(detect.Facts{}, mlConfigured())
	vm.Status.Rows = slices.Clone(vm.Status.Rows)
	for i, r := range vm.Status.Rows {
		if r.Label == (updates.Auto{}).Title() && line != "" {
			vm.Status.Rows[i].Lines = append(slices.Clone(r.Lines), component.StatusLine{Text: line, Warn: true})
		}
	}
	return vm
}

// lrScreens are the screen mocks, in order.
func lrScreens() []urMock {
	const deb = hostFQDN + " runs Debian 13. "
	return []urMock{
		{"debian13", deb + "updates-row's debian13: this morning's run installed what it found. The row comes after Updates: what runs, then when it last ran.",
			lrDebian(lrToday, lrAge(0, lrDaily))},
		{"ubuntu2604", hostFQDN + " runs Ubuntu 26.04. As the VM: on by the package; it ran this morning.",
			func() screen.Updates { return lrWith(urUbuntu(urSecurity), lrRow(lrToday, lrAge(0, lrDaily))) }},
		{"failed", deb + "Yesterday's upgrade run ended in an error. The rows above read the configuration and still say it is set. main-failed shows the main menu's line.",
			lrDebian(lrFailed, component.ValueWarn)},
		{"overdue", deb + "The timer is on and has not run for 4 days, more than 2: its age in the warning colour. main-overdue shows the main menu's line.",
			lrDebian(lrOverdue, lrAge(4, lrDaily))},
		{"never", deb + "Turned on by hardn today: the timer has not fired yet. Not a warning.",
			lrNeverScreen},
		{"alpine323", hostFQDN + " runs Alpine 3.23 (OpenRC). apk-cron on: its daily job ran yesterday. The row comes after Updates.",
			func() screen.Updates { return lrWith(urAlpine(), lrRow(lrYesterday, lrAge(1, lrDaily))) }},
		{"rocky10", hostFQDN + " runs Rocky Linux 10. dnf-automatic on; its install timer ran this morning. The row comes after Updates, and after Restarts where automatic.conf asks for any: both are automatic.conf's.",
			func() screen.Updates { return lrWith(urRocky(), lrRow(lrToday, lrAge(0, lrDaily))) }},
		{"not-read", deb + "Neither unattended-upgrades' log nor apt-daily-upgrade's units could be read. The other rows are debian13's.",
			lrDebian(urCantRead, component.ValueUnknown)},
	}
}

// lrMocks are the listing's mocks, in order: the screens, then the main
// menus.
func lrMocks() []listMock {
	var out []listMock
	for _, m := range lrScreens() {
		out = append(out, listMock{name: m.name, note: m.note, draw: func(_ context.Context, c component.Ctx) (string, error) {
			return m.screen().SubMenu().Render(c), nil
		}})
	}
	menu := func(line string) func(context.Context, component.Ctx) (string, error) {
		return func(_ context.Context, c component.Ctx) (string, error) { return lrMenu(line).Render(c), nil }
	}
	return append(out,
		listMock{name: "main-ok", draw: menu(lrLine(false, false)),
			note: "The main menu on menu-layout's host, the last run having worked: unchanged, menu-layout's menu."},
		listMock{name: "main-failed", draw: menu(lrLine(true, false)),
			note: "menu-layout's host, the last run failed: one warning line under Auto Updates, also when overdue. The row stays Configured."},
		listMock{name: "main-overdue", draw: menu(lrLine(false, true)),
			note: "menu-layout's host, the timer on and not run for 4 days."},
	)
}

// lrUsage is the listing's usage line.
const lrUsage = "usage: go run ./internal/tools/uigallery last-run [flags] [mock | all]..."

// lrListing is the Last Run row's listing.
var lrListing = listing{prefix: lrPrefix, usage: lrUsage, label: lrLabel, mocks: lrMocks}
