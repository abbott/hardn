package updates

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/abbott/hardn/pkg/engine"
	updatesctl "github.com/abbott/hardn/pkg/engine/controls/updates"
	"github.com/abbott/hardn/pkg/engine/header"
	"github.com/abbott/hardn/pkg/engine/risk"
	"github.com/abbott/hardn/pkg/host/alpine"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/dnfauto"
	"github.com/abbott/hardn/pkg/output"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/screen"
)

// The rows' words, the control's reading mapped to what pkg/ui draws:
// decided (gallery-updates.md §5).
const (
	cantRead     = "Can't read"
	installed    = "Installed"
	notInstalled = "Not installed"
	off          = "Off"
	on           = "On"
	daily        = "Daily"
	eachRun      = "Each run"
	everyDays    = "Every %s days"
	offRestart   = "Off after restart"
	masked       = "Masked"
	missing      = "Missing"
	inPlace      = "In place"
	notRun       = "Not run"
	running      = "Running"
	stopped      = "Stopped"
	originMain   = "origin/main's"
	byHand       = "Updates by hand"
	system       = "System"
	// The Updates row: Rocky Linux's and AlmaLinux's (el-updates.md §1.4),
	// then every family's (gallery-updates-row.md, adopted 2026-11-18)
	securityOnly  = "Security only"
	allUpdates    = "All updates"
	pointReleases = "Security, point releases"
	custom        = "Custom"
	// The Last Run row (gallery-last-run.md, adopted 2026-11-19): by the
	// host's calendar day.
	today    = "Today"
	ydayRun  = "Yesterday"
	daysAgo  = "%d days ago"
	failedAt = "Failed %s"
	never    = "Never"

	noteBy        = "by "
	noteUnset     = "unset"
	noteChanged   = "changed since hardn"
	noteBoot      = "starts at boot"
	noteNoBoot    = "not at boot"
	noteUseCrond  = "use crond"
	noteFullUp    = "apt full-upgrade"
	keyEnable     = "APT::Periodic::Enable"
	keyUpgrade    = "APT::Periodic::Unattended-Upgrade"
	keyLists      = "APT::Periodic::Update-Package-Lists"
	maskedRuntime = "masked-runtime"
)

// statusRow is the Auto Updates row, the main menu's: the control's check
// (Reading.Status), through the main menu's own mapping and its assessment
// over the header the main menu reads (hd: an Unknown row's "Counted as
// not configured", the uptime's line under a host that does not upgrade
// itself); then decision 9 (a)'s line, the control's finding, which
// output.StatusViewOf does not draw (it draws the risk factors), and
// Raspberry Pi OS's (design-custom-distros.md, decision 4 (a)). The last
// run's line, which the main menu draws, is not drawn: the Last Run row
// says it (gallery-last-run.md, decision 3 (a)). A reading cut short is
// Unknown.
func statusRow(h reading, hd header.Header) component.StatusList {
	rp := engine.Report{Control: updatesctl.ID, Title: updatesctl.Auto{}.Title(), Status: h.Status, Err: h.StatusErr}
	rp.Status.Findings = slices.DeleteFunc(slices.Clone(rp.Status.Findings), func(f engine.Finding) bool {
		return f.Code == updatesctl.CodeLastRunFailed || f.Code == updatesctl.CodeLastRunOverdue
	})
	if h.err != nil && rp.Err == nil {
		rp.Err = h.err
	}
	if rp.Err != nil {
		rp.Status.State = engine.Unknown
	}
	reports := []engine.Report{rp}
	view := output.StatusViewOf(reports, risk.Assess(reports, hd)).Status
	view.Rows = slices.DeleteFunc(view.Rows, func(row component.StatusRow) bool { return row.Label != rp.Title })
	if len(view.Rows) == 1 {
		for _, fd := range h.Status.Findings {
			if fd.Code == updatesctl.CodeChangedSince || fd.Code == updatesctl.CodeRaspiOSNotUpgraded {
				view.Rows[0].Lines = append(view.Rows[0].Lines, component.StatusLine{Text: fd.Detail, Warn: true})
			}
		}
	}
	return view
}

// mainView is h as the screen draws it: the item Enable or Disable by
// ByHardn, On and Unread, as the mock's; none on Proxmox VE or where the
// system turned updates on; its description Blocked where something is in
// the way (R1); and, on dnf's family, the Reboot check while
// dnf-plugins-core is missing (noPlugin).
func mainView(h reading) screen.Updates {
	v := screen.Updates{Status: statusRow(h, h.header), Rows: sectionRows(h), Apk: h.Apk, Dnf: h.Dnf, Install: !h.Apk && h.Package == detect.No}
	switch {
	case h.PVE:
		v.Item = screen.UpdatesPVE
	case h.ByHardn():
		v.Item = screen.UpdatesDisable
	case h.Status.State == engine.Configured && !h.Unread():
		v.Item = screen.UpdatesOutside
	}
	v.Blocked = h.Blocked(v.Off())
	if h.err != nil {
		v.Blocked = cantRead
	}
	v.NoPlugin = noPlugin(h)
	return v
}

// noPlugin reports whether the header read on a dnf host has no
// needs-restarting command and rpm says dnf-plugins-core is not installed,
// so whether a reboot is pending is not read, on every start, and its
// install has something to do (header.UnknownNoPlugin; installed, the
// plugin disabled, is not this): where risk.RebootFactor costs it,
// the rule the main menu's warning follows (output.RebootAlertOf), so
// that inside a container, where the kernel is the host's, nothing
// changes.
func noPlugin(h reading) bool {
	f, ok := risk.RebootFactor(h.header.Reboot)
	return h.Dnf && ok && !f.Established && h.header.Reboot.Unknown == header.UnknownNoPlugin
}

// sectionRows are the Update Configuration section: what the host has,
// never hardn.yml; Can't read where the reading was cut short.
func sectionRows(h reading) []component.KeyValue {
	if h.err != nil {
		key := screen.UpdatesUpgradesKey
		if h.Dnf {
			key = screen.UpdatesTypeKey
		}
		return []component.KeyValue{{Key: key, Value: cantRead, State: component.ValueUnknown}}
	}
	var rows []component.KeyValue
	switch {
	case h.Apk:
		rows = apkRows(h)
	case h.Dnf:
		rows = dnfRows(h)
	default:
		rows = aptRows(h)
	}
	// The Owner row is the system's alone (the maintainer, 2026-12-13): where
	// hardn turned updates on, the Disable item says so.
	if !h.ByHardn() && h.On() {
		rows = append(rows, component.KeyValue{Key: screen.UpdatesByKey, Value: system})
	}
	return rows
}

// interval says an APT::Periodic interval: unset and "0" are off.
func interval(v, file string, set bool) (string, string) {
	by := noteBy + path.Base(file)
	switch {
	case !set:
		return off, noteUnset
	case v == "0":
		return off, by
	case v == "1":
		return daily, by
	case v == "always":
		return eachRun, by
	case strings.Trim(v, "0123456789") == "":
		return fmt.Sprintf(everyDays, v), by
	default:
		return v, by
	}
}

// timerRow is one of apt's timers: on, off, off after restart, or its
// service masked or missing.
func timerRow(key string, t updatesctl.Timer) component.KeyValue {
	kv := component.KeyValue{Key: key, Note: t.Timer}
	switch {
	case t.Active == "" || t.Enabled == "":
		kv.Value, kv.State = cantRead, component.ValueUnknown
	case t.ServiceEnabled == "not-found":
		kv.Value, kv.State, kv.Note = missing, component.ValueBad, t.Service
	case t.ServiceEnabled == "masked" || t.ServiceEnabled == maskedRuntime:
		kv.Value, kv.State, kv.Note = masked, component.ValueBad, t.Service
	case t.Active != "active":
		kv.Value, kv.State = off, component.ValueBad
	case t.Enabled != "enabled":
		kv.Value, kv.State = offRestart, component.ValueWarn
	default:
		kv.Value = on
	}
	return kv
}

// aptRows are Debian's, Ubuntu's and Proxmox VE's rows: the package, each
// APT::Periodic value and the file that sets it (aptconf), the timers,
// what the origins allow (aptUpdates), and unattended-upgrade's restarts
// where it restarts the host and is installed (not on Proxmox VE).
func aptRows(h reading) []component.KeyValue {
	if h.AptErr != nil {
		rows := []component.KeyValue{{Key: screen.UpdatesUpgradesKey, Value: cantRead, State: component.ValueUnknown},
			{Key: screen.UpdatesListsKey, Value: cantRead, State: component.ValueUnknown}}
		if kv, ok := aptUpdates(h); ok {
			rows = append(rows, kv)
		}
		if kv, ok := lastRunRow(h.Run); ok {
			rows = append(rows, kv)
		}
		return rows
	}
	pkg := component.KeyValue{Key: screen.UpdatesPackageKey, Value: installed}
	switch h.Package {
	case detect.No:
		pkg.Value, pkg.State = notInstalled, component.ValueBad
	case detect.Unknown:
		pkg.Value, pkg.State = cantRead, component.ValueUnknown
	}
	rows := []component.KeyValue{pkg}
	if v, file, ok := h.Apt.Value(keyEnable); ok && v != "" && strings.Trim(v, "0") == "" {
		rows = append(rows, component.KeyValue{Key: screen.UpdatesPeriodicKey, Value: off, State: component.ValueBad, Note: noteBy + path.Base(file)})
	}
	for _, kv := range []struct{ key, name string }{{screen.UpdatesUpgradesKey, keyUpgrade}, {screen.UpdatesListsKey, keyLists}} {
		v, file, set := h.Apt.Value(kv.name)
		val, note := interval(v, file, set)
		row := component.KeyValue{Key: kv.key, Value: val, Note: note}
		if val == off {
			row.State = component.ValueBad
		}
		if set && h.Changed != "" && file == h.Changed {
			row.Note, row.State = noteChanged, component.ValueWarn // the item names the file
		}
		rows = append(rows, row)
	}
	rows = append(rows, timerRow(screen.UpdatesUpTimerKey, h.Upgrade), timerRow(screen.UpdatesLsTimerKey, h.Lists))
	if kv, ok := aptUpdates(h); ok {
		rows = append(rows, kv)
	}
	if v := h.AptRestarts(); v != "" && h.Package == detect.Yes { // as dnf's, where the package is installed
		rows = append(rows, component.KeyValue{Key: screen.UpdatesRebootKey, Value: v, State: component.ValueWarn, Note: updatesctl.NoteByUnattended})
	}
	if kv, ok := lastRunRow(h.Run); ok {
		rows = append(rows, kv)
	}
	if h.PVE {
		rows = append(rows, component.KeyValue{Key: screen.UpdatesPVEKey, Value: byHand, Note: noteFullUp})
	}
	return rows
}

// aptUpdates is the Updates row: what the origins allow (Reading.Class),
// Can't read where the origins are not read; none where the package is
// not installed or no origin is allowed (the status row says so).
func aptUpdates(h reading) (component.KeyValue, bool) {
	kv := component.KeyValue{Key: screen.UpdatesTypeKey}
	switch {
	case h.Package == detect.No:
		return kv, false
	case h.OriginsErr != nil:
		kv.Value, kv.State = cantRead, component.ValueUnknown
		return kv, true
	}
	switch h.Class() {
	case updatesctl.ClassSecurity:
		kv.Value = securityOnly
	case updatesctl.ClassPoint:
		kv.Value = pointReleases
	case updatesctl.ClassAll:
		kv.Value = allUpdates
	case updatesctl.ClassCustom:
		kv.Value = custom
	default:
		return kv, false
	}
	return kv, true
}

// tri says t: yes, no, or Can't read.
func tri(t detect.Tri, yes, no string) (string, component.ValueState) {
	switch t {
	case detect.Yes:
		return yes, component.ValuePlain
	case detect.No:
		return no, component.ValueBad
	}
	return cantRead, component.ValueUnknown
}

// apkRows are Alpine's rows, from alpine.ReadUpdates and alpine.OtherJobs;
// the Updates row after crond, which runs apk-cron's script.
func apkRows(h reading) []component.KeyValue {
	if h.UpdatesErr != nil {
		return []component.KeyValue{{Key: screen.UpdatesApkCronKey, Value: cantRead, State: component.ValueUnknown}}
	}
	u := h.Updates
	pv, ps := tri(u.Package, installed, notInstalled)
	rows := []component.KeyValue{{Key: screen.UpdatesApkCronKey, Value: pv, State: ps}}
	switch u.Script {
	case alpine.ScriptInstalled:
		rows = append(rows, component.KeyValue{Key: screen.UpdatesScriptKey, Value: inPlace, Note: alpine.Script})
	case alpine.ScriptOther:
		rows = append(rows, component.KeyValue{Key: screen.UpdatesScriptKey, Value: notRun, State: component.ValueBad, Note: alpine.Script})
	}
	crond := component.KeyValue{Key: screen.UpdatesCrondKey}
	switch u.Crond {
	case alpine.CrondStarted:
		crond.Value = running
	case alpine.CrondStopped, alpine.CrondCrashed:
		crond.Value, crond.State = stopped, component.ValueBad
	case alpine.CrondMissing:
		crond.Value, crond.State = notInstalled, component.ValueBad
	default:
		crond.Value, crond.State = cantRead, component.ValueUnknown
	}
	switch u.Runlevel {
	case detect.Yes:
		crond.Note = noteBoot
	case detect.No:
		crond.Note = noteNoBoot
	}
	rows = append(rows, crond)
	if u.Package == detect.Yes { // apk-cron's script runs apk -U upgrade
		rows = append(rows, component.KeyValue{Key: screen.UpdatesTypeKey, Value: allUpdates})
	}
	if kv, ok := lastRunRow(h.Run); ok {
		rows = append(rows, kv)
	}
	if u.Legacy == alpine.LegacyHardn {
		rows = append(rows, component.KeyValue{Key: screen.UpdatesLegacyKey, Value: originMain, State: component.ValueWarn, Note: path.Base(alpine.LegacyScript)})
	}
	switch {
	case h.JobsErr != nil:
		rows = append(rows, component.KeyValue{Key: screen.UpdatesOthersKey, Value: cantRead, State: component.ValueUnknown})
	case len(h.Jobs) > 0:
		var names []string
		for _, j := range h.Jobs {
			names = append(names, j.Name)
		}
		rows = append(rows, component.KeyValue{Key: screen.UpdatesOthersKey, Value: strings.Join(names, ", "), Note: noteUseCrond})
	}
	return rows
}

// dnfRows are Rocky Linux's and AlmaLinux's rows, from dnfauto.Read: the
// package, then, where it is installed, the install timer, the updates
// automatic.conf's upgrade_type asks for, and its restarts where it asks
// for any; Can't read for each fact not read.
func dnfRows(h reading) []component.KeyValue {
	u := h.DnfUpdates
	pv, ps := tri(u.Package, installed, notInstalled)
	rows := []component.KeyValue{{Key: screen.UpdatesDnfAutoKey, Value: pv, State: ps}}
	if u.Package != detect.Yes {
		return rows
	}
	tm, ok := u.Applies() // the timer the check reads: dnf-automatic.timer where it installs updates
	if !ok {
		tm = u.Install
	}
	t := component.KeyValue{Key: screen.UpdatesInTimerKey, Note: tm.Name}
	switch {
	case tm.Err != nil || tm.Active == "" || tm.Enabled == "":
		t.Value, t.State = cantRead, component.ValueUnknown
	case tm.Enabled == "masked" || tm.Enabled == maskedRuntime:
		t.Value, t.State = masked, component.ValueBad
	case tm.On():
		t.Value = on
	case tm.Active == "active":
		t.Value, t.State = offRestart, component.ValueWarn
	case tm.Enabled == "enabled":
		// Stopped, not "Starts after restart": the status row above says
		// that, and the unit's name would not fit beside it.
		t.Value, t.State = stopped, component.ValueWarn
	default:
		t.Value, t.State = off, component.ValueBad
	}
	typ := component.KeyValue{Key: screen.UpdatesTypeKey, Note: noteBy + path.Base(dnfauto.Conf)}
	switch {
	case u.ConfErr != nil:
		typ.Value, typ.State, typ.Note = cantRead, component.ValueUnknown, ""
	case u.UpgradeType == dnfauto.Security:
		typ.Value = securityOnly
	default:
		typ.Value = allUpdates
	}
	if u.ConfErr == nil && h.Changed == dnfauto.Conf {
		typ.Note, typ.State = noteChanged, component.ValueWarn // the item names the file
	}
	rows = append(rows, t, typ)
	if v := updatesctl.RebootValue(u.Reboot); v != "" {
		rows = append(rows, component.KeyValue{Key: screen.UpdatesRebootKey, Value: v, State: component.ValueWarn, Note: updatesctl.NoteByConf})
	}
	if kv, ok := lastRunRow(h.Run); ok {
		rows = append(rows, kv)
	}
	return rows
}

// lastRunRow is the Last Run row (gallery-last-run.md): the last run's
// age by the host's calendar day, "Failed" before it in the warning
// colour where that run failed, an overdue age or Never in the warning
// colour; none where it was not read (the tool not installed). No note.
func lastRunRow(a updatesctl.RunAge) (component.KeyValue, bool) {
	kv := component.KeyValue{Key: screen.UpdatesLastRunKey}
	switch a.Kind {
	case updatesctl.RunNone:
		return kv, false
	case updatesctl.RunUnread:
		kv.Value, kv.State = cantRead, component.ValueUnknown
	case updatesctl.RunNever:
		kv.Value = never
	case updatesctl.RunFailed:
		kv.Value, kv.State = fmt.Sprintf(failedAt, strings.ToLower(ago(a.Days))), component.ValueWarn
	default:
		kv.Value = ago(a.Days)
	}
	if a.Overdue {
		kv.State = component.ValueWarn
	}
	return kv, true
}

// ago says days: Today, Yesterday, or "3 days ago".
func ago(days int) string {
	switch days {
	case 0:
		return today
	case 1:
		return ydayRun
	}
	return fmt.Sprintf(daysAgo, days)
}

// notes are the review's lines beyond the change, the control's (Notes),
// a warning where the control marks one.
func notes(ns []updatesctl.Note) []component.KeyValue {
	var out []component.KeyValue
	for _, n := range ns {
		kv := component.KeyValue{Key: n.Key, Value: n.Value, Note: n.Note}
		if n.Warn {
			kv.State = component.ValueWarn
		}
		out = append(out, kv)
	}
	return out
}
