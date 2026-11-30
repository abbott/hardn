package updates

import (
	"context"
	"fmt"
	"time"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/aptconf"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/dnfauto"
	"github.com/abbott/hardn/pkg/host/revert"
)

// The Last Run row (_internal/docs/engineering/engine/gallery-last-run.md, adopted 2026-11-19):
// when the automatic upgrade run last ran and whether it worked, read from
// what the run leaves (§4, checked on the lab hosts): apt's upgrade-stamp
// and apt-daily-upgrade.service's start (lastapt.go), apk.log on Alpine
// (lastapk.go), the service's journal on Rocky Linux and AlmaLinux
// (lastdnf.go). Each family's reader is pure over what it read; the clock
// is the control's (Records.Now), in the host's own zone (/etc/localtime,
// hostZone). Only what ran after updates were turned on counts (onSince).

// The Last Run findings: the main menu's line under Auto Updates
// (decision 3 (a)), never a risk factor.
const (
	// CodeLastRunFailed: updates are on, and the last automatic upgrade
	// run ended in an error (on Ubuntu, or the last list refresh did).
	CodeLastRunFailed = "UPDATES_LAST_RUN_FAILED"
	// CodeLastRunOverdue: updates are on, and no run has worked for longer
	// than the run's interval plus one day (with none, since hardn's
	// record).
	CodeLastRunOverdue = "UPDATES_LAST_RUN_OVERDUE"
)

// The findings' details, the main menu's words.
const (
	DetailLastRunFailed = "last run failed"
	detailNoRunIn       = "no run in %d days"
)

// LastRun is what the family's reader read of the last runs: the last run
// that worked (zero for none), the last run where it failed (zero where
// the last run did not fail), what was read (Source), or why nothing was
// (Err: neither source read).
type LastRun struct {
	Worked, Failed time.Time
	Source         string
	Err            error
}

// RunKind is what the Last Run row says.
type RunKind uint8

const (
	RunNone   RunKind = iota // not read: the tool is not installed, so no row
	RunUnread                // Can't read
	RunNever                 // no run recorded
	RunWorked                // the last run worked
	RunFailed                // the last run failed
)

// RunAge is the Last Run row as of a day: what it says, the calendar days
// since the run it names (for Never, since hardn's record; -1 with none),
// and whether it is overdue. On is whether updates are on (the check's
// Configured or Partial), which the main menu's line needs.
type RunAge struct {
	Kind    RunKind
	Days    int
	Overdue bool
	On      bool
}

// Age is lr on now's calendar day, in now's zone (decisions 1 (a) and 2
// (a)): every is the run's interval in days (0: not established, so never
// overdue), on whether updates are on, active whether the timer that
// starts the run is (apt's upgrade timer, dnf's, apk-cron's crond), record
// the time of hardn's record (zero for none). A failed run wins; a run
// that worked is overdue, with the timer active, past every plus one day;
// Never is overdue past the same span from hardn's record, and with no
// record never.
func (lr LastRun) Age(now time.Time, every int, on, active bool, record time.Time) RunAge {
	a := RunAge{On: on, Days: -1}
	switch {
	case !lr.Failed.IsZero():
		a.Kind, a.Days = RunFailed, Days(lr.Failed, now)
	case !lr.Worked.IsZero():
		a.Kind, a.Days = RunWorked, Days(lr.Worked, now)
	case lr.Err != nil:
		a.Kind = RunUnread
		return a
	default:
		a.Kind = RunNever
		if !record.IsZero() {
			a.Days = Days(record, now)
		}
	}
	a.Overdue = a.Kind != RunFailed && active && every > 0 && a.Days > every+1
	return a
}

// Days is the calendar days from t to now in now's zone: 0 the same day,
// 1 the day before; a time after now is 0.
func Days(t, now time.Time) int {
	y1, m1, d1 := t.In(now.Location()).Date()
	y2, m2, d2 := now.Date()
	n := int(time.Date(y2, m2, d2, 0, 0, 0, 0, time.UTC).Sub(time.Date(y1, m1, d1, 0, 0, 0, 0, time.UTC)).Hours() / 24)
	return max(n, 0)
}

// Finding is the main menu's line, as a finding of source: failed, or
// overdue, with updates on; none otherwise.
func (a RunAge) Finding(source string) (engine.Finding, bool) {
	switch {
	case !a.On:
	case a.Kind == RunFailed:
		return engine.Finding{Code: CodeLastRunFailed, Detail: DetailLastRunFailed, Source: source}, true
	case a.Overdue:
		return engine.Finding{Code: CodeLastRunOverdue, Detail: fmt.Sprintf(detailNoRunIn, a.Days), Source: source}, true
	}
	return engine.Finding{}, false
}

// WithClock is c on the clock now (engine.Clocked): the record's clock,
// Records.Now, which the last run's age counts from too.
func (c Auto) WithClock(now func() time.Time) engine.Control {
	c.Records.Now = now
	return c
}

// now is the control's clock: Records.Now, else time.Now.
func (c Auto) now() time.Time {
	if c.Records.Now != nil {
		return c.Records.Now()
	}
	return time.Now()
}

// recordTime is the time of the record's last entry, as Turned on by says
// it; zero for none.
func recordTime(rec *revert.ControlRecord) time.Time {
	if rec == nil || len(rec.Entries) == 0 {
		return time.Time{}
	}
	return rec.Entries[len(rec.Entries)-1].Time
}

// LocalTime is the host's zone, as its programs read it.
const LocalTime = "/etc/localtime"

// hostZone is the host's zone, from LocalTime's TZif data (read through
// sys, not the process's own); UTC where it is absent or not read.
func hostZone(ctx context.Context, sys host.System) *time.Location {
	data, err := sys.ReadFile(ctx, LocalTime)
	if err != nil {
		return time.UTC
	}
	loc, err := time.LoadLocationFromTZData(LocalTime, data)
	if err != nil {
		return time.UTC
	}
	return loc
}

// onSince is when updates were turned on: the later of hardn's record's
// time and, on apt, the mtime of file, which sets APT::Periodic::
// Unattended-Upgrade ("" not known); zero where neither is known. A run
// at or before it is not a run.
func onSince(ctx context.Context, sys host.System, rec *revert.ControlRecord, file string) time.Time {
	since := recordTime(rec)
	if file != "" {
		if t, err := mtime(ctx, sys, file); err == nil && t.After(since) {
			since = t
		}
	}
	return since
}

// checked is what the Last Run reading takes from the check, or from the
// screen's reading: apt's APT::Periodic::Unattended-Upgrade (set false for
// unset; aptOK false where not read) and the file that sets it ("" not
// known), dnfauto.Read's reading, and whether the timer that starts the
// run is active (apt's upgrade timer, the timer dnfauto's Applies names,
// apk-cron's crond started).
type checked struct {
	upgrade, upgradeFile string
	set, aptOK           bool
	dnf                  dnfauto.Updates
	active               bool
}

// readLastRun reads the family's last run as of now, counting what ran
// after since, and its interval in days: apt's from APT::Periodic::
// Unattended-Upgrade (not established with aptOK false), apk-cron's and
// dnf-automatic's daily; dnf the timer dnfauto.Read reports.
func readLastRun(ctx context.Context, sys host.System, f detect.Facts, now, since time.Time, ch checked) (LastRun, int) {
	switch {
	case f.Platform.Distro == detect.DistroAlpine:
		return readApkRun(ctx, sys, now.Location(), since), 1
	case f.Platform.Distro.EL():
		return readDnfRun(ctx, sys, now.Location(), dnfService(ch.dnf), since), 1
	}
	iv, ok := parseAptInterval(ch.upgrade, ch.set)
	ok = ok && ch.aptOK
	return readAptRun(ctx, sys, now, since, iv, ok), iv.days(ok)
}

// lastRun reads the last run on the control's clock in the host's zone,
// and the row it gives, on whether updates are on.
func (c Auto) lastRun(ctx context.Context, sys host.System, f detect.Facts, ch checked, rec *revert.ControlRecord, on bool) (LastRun, RunAge) {
	now := c.now().In(hostZone(ctx, sys))
	lr, every := readLastRun(ctx, sys, f, now, onSince(ctx, sys, rec, ch.upgradeFile), ch)
	return lr, lr.Age(now, every, on, ch.active, recordTime(rec))
}

// dnfActive is whether the timer dnfauto's Applies names is active.
func dnfActive(u dnfauto.Updates) bool {
	t, ok := u.Applies()
	return ok && t.Active == "active"
}

// lastRunFinding is Check's: the last run read where updates are on, and
// its line. A run not read gives none. On apt the file that sets
// APT::Periodic::Unattended-Upgrade is read as the screen reads it
// (aptconf.Read), for when updates were turned on.
func (c Auto) lastRunFinding(ctx context.Context, sys host.System, f detect.Facts, st engine.Status, ch checked, rec *revert.ControlRecord) (engine.Finding, bool) {
	if st.State != engine.Configured && st.State != engine.Partial {
		return engine.Finding{}, false
	}
	if f.Platform.Distro != detect.DistroAlpine && !f.Platform.Distro.EL() {
		if cfg, err := aptconf.Read(ctx, sys, dumpArgs[1:]...); err == nil {
			_, ch.upgradeFile, _ = cfg.Value(keyUpgrade)
		}
	}
	if f.Platform.Distro.EL() {
		ch.active = dnfActive(ch.dnf)
	}
	lr, age := c.lastRun(ctx, sys, f, ch, rec, true)
	return age.Finding(lr.Source)
}
