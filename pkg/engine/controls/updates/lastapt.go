package updates

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
)

// apt's last run (gallery-last-run.md §4, read on deb13 and ubuntu26 on
// 2026-11-19). apt.systemd.daily touches upgrade-stamp only when
// unattended-upgrade exits 0, so its mtime is the last run that worked. A
// run of apt-daily-upgrade.service that started while the run was due
// (check_stamp's whole days against APT::Periodic::Unattended-Upgrade),
// with the stamp still older than that start, failed: unattended-upgrade
// ended in an error, or apt.systemd.daily stopped before it (dpkg's lock:
// the service succeeds, the log has no line). Ubuntu's Post-Invoke-Success
// hook touches update-success-stamp only when apt-get update fetched every
// list; the refresh is dated by the start of the apt-daily.service run
// that last touched update-stamp (the last start at or before its mtime:
// the timer starts the service twice a day, and a start not due touches
// nothing), and failed where update-success-stamp is older than that
// start. Only what ran after updates were turned on counts (since).
// unattended-upgrades.log is not read: it is detail only.
const (
	UpgradeStamp       = "/var/lib/apt/periodic/upgrade-stamp"
	UpdateStamp        = "/var/lib/apt/periodic/update-stamp"
	UpdateSuccessStamp = "/var/lib/apt/periodic/update-success-stamp"
)

// aptInterval is APT::Periodic::Unattended-Upgrade as check_stamp reads
// it: off (unset, or "0": never run), else due once secs have passed
// between the stamp's day and the run's, at midnight in the host's zone
// (0: at every start: "always", "0d", "00").
type aptInterval struct {
	off  bool
	secs int64
}

// parseAptInterval reads v as check_stamp does: unset and "0" are off;
// "always" every start; a decimal with no unit (days) or one of s, m, h
// and d. ok is false for another form, which apt.systemd.daily's shell
// arithmetic does not rank.
func parseAptInterval(v string, set bool) (aptInterval, bool) {
	switch {
	case !set, v == "0":
		return aptInterval{off: true}, true
	case v == "always":
		return aptInterval{}, true
	}
	unit := map[byte]int64{'s': 1, 'm': 60, 'h': 3600, 'd': 86400}
	n, mult := v, int64(86400)
	if m, ok := unit[v[len(v)-1]]; ok {
		n, mult = v[:len(v)-1], m
	}
	if !decimal(n) || len(n) > 9 {
		return aptInterval{}, false
	}
	var secs int64
	for _, r := range n {
		secs = secs*10 + int64(r-'0')
	}
	return aptInterval{secs: secs * mult}, true
}

// days is the interval the row's age is held to: whole days, at least one
// (the timer starts the service daily); 0 where off or not established.
func (iv aptInterval) days(ok bool) int {
	if !ok || iv.off {
		return 0
	}
	return max(1, int((iv.secs+86399)/86400))
}

// due is check_stamp at a start of the service: whether the run was due,
// with the stamp's mtime (zero: no stamp, so due).
func (iv aptInterval) due(stamp, at time.Time) bool {
	switch {
	case iv.off:
		return false
	case iv.secs == 0, stamp.IsZero():
		return true
	}
	midnight := func(t time.Time) int64 {
		y, m, d := t.In(at.Location()).Date()
		return time.Date(y, m, d, 0, 0, 0, 0, at.Location()).Unix()
	}
	s, now := midnight(stamp), midnight(at)
	return s > now+86400 || now-s >= iv.secs // a stamp a day or more ahead is removed and run again
}

// aptFacts are what the apt reader read: upgrade-stamp's mtime (zero
// where absent), the last start of apt-daily-upgrade.service (zero for
// none or not read), whether the interval is established; on a host with
// update-success-stamp (Ubuntu's hook), it and the start of the
// apt-daily.service run that last touched update-stamp (Success: both
// read); and when updates were turned on (Since, zero where not known).
type aptFacts struct {
	Upgrade, Start  time.Time
	Interval        aptInterval
	IntervalOK      bool
	Success         bool
	SuccessAt, List time.Time
	Since           time.Time
}

// aptLastRun is the last run of f, counting only what ran after f.Since:
// the stamp's time worked; failed at the last start when it was due and
// the stamp is older than it; failed at the refresh's start when
// update-success-stamp is older than it. The later failure counts, and the
// source is the stamp it was read from: update-success-stamp for a failed
// refresh (seen on ubuntu26, 2026-11-20), upgrade-stamp otherwise.
func aptLastRun(f aptFacts) LastRun {
	lr := LastRun{Source: UpgradeStamp}
	if f.Upgrade.After(f.Since) {
		lr.Worked = f.Upgrade
	}
	if f.IntervalOK && f.Start.After(f.Since) && f.Upgrade.Before(f.Start) && f.Interval.due(f.Upgrade, f.Start) {
		lr.Failed = f.Start
	}
	if f.Success && f.List.After(f.Since) && f.SuccessAt.Before(f.List) && f.List.After(lr.Failed) {
		lr.Failed, lr.Source = f.List, UpdateSuccessStamp
	}
	return lr
}

// readAptRun reads apt's last run as of now, in now's zone, the host's:
// the stamps' mtimes and the services' starts. upgrade-stamp not read is
// Can't read; so is the service's start not read while the stamp is due
// as of now (no stamp is due), as a run since may have failed: only a
// stamp not yet due stands without it. A refresh's start not read leaves
// the refresh's failure unread.
func readAptRun(ctx context.Context, sys host.System, now, since time.Time, iv aptInterval, ivOK bool) LastRun {
	loc := now.Location()
	f := aptFacts{Interval: iv, IntervalOK: ivOK, Since: since}
	var err error
	if f.Upgrade, err = mtime(ctx, sys, UpgradeStamp); err != nil {
		return LastRun{Source: UpgradeStamp, Err: wrap(err)}
	}
	var startErr error
	if f.Start, startErr = lastStart(ctx, sys, upgradeSvc, loc); startErr != nil {
		if !ivOK || iv.due(f.Upgrade, now) {
			return LastRun{Source: UpgradeStamp, Err: startErr} // a run since not told from none
		}
		f.Start = time.Time{}
	}
	if at, err := mtime(ctx, sys, UpdateSuccessStamp); err == nil && !at.IsZero() {
		if up, err := mtime(ctx, sys, UpdateStamp); err == nil && !up.IsZero() {
			list, err := startBy(ctx, sys, listsSvc, loc, up)
			f.Success, f.SuccessAt, f.List = err == nil, at, list
		}
	}
	return aptLastRun(f)
}

// mtime is name's modification time, zero where it is absent.
func mtime(ctx context.Context, sys host.System, name string) (time.Time, error) {
	fi, err := sys.Stat(ctx, name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return time.Time{}, nil
	case err != nil:
		return time.Time{}, err
	}
	return fi.ModTime(), nil
}

// The service's states while it runs: a oneshot service is activating
// until its process exits.
var runningStates = map[string]bool{"activating": true, "active": true, "reloading": true, "deactivating": true}

// lastStart is the last start of svc, in loc, that has ended: systemctl
// show's ExecMainStartTimestamp, since boot; else, before the first start
// since boot or while the service runs (the run under way keeps the
// previous value), the journal's last "Starting" before it. Zero for none.
func lastStart(ctx context.Context, sys host.System, svc string, loc *time.Location) (time.Time, error) {
	state, start, showErr := showService(ctx, sys, svc, loc)
	running := showErr == nil && runningStates[state]
	if showErr == nil && !running && !start.IsZero() {
		return start, nil
	}
	entries, err := readJournal(ctx, sys, svc)
	if err != nil {
		return time.Time{}, wrap(errors.Join(showErr, err))
	}
	return journalStart(entries, running), nil
}

// startBy is the last start of svc, in loc, at or before by: systemctl
// show's where it is not after by and the service has ended, else the
// journal's last "Starting" not after by. Zero for none.
func startBy(ctx context.Context, sys host.System, svc string, loc *time.Location, by time.Time) (time.Time, error) {
	state, start, showErr := showService(ctx, sys, svc, loc)
	if showErr == nil && !runningStates[state] && !start.IsZero() && !start.After(by) {
		return start, nil
	}
	entries, err := readJournal(ctx, sys, svc)
	if err != nil {
		return time.Time{}, wrap(errors.Join(showErr, err))
	}
	var last time.Time
	for _, e := range entries {
		if starting(e.Msg) && !e.At.After(by) {
			last = e.At
		}
	}
	return last, nil
}

// starting is whether msg is systemd's line for a start of the unit:
// "Starting <unit> - <Description>..." on systemd 257 and later,
// "Starting <Description>..." on 252.
func starting(msg string) bool { return strings.HasPrefix(msg, "Starting ") }

// journalStart is the last "Starting" of entries; while the service runs,
// the one before it: the last is the run under way, logged as its job
// starts (before ExecStartPre, so before ExecMainStartTimestamp).
func journalStart(entries []journalEntry, running bool) time.Time {
	var starts []time.Time
	for _, e := range entries {
		if starting(e.Msg) {
			starts = append(starts, e.At)
		}
	}
	if running && len(starts) > 0 {
		starts = starts[:len(starts)-1]
	}
	if len(starts) == 0 {
		return time.Time{}
	}
	return starts[len(starts)-1]
}

// showService runs systemctl show for svc's state and its main process's
// last start since boot, parsed in loc (parseShow).
func showService(ctx context.Context, sys host.System, svc string, loc *time.Location) (string, time.Time, error) {
	res, err := sys.Run(ctx, "systemctl", "show", "-p", "ActiveState", "-p", "ExecMainStartTimestamp", svc)
	if err != nil {
		return "", time.Time{}, err
	}
	return parseShow(res.Stdout, loc)
}

// showLayout is systemctl show's timestamp: the weekday, the date and time
// in the host's zone, and the zone's abbreviation ("Thu 2026-11-19
// 21:46:40 CET").
const showLayout = "Mon 2006-01-02 15:04:05 MST"

// parseShow reads systemctl show's ActiveState and ExecMainStartTimestamp
// (empty: no start since boot), in whatever order it prints them. The
// timestamp is in the zone systemctl runs in, which loc must be: an
// abbreviation loc does not have (but UTC) is not established, as Go
// would read it as UTC.
func parseShow(out []byte, loc *time.Location) (string, time.Time, error) {
	var state string
	var start time.Time
	seen := 0
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return "", time.Time{}, fmt.Errorf("systemctl show: line %q: %w", line, detect.ErrUnrecognised)
		}
		switch k {
		case "ActiveState":
			state, seen = v, seen+1
		case "ExecMainStartTimestamp":
			seen++
			if v == "" || v == "n/a" {
				continue
			}
			t, err := time.ParseInLocation(showLayout, v, loc)
			if name, _ := t.Zone(); err != nil || (t.Location() != loc && name != "UTC") {
				return "", time.Time{}, fmt.Errorf("systemctl show: ExecMainStartTimestamp %q, in %s: %w", v, loc, detect.ErrUnrecognised)
			}
			start = t
		}
	}
	if seen != 2 {
		return "", time.Time{}, fmt.Errorf("systemctl show: %q: %w", out, detect.ErrUnrecognised)
	}
	return state, start, nil
}

// The journal's read: systemd's own last lines about the unit (_PID=1
// UNIT=, read on systemd 252, 257 and 259: probe-journal.log), at most
// journalLines of them, each line's time with its offset (short-iso),
// whatever the host's zone; bounded as a person waits for it
// (host.RunBounded, details' bounds).
const (
	journalLines = "50"
	journalLimit = 5 * time.Second
	journalGrace = time.Second
)

// journalArgs are journalctl's for svc's lines.
func journalArgs(svc string) []string {
	return []string{"-o", "short-iso", "--no-pager", "-q", "-n", journalLines, "_PID=1", "UNIT=" + svc}
}

// readJournal reads svc's lines (journalArgs), parsed.
func readJournal(ctx context.Context, sys host.System, svc string) ([]journalEntry, error) {
	res, err := host.RunBounded(ctx, sys, journalLimit, journalGrace, "journalctl", journalArgs(svc)...)
	if err != nil {
		return nil, err
	}
	return parseJournal(res.Stdout), nil
}

// journalEntry is one message systemd itself (PID 1) logged of the unit.
type journalEntry struct {
	At  time.Time
	Msg string
}

// The short-iso times: systemd 252's offset with no colon (rocky9),
// later ones' with it.
var isoLayouts = []string{"2006-01-02T15:04:05-0700", "2006-01-02T15:04:05-07:00"}

// parseJournal reads journalctl -o short-iso: "TIME HOST IDENT: MESSAGE" a
// line, a message's further lines indented, a boot's line "-- ...". Only
// PID 1's messages are kept (systemd[1]: the unit's starts and results). A
// line in another form is skipped, the others kept.
func parseJournal(out []byte) []journalEntry {
	var es []journalEntry
	for line := range strings.SplitSeq(string(out), "\n") {
		if line == "" || strings.HasPrefix(line, "-- ") || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		f := strings.SplitN(line, " ", 4)
		if len(f) != 4 || f[2] != "systemd[1]:" {
			continue
		}
		for _, l := range isoLayouts {
			if at, err := time.Parse(l, f[0]); err == nil {
				es = append(es, journalEntry{At: at, Msg: f[3]})
				break
			}
		}
	}
	return es
}
