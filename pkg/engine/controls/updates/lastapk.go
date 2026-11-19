package updates

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/abbott/hardn/pkg/host"
)

// Alpine's last run (gallery-last-run.md §4, decision 4 (b), read on
// alpine323 on 2026-11-19, apk-tools 3.0.8 and 3.0.9). apk.log records
// each apk command as typed, "Running `apk -U upgrade` at 2026-11-19
// 20:53:03" in the host's local time, then its output. apk-cron's daily
// job runs `apk -U upgrade`, which a manual one logs the same, so any apk
// command with "upgrade" counts. A run that upgrades apk-tools logs a
// second entry, "--no-self-upgrade": one run with the first. It worked
// when it ends "OK: ...", failed on "ERROR: ...". A simulation (-s) is not
// logged.
const ApkLog = "/var/log/apk.log"

// apkRunPrefix opens each entry of apk.log, and apkAt its time.
const (
	apkRunPrefix = "Running `"
	apkAt        = "` at "
	apkLayout    = time.DateTime
)

// apkRuns reads apk.log's lines, given one at a time to line, then done:
// the last run that worked and, where the last run failed, when. Times
// are local, in loc. An upgrade entry with neither result (cut short, or
// the first half of a self-upgrade with no second) decides nothing; nor
// does one at or before since (updates turned on). seen is whether an
// upgrade entry was read.
type apkRuns struct {
	loc     *time.Location
	since   time.Time
	lr      LastRun
	seen    bool
	open    bool      // an upgrade entry is being read
	at      time.Time // its time: the run's
	ok, err bool      // its results so far
}

// line takes one line of apk.log.
func (a *apkRuns) line(l string) {
	if rest, ok := strings.CutPrefix(l, apkRunPrefix); ok {
		cmd, when, ok := strings.Cut(rest, apkAt)
		at, err := time.ParseInLocation(apkLayout, when, a.loc)
		if !ok || err != nil {
			return // a line of output that happens to open so
		}
		fields := strings.Fields(cmd)
		upgrade := len(fields) > 1 && fields[0] == "apk" && slices.Contains(fields[1:], "upgrade")
		follow := upgrade && slices.Contains(fields, "--no-self-upgrade") && a.open && !a.ok && !a.err
		if !follow {
			a.end()
			a.open, a.at = upgrade, at
			a.seen = a.seen || upgrade
		}
		return
	}
	switch {
	case !a.open:
	case strings.HasPrefix(l, "OK: "):
		a.ok = true
	case strings.HasPrefix(l, "ERROR: "):
		a.err = true
	}
}

// end closes the entry being read: a failure wins over an OK line.
func (a *apkRuns) end() {
	switch {
	case !a.open, !a.at.After(a.since):
	case a.err:
		a.lr.Failed = a.at
	case a.ok:
		a.lr.Worked, a.lr.Failed = a.at, time.Time{}
	}
	a.open, a.ok, a.err = false, false, false
}

// done is the last runs read.
func (a *apkRuns) done() LastRun {
	a.end()
	a.lr.Source = ApkLog
	return a.lr
}

// apk.log's tail: the window read, and the wider one read once where the
// first holds no upgrade entry. The file itself is never read whole.
const (
	apkTail     = 64 << 10
	apkTailWide = 1 << 20
)

// readApkRun reads apk.log's tail in loc, the host's zone (ScanTail):
// its last apkTail bytes, or, where they hold no upgrade entry and the
// file is longer, its last apkTailWide. Absent or not read is Can't read
// (apk-tools 2's log is not verified, gallery-last-run.md §5).
func readApkRun(ctx context.Context, sys host.System, loc *time.Location, since time.Time) LastRun {
	var a *apkRuns
	for _, n := range []int64{apkTail, apkTailWide} {
		a = &apkRuns{loc: loc, since: since}
		fi, err := sys.ScanTail(ctx, ApkLog, n, func(l host.Line) bool {
			a.line(string(l.Text))
			return true
		})
		if err != nil {
			return LastRun{Source: ApkLog, Err: wrap(err)}
		}
		if a.seen || fi.Size() <= n {
			break
		}
	}
	return a.done()
}
