package updates

import (
	"context"
	"strings"
	"time"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/dnfauto"
)

// Rocky Linux's and AlmaLinux's last run (gallery-last-run.md §4, read on
// rocky9 and rocky10 on 2026-11-19): the journal of the service the timer
// dnfauto.Read reports on starts, systemd's own lines about it. Each run is
// systemd's "Starting ...", then "Finished ..." (exit 0) or "...: Failed
// with result 'exit-code'." (exit 1: an unreachable repository); systemd
// 252 names the unit's Description where 257 names the unit too. systemctl show is not read: after
// a run that worked, an unreferenced unit is unloaded and its timestamps
// read empty. No run in the journal is Never.

// dnfService is the service the timer dnfauto.Read reports starts: the
// install timer's, or the plain one's where it installs (Applies); with
// neither, the install timer's, as the screen names it.
func dnfService(u dnfauto.Updates) string {
	t, ok := u.Applies()
	if !ok || t.Name == "" {
		t.Name = dnfauto.InstallTimer
	}
	return strings.TrimSuffix(t.Name, ".timer") + ".service"
}

// dnfLastRun is the last runs of the unit's journal: each result dated by
// the "Starting" before it, or by itself with none (a journal cut short).
// A run under way has no result yet, so the previous one stands. A run
// dated at or before since (updates turned on) is not a run.
func dnfLastRun(entries []journalEntry, source string, since time.Time) LastRun {
	lr := LastRun{Source: source}
	var start time.Time
	for _, e := range entries {
		at := start
		if at.IsZero() {
			at = e.At
		}
		switch {
		case starting(e.Msg):
			start = e.At
			continue
		case !at.After(since):
		case strings.HasPrefix(e.Msg, "Finished "):
			lr.Worked, lr.Failed = at, time.Time{}
		case strings.Contains(e.Msg, ": Failed with result '"):
			lr.Failed = at
		default:
			continue
		}
		start = time.Time{}
	}
	return lr
}

// readDnfRun reads svc's journal (readJournal: each line's offset its
// own), its times in loc, the host's zone; not read is Can't read.
func readDnfRun(ctx context.Context, sys host.System, loc *time.Location, svc string, since time.Time) LastRun {
	source := "journalctl _PID=1 UNIT=" + svc
	entries, err := readJournal(ctx, sys, svc)
	if err != nil {
		return LastRun{Source: source, Err: wrap(err)}
	}
	for i := range entries {
		entries[i].At = entries[i].At.In(loc)
	}
	return dnfLastRun(entries, source, since)
}
