package header_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/engine/header"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/packages"
	"github.com/abbott/hardn/pkg/output"
)

// dnfRuns counts the dnf commands f ran.
func dnfRuns(f *hostfake.System) int {
	n := 0
	for _, argv := range f.Runs() {
		if packages.IsDnf(argv) {
			n++
		}
	}
	return n
}

// TestRebootDnfLock: needs-restarting -r runs holding hardn's own dnf lock,
// which the CVE check's reads beside the main menu hold too (they made it
// exit 200 on rocky9-test-113, 2026-12-14). Its wait for the lock is
// bounded, with or without a last answer: past the bound a last answer is
// given again; with none, the source is not established for that pass and
// nothing is kept, so the next pass runs it. A cancelled wait is ctx's,
// and exit 200, another program's dnf holding dnf's own lock, is still not
// established. Not parallel: it holds the process's lock.
func TestRebootDnfLock(t *testing.T) {
	defer header.SetRestartingWait(20 * time.Millisecond)()
	header.ForgetRestarting()
	defer header.ForgetRestarting()
	ctx := context.Background()
	rocky := rocky102()
	pending := rocky.restartingAnswer(hostfake.Response{Stdout: rebootLines, ExitCode: 1})

	if r := read(t, rocky).Reboot; r.Pending != detect.No || r.Err != nil {
		t.Fatalf("first read: %v %v, want No", r.Pending, r.Err)
	}

	unlock, err := packages.LockDnf(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sys, f := pending.build()
	if r := header.Read(ctx, sys, pending.facts).Reboot; r.Pending != detect.No || r.Err != nil || dnfRuns(f) != 0 {
		t.Errorf("lock held: %v %v, %d dnf runs; want the last answer, No, and none", r.Pending, r.Err, dnfRuns(f))
	}

	// No last answer: a ctx far longer than the bound waits the bound
	// only, and the pass is not established, with nothing kept.
	header.ForgetRestarting()
	sys, f = pending.build()
	lctx, lcancel := context.WithTimeout(ctx, time.Minute)
	defer lcancel()
	start := time.Now()
	r := header.Read(lctx, sys, pending.facts).Reboot
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("no last answer: the read took %v while the lock was held, want the bound", took)
	}
	if r.Pending != detect.Unknown || output.CodeOf(r.Err) != "TIMED_OUT" || !strings.Contains(r.Err.Error(), "hardn's own dnf read was running") || dnfRuns(f) != 0 {
		t.Errorf("no last answer, lock held: %v %v, %d dnf runs; want Unknown, TIMED_OUT, none", r.Pending, r.Err, dnfRuns(f))
	}
	if r.Unknown != header.UnknownPassing {
		t.Errorf("no last answer, lock held: kind %d, want passing", r.Unknown)
	}
	sys, f = pending.build()
	if r := header.Read(ctx, sys, pending.facts).Reboot; r.Pending != detect.Unknown || dnfRuns(f) != 0 {
		t.Errorf("again, lock held: %v %v; want Unknown again, nothing kept from the pass before", r.Pending, r.Err)
	}
	unlock()
	sys, f = pending.build()
	if r := header.Read(ctx, sys, pending.facts).Reboot; r.Pending != detect.Yes || dnfRuns(f) != 1 {
		t.Errorf("lock free: %v %v, %d dnf runs; want Yes, one", r.Pending, r.Err, dnfRuns(f))
	}

	unlock, err = packages.LockDnf(ctx)
	if err != nil {
		t.Fatal(err)
	}
	header.ForgetRestarting()
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	sys, f = pending.build()
	r = header.Read(cctx, sys, pending.facts).Reboot
	if r.Pending != detect.Unknown || output.CodeOf(r.Err) != "CANCELLED" || dnfRuns(f) != 0 {
		t.Errorf("cancelled wait: %v %v, %d dnf runs; want Unknown, CANCELLED, none", r.Pending, r.Err, dnfRuns(f))
	}
	unlock()

	if r := read(t, rocky).Reboot; r.Pending != detect.No {
		t.Fatalf("a last answer again: %v %v", r.Pending, r.Err)
	}
	locked := rocky.restartingAnswer(hostfake.Response{ExitCode: 200})
	if r := read(t, locked).Reboot; r.Pending != detect.Unknown || output.CodeOf(r.Err) != "DETECT_UNRECOGNISED" || r.Unknown != header.UnknownPassing {
		t.Errorf("exit 200 from another program's dnf: %v %v kind %d, want Unknown, DETECT_UNRECOGNISED, passing", r.Pending, r.Err, r.Unknown)
	}
}

// TestRebootAfterPackageChange: a dnf command of hardn's that may change
// the packages (packages.RunChange: Execute, ExecuteRemove, a rollback's
// dnf undo) drops the last answer, so the next pass reads again rather
// than give an answer from before it: with the lock held past the bound
// that pass is not established, never the old No. A command that only
// reads (packages.RunLocked) keeps it. Not parallel: it holds the
// process's lock.
func TestRebootAfterPackageChange(t *testing.T) {
	defer header.SetRestartingWait(20 * time.Millisecond)()
	header.ForgetRestarting()
	defer header.ForgetRestarting()
	ctx := context.Background()
	rocky := rocky102()
	pending := rocky.restartingAnswer(hostfake.Response{Stdout: rebootLines, ExitCode: 1})
	install := []string{"dnf", "install", "-y", packages.DnfNoWait, "firewalld"}
	simulate := []string{"dnf", "install", "--assumeno", packages.DnfNoWait, "firewalld"}

	if r := read(t, rocky).Reboot; r.Pending != detect.No {
		t.Fatalf("first read: %v %v, want No", r.Pending, r.Err)
	}
	other, of := rocky.build()
	of.Respond(hostfake.Response{}, simulate[0], simulate[1:]...)
	of.Respond(hostfake.Response{}, install[0], install[1:]...)
	of.Respond(hostfake.Response{}, "systemctl", "daemon-reload")
	if _, err := packages.RunLocked(ctx, ctx, other, simulate); err != nil {
		t.Fatal(err)
	}
	if r := lockedRead(t, pending); r.Pending != detect.No {
		t.Errorf("after a read of dnf's: %v %v, want the last answer, No", r.Pending, r.Err)
	}

	before := packages.DnfChanges()
	if _, err := packages.RunChange(ctx, ctx, other, install); err != nil {
		t.Fatal(err)
	}
	if packages.DnfChanges() != before+1 {
		t.Fatalf("an install counted %d changes, want 1", packages.DnfChanges()-before)
	}
	if r := lockedRead(t, pending); r.Pending != detect.Unknown || output.CodeOf(r.Err) != "TIMED_OUT" {
		t.Errorf("after an install, lock held: %v %v; want Unknown, TIMED_OUT, not the answer from before it", r.Pending, r.Err)
	}
	sys, f := pending.build()
	if r := header.Read(ctx, sys, pending.facts).Reboot; r.Pending != detect.Yes || dnfRuns(f) != 1 {
		t.Errorf("after an install, lock free: %v %v, %d dnf runs; want Yes, one", r.Pending, r.Err, dnfRuns(f))
	}

	before = packages.DnfChanges()
	if _, err := packages.RunChange(ctx, ctx, other, []string{"systemctl", "daemon-reload"}); err != nil {
		t.Fatal(err)
	}
	if packages.DnfChanges() != before {
		t.Errorf("a command not dnf's counted as a package change")
	}
}

// lockedRead reads s's header while hardn's own dnf lock is held: only a
// last answer can be given.
func lockedRead(t *testing.T, s site) header.Reboot {
	t.Helper()
	unlock, err := packages.LockDnf(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	sys, f := s.build()
	r := header.Read(context.Background(), sys, s.facts).Reboot
	if n := dnfRuns(f); n != 0 {
		t.Errorf("lock held: %d dnf runs, want none", n)
	}
	return r
}

// TestRebootLockWaitPassing pins what needsRestarting's pass rests on
// when its wait for hardn's own dnf lock ends: LockDnf's error is its
// ctx's alone, context.DeadlineExceeded past the bound and
// context.Canceled for a read cancelled, each a passing unknown
// (unknownOf), never a lasting one. Not parallel: it holds the process's
// lock.
func TestRebootLockWaitPassing(t *testing.T) {
	unlock, err := packages.LockDnf(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	bound, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	cancelled, cancel2 := context.WithCancel(context.Background())
	cancel2()
	for name, ctx := range map[string]context.Context{"past the bound": bound, "cancelled": cancelled} {
		_, err := packages.LockDnf(ctx)
		if err == nil || err != ctx.Err() || !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
			t.Errorf("%s: LockDnf = %v, want ctx's error alone (%v)", name, err, ctx.Err())
		}
		if k := header.UnknownOf(fmt.Errorf("dnf needs-restarting -r: not run, hardn's own dnf read was running: %w", err)); k != header.UnknownPassing || k.Lasting() {
			t.Errorf("%s: kind %d, want passing", name, k)
		}
	}
}
