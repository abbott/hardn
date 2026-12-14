package packages

import (
	"context"
	"path"
	"sync"
	"sync/atomic"

	"github.com/abbott/hardn/pkg/host"
)

// DnfNoWait makes dnf exit 200 where another dnf holds its lock, rather
// than wait for it (exit_on_lock, default False: dnf.conf(5)). Every dnf
// command hardn runs carries it: a lock held by another program
// (dnf-automatic, a person's dnf) fails at once, as not established,
// rather than holding the screen.
const DnfNoWait = "--setopt=exit_on_lock=True"

// dnfLock is hardn's own dnf lock, one in the process: a slot taken for
// the duration of each dnf command hardn runs (LockDnf), so that two of
// hardn's commands never meet on dnf's lock. On rocky9-test-113
// (2026-12-14) the status pass's needs-restarting -r exited 200 while the
// CVE check's dnf -C reads, started beside the main menu seconds before,
// were running.
var dnfLock = make(chan struct{}, 1)

// LockDnf waits for hardn's own dnf lock and returns its unlock, which
// may be called more than once. A ctx done first, or done already, is
// ctx's error, nothing taken, and a no-op unlock. A caller holds it only
// around one dnf command, never while it takes it again.
func LockDnf(ctx context.Context) (unlock func(), err error) {
	if err := ctx.Err(); err != nil {
		return func() {}, err
	}
	select {
	case dnfLock <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-dnfLock }) }, nil
	case <-ctx.Done():
		return func() {}, ctx.Err()
	}
}

// IsDnf reports whether argv runs dnf, the commands LockDnf serialises:
// its program's base name is dnf ("dnf", "/usr/bin/dnf").
func IsDnf(argv []string) bool { return len(argv) > 0 && path.Base(argv[0]) == "dnf" }

// RunLocked runs argv through sys under run, holding hardn's own dnf lock
// for the command where argv is dnf's (IsDnf); any other command runs as
// it is. The wait for the lock is ctx's, the command's run's: an install
// waits with its caller's ctx and runs under its own bound (Execute). A
// ctx done before the lock is taken runs nothing and is ctx's error.
func RunLocked(ctx, run context.Context, sys host.System, argv []string) (host.Result, error) {
	if !IsDnf(argv) {
		return sys.Run(run, argv[0], argv[1:]...)
	}
	unlock, err := LockDnf(ctx)
	if err != nil {
		return host.Result{}, err
	}
	defer unlock()
	return sys.Run(run, argv[0], argv[1:]...)
}

// changeCount counts the dnf commands hardn has run that may change the
// installed packages (RunChange): an install, a removal, a rollback's dnf
// undo.
var changeCount atomic.Uint64

// DnfChanges is the count of dnf commands hardn has run, in this process,
// that may change the installed packages. An answer read from the packages
// (header's needs-restarting -r) is kept with the count it was read at,
// and is not given again once the count has moved on. It moves while
// hardn's own dnf lock is held, so a read holding the lock sees every
// change that has run.
func DnfChanges() uint64 { return changeCount.Load() }

// RunChange is RunLocked for a command that may change the installed
// packages: where argv is dnf's, it counts the change (DnfChanges) once
// the command has run, whatever its result, before the lock is released.
func RunChange(ctx, run context.Context, sys host.System, argv []string) (host.Result, error) {
	res, _, err := runChange(ctx, run, sys, argv)
	return res, err
}

// runChange is RunChange; ran is false where the command was not started,
// hardn's own dnf lock not taken (the error is ctx's).
func runChange(ctx, run context.Context, sys host.System, argv []string) (res host.Result, ran bool, err error) {
	if !IsDnf(argv) {
		res, err = sys.Run(run, argv[0], argv[1:]...)
		return res, true, err
	}
	unlock, err := LockDnf(ctx)
	if err != nil {
		return host.Result{}, false, err
	}
	defer unlock()
	defer changeCount.Add(1)
	res, err = sys.Run(run, argv[0], argv[1:]...)
	return res, true, err
}
