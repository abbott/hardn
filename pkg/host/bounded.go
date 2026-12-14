package host

import (
	"context"
	"fmt"
	"time"
)

// RunBounded runs name through sys under limit, and returns at limit plus grace
// whether or not the command has ended, the error then wrapping ctx's. For a
// read a person waits for. host.Real kills the command when ctx is done, but its
// Wait returns only once the process has gone, and one stuck in the kernel on a
// hung pool or mount cannot go (os/exec's Cmd.Wait), so past grace the command
// is left behind, a goroutine waiting on it.
func RunBounded(ctx context.Context, sys System, limit, grace time.Duration, name string, args ...string) (Result, error) {
	return bounded(ctx, limit, grace, name, args, func(ctx context.Context) (Result, error) {
		return sys.Run(ctx, name, args...)
	})
}

// RunQuietBounded is RunBounded for RunQuiet: the command's output is logged
// as byte counts and capped at maxOutput (QuietRunner), its time bounded as
// RunBounded bounds it. A sys that is not a QuietRunner runs nothing and logs
// nothing: the error wraps ErrNotQuiet. The CVE check's dnf reads.
func RunQuietBounded(ctx context.Context, sys System, limit, grace time.Duration, maxOutput int, name string, args ...string) (Result, error) {
	q, ok := sys.(QuietRunner)
	if !ok {
		argv := append([]string{name}, args...)
		return Result{Argv: argv, ExitCode: -1}, fmt.Errorf("host: %s: %T: %w", FormatArgv(argv), sys, ErrNotQuiet)
	}
	return bounded(ctx, limit, grace, name, args, func(ctx context.Context) (Result, error) {
		return q.RunQuiet(ctx, maxOutput, name, args...)
	})
}

// bounded is run under limit, returning at limit plus grace; see RunBounded.
func bounded(ctx context.Context, limit, grace time.Duration, name string, args []string, run func(context.Context) (Result, error)) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	type answer struct {
		res Result
		err error
	}
	done := make(chan answer, 1)
	go func() {
		res, err := run(ctx)
		done <- answer{res, err}
	}()
	select {
	case a := <-done:
		return a.res, a.err
	case <-ctx.Done():
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case a := <-done:
		return a.res, a.err
	case <-timer.C:
		argv := append([]string{name}, args...)
		return Result{Argv: argv, ExitCode: -1}, fmt.Errorf("host: %s did not end: %w", FormatArgv(argv), ctx.Err())
	}
}
