package host

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"testing"
	"time"
)

// TestRealRunQuietSeam: through the exec seam, a command run as Run runs it
// (no stdin, Run's environment), its output whole in Result and counted in the
// log; past the cap at exit 0, still an error, the output cut at the cap and
// the counts in the log those of the bytes kept. The exit code after an
// overrun means nothing (QuietRunner), so it is not looked at.
func TestRealRunQuietSeam(t *testing.T) {
	dir := t.TempDir()
	touch(t, dir, "dnf", 0o755)
	s := newSeamed(t, Options{}, []string{dir}, func(cmd *exec.Cmd) (int, error) {
		fmt.Fprint(cmd.Stdout, "kernel-6.12\n")
		fmt.Fprint(cmd.Stderr, "warn\n")
		return 0, nil
	})
	res, err := s.RunQuiet(context.Background(), 17, "dnf", "repoquery")
	if err != nil || string(res.Stdout) != "kernel-6.12\n" || string(res.Stderr) != "warn\n" {
		t.Fatalf("RunQuiet = %q, %q, %v", res.Stdout, res.Stderr, err)
	}
	if cmd := s.cmds[0]; cmd.Stdin != nil || len(cmd.Env) != 2 || cmd.Dir != "/" {
		t.Errorf("cmd: stdin %v, env %q, dir %q", cmd.Stdin, cmd.Env, cmd.Dir)
	}
	want := "run 1: $ dnf repoquery\nrun 1: stdout: 12 bytes, stderr: 5 bytes (not logged)\nrun 1: exit 0\n"
	if got := s.log.String(); got != want {
		t.Errorf("run log:\n%s\nwant:\n%s", got, want)
	}

	s.log.Reset()
	res, err = s.RunQuiet(context.Background(), 16, "dnf", "repoquery")
	if !errors.Is(err, ErrOutputLimit) || string(res.Combined) != "kernel-6.12\nwarn"[:16] {
		t.Errorf("past the cap at exit 0: %q, %v", res.Combined, err)
	}
	want = "run 2: $ dnf repoquery\n" +
		"run 2: stdout: 12 bytes, stderr: 4 bytes (not logged)\n" +
		"run 2: not run or not finished: host: run dnf repoquery: cap 16 bytes: output past the cap\n"
	if got := s.log.String(); got != want {
		t.Errorf("run log:\n%s\nwant:\n%s", got, want)
	}
}

// TestRealRunQuietNotStarted: a quiet run refused before the exec seam (not
// found, a cap of 0, ctx already done) logs the outcome line and no byte
// counts, which it has not earned; the seam is never called.
func TestRealRunQuietNotStarted(t *testing.T) {
	dir := t.TempDir()
	touch(t, dir, "dnf", 0o755)
	done, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []struct {
		name    string
		ctx     context.Context
		cap     int
		argv0   string
		wantErr error
		reason  string
	}{
		{"not found", context.Background(), 1024, "rpm", ErrNotFound,
			`host: "rpm": not in ` + dir + `: command not found`},
		{"cap 0", context.Background(), 0, "dnf", fs.ErrInvalid,
			"host: run dnf repoquery: output cap 0: invalid argument"},
		{"ctx done", done, 1024, "dnf", context.Canceled,
			"host: run dnf repoquery: context canceled"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newSeamed(t, Options{}, []string{dir}, func(*exec.Cmd) (int, error) {
				t.Error("the exec seam was called")
				return 0, nil
			})
			_, err := s.RunQuiet(c.ctx, c.cap, c.argv0, "repoquery")
			if !errors.Is(err, c.wantErr) {
				t.Errorf("err = %v, want %v", err, c.wantErr)
			}
			want := "run 1: $ " + c.argv0 + " repoquery\n" +
				"run 1: not run or not finished: " + c.reason + "\n"
			if got := s.log.String(); got != want {
				t.Errorf("run log:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

// TestRealRunQuietKillsPastTheCap: a real command that ignores SIGPIPE and
// writes for ever is killed once past the cap, well inside its time.
func TestRealRunQuietKillsPastTheCap(t *testing.T) {
	sys := NewReal(Options{})
	start := time.Now()
	res, err := RunQuietBounded(context.Background(), sys, 20*time.Second, time.Second, 4096,
		"/bin/sh", "-c", "trap '' PIPE; while :; do echo xxxxxxxxxxxxxxx; done")
	if !errors.Is(err, ErrOutputLimit) || len(res.Combined) != 4096 {
		t.Errorf("err = %v, %d bytes; want ErrOutputLimit, 4096", err, len(res.Combined))
	}
	if took := time.Since(start); took > 15*time.Second {
		t.Errorf("took %v", took)
	}
}
