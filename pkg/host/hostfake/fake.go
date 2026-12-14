// Package hostfake is a recording, in-memory host.System for tests, in the
// style of the legacy interfaces.MockCommander and MockFileSystem: commands
// answer from a script keyed by argv, and every call is recorded in order.
// Unlike MockCommander, a command nothing scripted fails with ErrUnscripted,
// so a check a test forgot to script cannot read as a pass.
//
// Its file system keeps modes, owners and symlinks, and follows the os
// package's rules for them (a contract test runs the same cases against
// host.Real in a temporary directory), so tests of the safety primitives see
// the hazards a real host has: a write through a symlink, a rename over one,
// a chown or chmod that would follow one. Its guarded operations (see
// host.System) follow a symlink on the way only from a directory owned by
// root, the user the fake acts as, and writable by neither group nor others.
// Nothing here touches the machine.
//
// The fake has no umask, no hard links, no permission checks (it acts as
// root) and no setuid, setgid or sticky bits; ".." in a symlink target is
// resolved lexically. Paths must be absolute and must not end in a slash:
// either is refused with fs.ErrInvalid, where a host may accept them. Where
// the fake departs from a host, it fails where the host would not, never the
// other way round.
package hostfake

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"sync"

	"github.com/abbott/hardn/pkg/host"
)

// ErrUnscripted: Run was given a command no Respond entry matches and the
// fake has no Handler.
var ErrUnscripted = errors.New("unscripted command")

// Response is a scripted outcome of one command.
type Response struct {
	Stdout   string
	Stderr   string
	ExitCode int // non-zero makes Run return *host.ExitError
	// Err, when set, is returned as it is, as the legacy mocks return
	// theirs; it models a command that could not run (ExitCode -1 unless
	// set).
	Err error
	// PID is the process id StartDetached returns; 0 gives the next of a
	// counter from 1000. Stdout, Stderr and ExitCode mean nothing there: a
	// detached process is not waited for.
	PID int
}

// Call is one recorded call.
type Call struct {
	Op       string   // run, start-detached, run-interactive, read, read-nofollow, scan-lines, scan-tail, read-at, stat, lstat, readdir, mkdir, remove, removeall, rename, readlink, resolve-symlink, chmod, chown, write-atomic, write-in-place, append, rotate, lock, unlock, lookup-user, lookup-group
	Argv     []string // run, start-detached, run-interactive
	Stdin    []byte   // run: nil for Run, the input for RunInput
	Quiet    int      // run: RunQuiet's output cap; 0 for Run and RunInput
	Env      []string // run-interactive: the whole environment (host.InteractiveEnv)
	ExitCode int      // run, run-interactive
	PID      int      // start-detached
	Path     string   // file operations and lookups
	To       string   // rename
	Data     []byte   // writes, append's data, lock's holder
	Mode     fs.FileMode
	UID, GID int // chown, write-atomic
	Err      error
}

// String renders c on one line, for test failure messages.
func (c Call) String() string {
	var b strings.Builder
	b.WriteString(c.Op + " ")
	switch c.Op {
	case "run", "start-detached":
		b.WriteString(host.FormatArgv(c.Argv))
		if c.Stdin != nil {
			fmt.Fprintf(&b, " <stdin %d bytes>", len(c.Stdin))
		}
		if c.Quiet != 0 {
			fmt.Fprintf(&b, " <quiet, cap %d bytes>", c.Quiet)
		}
	case "run-interactive":
		b.WriteString(host.FormatArgv(c.Argv))
		fmt.Fprintf(&b, " <env %s>", host.FormatArgv(c.Env))
	case "rename":
		b.WriteString(c.Path + " -> " + c.To)
	case "write-atomic":
		fmt.Fprintf(&b, "%s %04o %d:%d %d bytes", c.Path, uint32(c.Mode.Perm()), c.UID, c.GID, len(c.Data))
	case "write-in-place", "append":
		fmt.Fprintf(&b, "%s %04o %d bytes", c.Path, uint32(c.Mode.Perm()), len(c.Data))
	case "mkdir", "chmod":
		fmt.Fprintf(&b, "%s %04o", c.Path, uint32(c.Mode.Perm()))
	case "chown":
		fmt.Fprintf(&b, "%s %d:%d", c.Path, c.UID, c.GID)
	default:
		b.WriteString(c.Path)
	}
	switch {
	case c.Err != nil:
		b.WriteString(": error: " + c.Err.Error())
	case c.Op == "run", c.Op == "run-interactive":
		fmt.Fprintf(&b, ": exit %d", c.ExitCode)
	case c.Op == "start-detached":
		fmt.Fprintf(&b, ": pid %d", c.PID)
	}
	return b.String()
}

// System is the fake. The zero value is not usable; call New. It is safe for
// concurrent use.
type System struct {
	// Handler, when set, answers a command no script entry matches; stdin is
	// nil for Run. Set it before the first call. It runs without the fake's
	// lock held, so it may call the fake (Entry, AddFile) to model the
	// command's effect; calls it makes are recorded before the run, which is
	// recorded when it finishes. Without a Handler an unscripted command
	// fails with ErrUnscripted; a Handler returning Response{} gives
	// MockCommander's empty success instead.
	Handler func(argv []string, stdin []byte) Response

	mu     sync.Mutex
	nodes  map[string]*node
	users  map[string]host.User
	groups map[string]host.Group
	script map[string][]Response
	calls  []Call
	log    *host.RunLog
	tail   int
	pid    int            // the last process id StartDetached made up
	locks  map[*node]bool // the files Lock holds, as the kernel holds an open file's lock
}

var _ host.LegacySystem = (*System)(nil)

// New returns a fake with an empty root directory and no accounts.
func New(opts host.Options) *System {
	return &System{
		nodes:  map[string]*node{"/": {mode: fs.ModeDir | 0o755}},
		users:  map[string]host.User{},
		groups: map[string]host.Group{},
		script: map[string][]Response{},
		locks:  map[*node]bool{},
		log:    host.NewRunLog(opts.RunLog),
		tail:   opts.Tail(),
	}
}

func argvKey(argv []string) string { return strings.Join(argv, "\x00") }

// Respond scripts the outcome of the command name args. Responses for one
// argv are used in order; the last one repeats.
func (s *System) Respond(r Response, name string, args ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := argvKey(append([]string{name}, args...))
	s.script[k] = append(s.script[k], r)
}

// AddUser adds a user account for LookupUser.
func (s *System) AddUser(u host.User) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.users[u.Name] = u
}

// AddGroup adds a group for LookupGroup.
func (s *System) AddGroup(g host.Group) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.groups[g.Name] = g
}

// ResetCalls forgets every call so far: for a model that builds a host's
// state through the host itself, so that Calls and Runs then hold only
// what the code under test does.
func (s *System) ResetCalls() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = nil
}

// Calls returns every call so far, in order.
func (s *System) Calls() []Call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Call(nil), s.calls...)
}

// Runs returns the argv of every command run so far, in order.
func (s *System) Runs() [][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var runs [][]string
	for _, c := range s.calls {
		if c.Op == "run" {
			runs = append(runs, c.Argv)
		}
	}
	return runs
}

func (s *System) record(c Call) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, c)
}

// Run answers from the script, then the Handler; see host.System.
func (s *System) Run(ctx context.Context, name string, args ...string) (host.Result, error) {
	return s.run(ctx, nil, name, args)
}

// RunInput is Run with stdin, which is recorded and passed to the Handler.
func (s *System) RunInput(ctx context.Context, stdin []byte, name string, args ...string) (host.Result, error) {
	if stdin == nil {
		stdin = []byte{}
	}
	return s.run(ctx, stdin, name, args)
}

func (s *System) run(ctx context.Context, stdin []byte, name string, args []string) (host.Result, error) {
	argv := append([]string{name}, args...)
	stdinLen := -1
	if stdin != nil {
		stdinLen = len(stdin)
	}
	id := s.log.Begin(argv, stdinLen)
	res, err := s.answer(ctx, argv, bytes.Clone(stdin), 0)
	s.log.End(id, res, err)
	s.record(Call{Op: "run", Argv: argv, Stdin: bytes.Clone(stdin), ExitCode: res.ExitCode, Err: err})
	return res, err
}

var _ host.QuietRunner = (*System)(nil)

// RunQuiet answers as Run does, stdin nil, logged as host.Real logs it, the
// output as byte counts, and recorded as a run with Quiet set to maxOutput.
// Output past maxOutput, stdout's then stderr's (the fake's Combined order),
// is cut there, ExitCode -1 as for a command killed, and the error wraps
// host.ErrOutputLimit, as host.Real's; a maxOutput of 0 or less runs nothing
// (fs.ErrInvalid). A run that never started, as host.Real counts it, is
// logged with no byte counts (host.RunLog.EndNotStarted): one refused before
// an answer (ctx done, a bad cap or name, unscripted), or answered with an
// Err that wraps host.ErrNotFound, host.Real's "nothing runs". See
// host.QuietRunner.
func (s *System) RunQuiet(ctx context.Context, maxOutput int, name string, args ...string) (host.Result, error) {
	argv := append([]string{name}, args...)
	id := s.log.Begin(argv, -1)
	var res host.Result
	var err error
	started := false
	if maxOutput <= 0 && ctx.Err() == nil {
		res = host.Result{Argv: argv, ExitCode: -1}
		err = fmt.Errorf("host: run %s: output cap %d: %w", host.FormatArgv(argv), maxOutput, fs.ErrInvalid)
	} else {
		res, started, err = s.answerStarted(ctx, argv, nil, maxOutput)
	}
	if started && !errors.Is(err, host.ErrNotFound) {
		s.log.EndQuiet(id, res, err)
	} else {
		s.log.EndNotStarted(id, err)
	}
	s.record(Call{Op: "run", Argv: argv, Quiet: maxOutput, ExitCode: res.ExitCode, Err: err})
	return res, err
}

// answer is the scripted outcome of argv. A maxOutput above 0 caps the output,
// as RunQuiet does.
func (s *System) answer(ctx context.Context, argv []string, stdin []byte, maxOutput int) (host.Result, error) {
	res, _, err := s.answerStarted(ctx, argv, stdin, maxOutput)
	return res, err
}

// answerStarted is answer, and whether a Response was found to answer with:
// false when argv was refused before (ctx done, a bad name, unscripted).
func (s *System) answerStarted(ctx context.Context, argv []string, stdin []byte, maxOutput int) (host.Result, bool, error) {
	res := host.Result{Argv: argv, ExitCode: -1}
	if err := ctx.Err(); err != nil {
		return res, false, fmt.Errorf("host: run %s: %w", host.FormatArgv(argv), err)
	}
	if err := checkName(argv[0]); err != nil {
		return res, false, err
	}
	r, ok := s.next(argv)
	switch {
	case !ok && s.Handler == nil:
		return res, false, fmt.Errorf("hostfake: %s: %w", host.FormatArgv(argv), ErrUnscripted)
	case !ok:
		r = s.Handler(append([]string(nil), argv...), stdin)
	}
	res, err := s.respond(argv, r, maxOutput)
	return res, true, err
}

// respond is the outcome of argv answered with r; see answer.
func (s *System) respond(argv []string, r Response, maxOutput int) (host.Result, error) {
	res := host.Result{Argv: argv, ExitCode: -1}
	if maxOutput > 0 && len(r.Stdout)+len(r.Stderr) > maxOutput {
		out := r.Stdout + r.Stderr
		res.Stdout = []byte(out[:min(len(r.Stdout), maxOutput)])
		res.Stderr = []byte(out[len(res.Stdout):maxOutput])
		res.Combined = []byte(out[:maxOutput])
		res.Tail = host.TailLines(res.Combined, s.tail)
		return res, fmt.Errorf("host: run %s: cap %d bytes: %w", host.FormatArgv(argv), maxOutput, host.ErrOutputLimit)
	}
	res.Stdout, res.Stderr = []byte(r.Stdout), []byte(r.Stderr)
	res.Combined = []byte(r.Stdout + r.Stderr)
	res.ExitCode = r.ExitCode
	res.Tail = host.TailLines(res.Combined, s.tail)
	switch {
	case r.Err != nil:
		if r.ExitCode == 0 {
			res.ExitCode = -1
		}
		return res, r.Err
	case r.ExitCode != 0:
		return res, &host.ExitError{Argv: argv, ExitCode: r.ExitCode, Tail: res.Tail, Err: exitStatus(r.ExitCode)}
	}
	return res, nil
}

// checkName refuses the command names host.Real refuses before it looks for
// a file: an empty name and a relative path. The fake has no executables, so
// it cannot refuse a name host.Real would not find in host.SearchPath.
func checkName(name string) error {
	switch {
	case name == "":
		return fmt.Errorf("host: empty command name: %w", host.ErrNotFound)
	case strings.Contains(name, "/") && !strings.HasPrefix(name, "/"):
		return fmt.Errorf("host: %q: relative command path refused: %w", name, host.ErrNotFound)
	}
	return nil
}

// exitStatus is the error behind a scripted non-zero exit. Its text is
// os/exec's for an exit code, so the legacy adapter, which unwraps a
// host.ExitError, shows the same text over the fake as over host.Real.
type exitStatus int

func (e exitStatus) Error() string { return "exit status " + strconv.Itoa(int(e)) }

// next pops the scripted response for argv; the last one stays.
func (s *System) next(argv []string) (Response, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := argvKey(argv)
	q := s.script[k]
	if len(q) == 0 {
		return Response{}, false
	}
	if len(q) > 1 {
		s.script[k] = q[1:]
	}
	return q[0], true
}

// StartDetached answers from the script, then the Handler, as Run does, and
// starts nothing: a Response's Err is returned; otherwise it returns the
// Response's PID, or the next of a counter from 1000. The Handler gets stdin
// nil. Recorded as start-detached, and logged as host.Real logs it.
func (s *System) StartDetached(ctx context.Context, name string, args ...string) (int, error) {
	argv := append([]string{name}, args...)
	id := s.log.Begin(argv, -1)
	pid, err := s.detach(ctx, argv)
	s.log.Detached(id, pid, err)
	s.record(Call{Op: "start-detached", Argv: argv, PID: pid, Err: err})
	return pid, err
}

func (s *System) detach(ctx context.Context, argv []string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("host: start %s: %w", host.FormatArgv(argv), err)
	}
	if err := checkName(argv[0]); err != nil {
		return 0, err
	}
	r, ok := s.next(argv)
	switch {
	case !ok && s.Handler == nil:
		return 0, fmt.Errorf("hostfake: %s: %w", host.FormatArgv(argv), ErrUnscripted)
	case !ok:
		r = s.Handler(append([]string(nil), argv...), nil)
	}
	if r.Err != nil {
		return 0, r.Err
	}
	if r.PID != 0 {
		return r.PID, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pid < 1000 {
		s.pid = 999
	}
	s.pid++
	return s.pid, nil
}

// RunInteractive runs nothing: it answers from the script, then the Handler,
// as Run does, stdin nil, and is recorded as run-interactive with the whole
// environment host.Real would give it, and logged as host.Real logs it. It has
// no terminal to ask about, so it does not refuse off one.
func (s *System) RunInteractive(ctx context.Context, env []string, name string, args ...string) error {
	argv := append([]string{name}, args...)
	id := s.log.Begin(argv, -1)
	res, err := s.answer(ctx, argv, nil, 0)
	s.log.End(id, res, err)
	s.record(Call{Op: "run-interactive", Argv: argv, Env: host.InteractiveEnv(env), ExitCode: res.ExitCode, Err: err})
	return err
}

// LookupUser finds an account added with AddUser.
func (s *System) LookupUser(ctx context.Context, name string) (host.User, error) {
	s.mu.Lock()
	u, ok := s.users[name]
	s.mu.Unlock()
	var err error
	switch {
	case ctx.Err() != nil:
		err = fmt.Errorf("host: lookup user %q: %w", name, ctx.Err())
	case !ok:
		err = fmt.Errorf("host: lookup user %q: %w", name, host.ErrUnknownUser)
	}
	s.record(Call{Op: "lookup-user", Path: name, Err: err})
	if err != nil {
		return host.User{}, err
	}
	return u, nil
}

// LookupGroup finds a group added with AddGroup.
func (s *System) LookupGroup(ctx context.Context, name string) (host.Group, error) {
	s.mu.Lock()
	g, ok := s.groups[name]
	s.mu.Unlock()
	var err error
	switch {
	case ctx.Err() != nil:
		err = fmt.Errorf("host: lookup group %q: %w", name, ctx.Err())
	case !ok:
		err = fmt.Errorf("host: lookup group %q: %w", name, host.ErrUnknownGroup)
	}
	s.record(Call{Op: "lookup-group", Path: name, Err: err})
	if err != nil {
		return host.Group{}, err
	}
	return g, nil
}
