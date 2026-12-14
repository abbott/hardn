package host

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
)

// RunLog appends one entry per command to a writer. Every line of an entry
// starts with "run <n>: ", so entries of commands that overlap stay apart:
//
//	run 3: $ ufw allow 2020/tcp
//	run 3: stdin: 12 bytes (not logged)
//	run 3: | Rule added
//	run 3: exit 0
//
// A RunQuiet's output is two byte counts instead of its lines (EndQuiet). The
// header is written before the command starts, the output and the exit
// line after it ends. Logging is best effort: a failing writer never stops a
// command (a rollback must still run on a full disk); the first write error is
// kept for Err. A RunLog is safe for concurrent use.
type RunLog struct {
	mu  sync.Mutex
	w   io.Writer
	seq int
	err error
}

// NewRunLog returns a RunLog writing to w; nil discards.
func NewRunLog(w io.Writer) *RunLog {
	if w == nil {
		w = io.Discard
	}
	return &RunLog{w: w}
}

// Begin writes the header of a new entry and returns its number. stdinLen is
// the length of the command's stdin, or -1 when it has none.
func (l *RunLog) Begin(argv []string, stdinLen int) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	var b bytes.Buffer
	fmt.Fprintf(&b, "run %d: $ %s\n", l.seq, FormatArgv(argv))
	if stdinLen >= 0 {
		fmt.Fprintf(&b, "run %d: stdin: %d bytes (not logged)\n", l.seq, stdinLen)
	}
	l.write(b.Bytes())
	return l.seq
}

// End writes the output and outcome of entry id. err is Run's error.
func (l *RunLog) End(id int, res Result, err error) { l.end(id, res, err, outputLines) }

// EndQuiet is End for a RunQuiet: the output as two byte counts, stdout's and
// stderr's, never its lines:
//
//	run 4: $ dnf -q repoquery --installed
//	run 4: stdout: 157204 bytes, stderr: 0 bytes (not logged)
//	run 4: exit 0
//
// After an overrun (ErrOutputLimit) the counts are of the bytes kept, at
// most the cap together.
func (l *RunLog) EndQuiet(id int, res Result, err error) { l.end(id, res, err, quietCounts) }

// EndNotStarted is End for a command that never started (not found, ctx
// already done, a RunQuiet cap of 0 or less): the outcome line alone, with no
// output and no byte counts, as there was nothing to count. err is not nil.
//
//	run 5: $ dnf -q repoquery --installed
//	run 5: not run or not finished: host: "dnf": not in /usr/sbin:/usr/bin:/sbin:/bin: command not found
func (l *RunLog) EndNotStarted(id int, err error) {
	l.end(id, Result{ExitCode: -1}, err, notStarted)
}

// endKind is how end writes an entry's output.
type endKind int

const (
	outputLines endKind = iota // Run's: every line of Combined
	quietCounts                // RunQuiet's: two byte counts
	notStarted                 // a command that never started: nothing
)

func (l *RunLog) end(id int, res Result, err error, kind endKind) {
	var b bytes.Buffer
	switch {
	case kind == notStarted:
	case kind == quietCounts:
		fmt.Fprintf(&b, "run %d: stdout: %d bytes, stderr: %d bytes (not logged)\n", id, len(res.Stdout), len(res.Stderr))
	case len(res.Combined) > 0:
		for _, line := range strings.Split(strings.TrimSuffix(string(res.Combined), "\n"), "\n") {
			fmt.Fprintf(&b, "run %d: | %s\n", id, line)
		}
	}
	switch {
	case err == nil:
		fmt.Fprintf(&b, "run %d: exit %d\n", id, res.ExitCode)
	case isExit(err):
		fmt.Fprintf(&b, "run %d: exit %d (%v)\n", id, res.ExitCode, err)
	default:
		fmt.Fprintf(&b, "run %d: not run or not finished: %v\n", id, err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.write(b.Bytes())
}

// Err returns the first error the writer returned, if any.
func (l *RunLog) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

func (l *RunLog) write(p []byte) {
	if _, err := l.w.Write(p); err != nil && l.err == nil {
		l.err = err
	}
}

func isExit(err error) bool {
	var xe *ExitError
	return errors.As(err, &xe)
}

// FormatArgv renders argv with one space between elements. An element is
// quoted (Go syntax) when it is empty or holds anything a shell would split
// or interpret, so the element boundaries stay unambiguous; nothing is ever
// passed to a shell.
func FormatArgv(argv []string) string {
	parts := make([]string, len(argv))
	for i, a := range argv {
		if a == "" || strings.ContainsAny(a, " \t\n\r\"'\\|&;<>()$`*?[]#~{}!") {
			parts[i] = strconv.Quote(a)
		} else {
			parts[i] = a
		}
	}
	return strings.Join(parts, " ")
}

// TailLines returns the last n lines of out, without their line endings
// ("\n" or "\r\n"); nil when out is empty or n <= 0.
func TailLines(out []byte, n int) []string {
	if len(out) == 0 || n <= 0 {
		return nil
	}
	lines := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	for i, l := range lines {
		lines[i] = strings.TrimSuffix(l, "\r")
	}
	return lines
}
