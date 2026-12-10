package main

// The wirings of refactor plan P3, next/p3-output, that cmd/hardn owes
// (since next/p3-confirm-cleanup, hardn confirm's clean-up links pkg/output
// and the engine, confirm.go, and since slice 2's unit (d), -g and the DNS
// screen, engine.go and dns.go; since next/p3-startup, the audit log,
// audit below):
//   - §3.17's deprecation warning (approved 2026-10-17) for a bool
//     permitRootLogin, printed to stderr once, when the configuration loads;
//   - no colour codes from hardn confirm and hardn rollback (<id>,
//     --abandon, --boot) when their output is not a terminal: the Debian 13
//     and Ubuntu 26.04 VM runs found escape codes in the journal
//     (_internal/docs/engineering/safety/vmtest.md §4.9). Since decision 5 (a) of
//     _internal/docs/engineering/engine/legacy-left.md their lines are console lines (say),
//     rendered for stderr, which is plain off a colour terminal.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine/drift"
	"github.com/abbott/hardn/pkg/engine/header"
	"github.com/abbott/hardn/pkg/engine/logview"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/hangup"
	"github.com/abbott/hardn/pkg/host/revert"
	"github.com/abbott/hardn/pkg/output"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/term"
)

// auditPath is the audit log's path (output.AuditPath), and auditHost the
// host it is written on, given the run's: that host itself. Seams for the
// tests.
var (
	auditPath = output.AuditPath
	auditHost = func(run host.System) host.System { return run }
)

// audit appends run's record to the audit log (docs/reference/output.md
// §4) through sys, the host the run planned and applied on: one line for
// each engine run, a flag's or a screen's change, whatever its outcome (a
// plan alone, a refusal, an apply, its rollback, one declined or
// interrupted), once it is reported and before hardn may end on a signal
// (endControls); hardn confirm's and hardn rollback's own records are
// auditRevert's. Only the operations reach it, so never --help,
// --version, a usage error or the non-root refusal. The run's version and
// hostname, and c's deprecations, are filled in where the run has none,
// so that the line holds what a JSON document of the run would. A record
// not written is said as a warning on stderr, with its code; it never
// fails the run nor changes its exit status. output.Append runs without
// the run's cancellation, so an interrupted run is recorded too.
func audit(sys host.System, c *config.Config, run output.Run) {
	sys = auditHost(sys)
	auditAppend(context.Background(), sys, output.NewRecord(documentRun(sys, c, run), revertNow()))
}

// documentRun is run with what its document holds filled in where the run
// has none: hardn's version, sys's hostname (auditHostname) and c's
// deprecations, from the file they were read from. The audit record's
// (audit), and --output json's document (reportControls).
func documentRun(sys host.System, c *config.Config, run output.Run) output.Run {
	if run.HardnVersion == "" {
		run.HardnVersion = Version
	}
	if run.Hostname == "" {
		run.Hostname = auditHostname(context.Background(), sys)
	}
	if c != nil && run.Deprecations == nil {
		run.Deprecations, run.ConfigPath = c.Deprecations(), c.Path()
	}
	return run
}

// withBaseline is run with whether the host has a baseline of hardn
// check's (drift.Kept: one Lstat), for a run that applied its plan, so that
// its report says to accept the host again (_internal/docs/engineering/engine/design-check.md,
// decision 2). Any other run is returned as it is, nothing looked at.
func withBaseline(ctx context.Context, sys host.System, run output.Run) output.Run {
	if run.Mode == output.ModeApply && run.Result != nil && run.Err == nil {
		run.Baseline = drift.Kept(context.WithoutCancel(ctx), sys, checkOpts)
	}
	return run
}

// auditHostname is sys's hostname, as the header reads it; "" when not read.
func auditHostname(ctx context.Context, sys host.System) string {
	data, err := sys.ReadFile(ctx, header.HostnameFile)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// auditAppend appends rec to the audit log through sys; a record not
// written is a warning on stderr, with its code, and so is a log that
// could not be rotated first, its record written all the same.
func auditAppend(ctx context.Context, sys host.System, rec output.Record) {
	var notRotated *output.RotateError
	switch err := output.Append(ctx, sys, auditPath, rec); {
	case errors.As(err, &notRotated):
		sayWarning("%v", notRotated)
	case err != nil:
		sayWarning("This run is not in the audit log (%s): %v", output.CodeOf(err), err)
	}
}

// revertWho is who runs hardn confirm or hardn rollback, for its audit
// record: the user who ran hardn through sudo or doas (SUDO_USER,
// DOAS_USER: sudoers.Invoker's variables), root otherwise, which
// revertPreflight has established; and the session, read from sys
// (revert.ReadSession), with why it is not established.
type revertWho struct {
	user    string
	session revert.Session
	err     error
}

// readRevertWho is the revertWho of this hardn, its session read from sys.
func readRevertWho(ctx context.Context, sys host.System) revertWho {
	s, err := revert.ReadSession(ctx, sys, revertGetenv, revertPID())
	return whoOf(s, err)
}

// whoOf is the revertWho of session s, read with err.
func whoOf(s revert.Session, err error) revertWho {
	user := "root"
	for _, k := range []string{"SUDO_USER", "DOAS_USER"} {
		if v := revertGetenv(k); v != "" {
			user = v
			break
		}
	}
	return revertWho{user: user, session: s, err: err}
}

// auditRevert appends the record of a hardn confirm or hardn rollback
// (<id>, --abandon, --boot) to the audit log through sys, the host it ran
// on (docs/reference/output.md §4.1): who ran it (who, or read from sys
// when nil), the change's id and how it ended, a refusal and a failure
// included. As audit, a record not written is a warning and changes
// nothing else. A change id that is not one is a usage error: no record,
// as for every usage error, and nothing read.
func auditRevert(sys host.System, who *revertWho, run output.RevertRun) {
	if errors.Is(run.Err, revert.ErrID) {
		return
	}
	ctx := context.Background()
	if who == nil {
		w := readRevertWho(ctx, sys)
		who = &w
	}
	sys = auditHost(sys)
	run.HardnVersion, run.Hostname = Version, auditHostname(ctx, sys)
	run.User, run.Session, run.SessionErr = who.user, who.session, who.err
	auditAppend(ctx, sys, output.NewRevertRecord(run, revertNow()))
}

// auditRan is a screen's Options.Ran: each change's run, once its flow has
// ended, appended to the audit log (audit).
func auditRan(sys host.System, c *config.Config) func(output.Run) {
	return func(run output.Run) { audit(sys, c, run) }
}

// stderrEnv is the render environment of stderr: a seam for the tests.
var stderrEnv = func() term.Env { return streamEnv(os.Stderr) }

// termStdout and termStderr are hardn's stdout and stderr as cmd/hardn
// writes to them, its console lines (say) among them: through
// hangup.Writer (terminalWriter), one each, so that once a
// hangup is caught (hangup.Seen) what hardn writes there is dropped, and
// a write blocked on a terminal nothing reads any more is given up on
// (since next/s3-hangup; the maintainer, 2026-10-28: "Make hardn stop
// writing to its terminal once a hangup is caught"; cmd-engine.md §2.6).
// The legacy menus' own fmt.Print calls write to os.Stdout itself; no
// hangup is caught while they run.
var (
	termStdout = terminalWriter(os.Stdout)
	termStderr = terminalWriter(os.Stderr)
)

// terminalWriter is f through hangup.Writer, unless f is a regular file
// (hardn -g > report.txt): a write to a file never waits on a reader, and
// what hardn writes there after a hangup is still read, so it is kept. A
// pipe, a terminal or the null device goes through it. A terminal is inside
// the output frame (frame.go) too.
func terminalWriter(f *os.File) io.Writer {
	var w io.Writer = f
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		w = hangup.Writer(f)
	}
	if frameTerminal(f) {
		return framed{outFrame, w}
	}
	return w
}

// warnDeprecations prints the configuration's values read in a deprecated
// form (§3.17: a bool permitRootLogin) to stderr, as warnings through
// pkg/ui, with the file they were read from. The root command calls it
// once, right after the configuration loads; it is the one warning of
// them (pkg/output's documents carry them as findings, and its Emit does
// not warn again). A logFile naming another path than the one hardn writes
// is one too (decision 6 (a); gallery-system-details.md §6's words), and
// so is each key nothing
// reads set to a value (slices 4, 6 and 8, decisions 8, 9 (a) and 4 (a),
// and the legacy-left unit: notUsed). sudoNoPassword is one of those since
// adminNoPassword replaced it (the maintainer, 2026-11-11): false warns,
// and true, the old default every saved file holds, does not.
func warnDeprecations(c *config.Config) {
	if w := loadWarnings(c); w != "" {
		_, _ = io.WriteString(stderrEnv().Writer(stderr), w)
	}
}

// loadWarnings is what warnDeprecations says for c, rendered for stderr; "" when
// nothing.
func loadWarnings(c *config.Config) string {
	var retired []string
	if p := logview.Elsewhere(c.LogFile); p != "" {
		retired = append(retired, fmt.Sprintf(logFileNotUsed, p))
	}
	for _, key := range notUsed(c) {
		retired = append(retired, fmt.Sprintf(keyNotUsed, key))
	}
	if note := allowedUsersNote(c); note != "" {
		retired = append(retired, note)
	}
	return deprecationWarnings(stderrEnv(), c.Path(), c.Deprecations(), retired...)
}

// The notes of sshAllowedUsers, said for this release where the file sets
// it (_internal/docs/engineering/engine/design-allowed-users.md, B1): the key was retired, "isn't
// used", from slice 6 until 2026-11-28, so a file may hold a list nobody
// meant for this host. A list that is not valid says why instead.
const (
	allowedUsersUsed    = "hardn.yml's sshAllowedUsers is used again: see SSH, Allowed users"
	allowedUsersInvalid = "hardn.yml's sshAllowedUsers isn't used: %s"
)

// allowedUsersNote is the note of c's sshAllowedUsers; "" where the file
// c was read from sets none.
func allowedUsersNote(c *config.Config) string {
	if !c.FileSets(config.AllowedUsersKey) || len(c.SshAllowedUsers) == 0 {
		return ""
	}
	if _, err := c.SshAllowedUsers.Resolve(); err != nil {
		return fmt.Sprintf(allowedUsersInvalid, strings.TrimPrefix(err.Error(), config.ErrAllowedUsers.Error()+": "))
	}
	return allowedUsersUsed
}

// permitRootLogin has no note of its own at start
// (_internal/docs/engineering/engine/design-root-login-key.md §5): hardn reads no sshd at start,
// so it could not tell a host already at the file's value. Run All's plan
// is the notice.

// logFileNotUsed is decision 6 (a)'s warning, and the Logs screen's row.
const logFileNotUsed = "hardn.yml's logFile, %s, isn't used"

// keyNotUsed is said once for each key of notUsed: refactor plan slice 6's
// decision 9 (a) (gallery-ssh.md §5, adopted 2026-11-03) for the SSH
// settings, and slice 8's decision 4 (a) (gallery-runall.md §5, adopted
// 2026-11-04) for ufwAllowedPorts, enableAppArmor and enableLynis, and
// slice 4's decision 8 (gallery-firewall.md §5, adopted 2026-11-01) for
// the two ufw policies. Since
// slice 8 nothing reads them, Run All included, so the words name no
// screen (slice 6's were "isn't used by SSH Login or -d").
const keyNotUsed = "hardn.yml's %s isn't used"

// notUsed are the keys of c that nothing in hardn reads and that hold a
// value other than the old default: the keys Config has
// no field for (config.Retired, read from the file's own keys):
// sshKeyPath, the ufw policies,
// ufwAllowedPorts, enableAppArmor, enableLynis, the keys the legacy
// package, sources and localization code read, logsconfig, and
// sudoNoPassword. A value equal to the
// default never warns: origin/main's SaveConfig writes the defaults into
// every file it saves, so it is hardn's, not the file's. permitRootLogin
// is read: Run All sets root login to its value
// (_internal/docs/engineering/engine/design-root-login-key.md, decision 1), so it warns no more.
// sshListenAddress is read again too
// (_internal/docs/engineering/engine/design-ssh-listen-address.md), with no line at start.
// sshPort, SSH Login's port form's default and Run All's, never warns.
// sshConfigFile is retired (Retired): a path other than its old default
// warns.
func notUsed(c *config.Config) []string { return c.Retired() }

// deprecationWarnings renders deps as one Warning callout, a line for each
// after the file path it was read from (component.Messages: a run of
// warnings, its title once), then each of retired, a line naming hardn.yml
// itself, for stderr; "" when there are none.
func deprecationWarnings(env term.Env, path string, deps []config.Deprecation, retired ...string) string {
	var run component.Messages
	for _, d := range deps {
		text := d.String()
		if path != "" {
			text = path + ": " + text
		}
		run = append(run, component.Message{Kind: component.MessageWarn, Text: text})
	}
	for _, text := range retired {
		run = append(run, component.Message{Kind: component.MessageWarn, Text: text})
	}
	out := run.Render(component.NewCtx(env))
	if out == "" {
		return ""
	}
	return out + "\n"
}
