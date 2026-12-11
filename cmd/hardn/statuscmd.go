package main

// hardn status (_internal/docs/engineering/engine/design-status.md, adopted
// 2026-12-11, units 1 and 2): how the host stands, as the main menu shows
// it, as text or, for a program on another machine, as one JSON document.
// status.go is the main menu's status hook; this file is the command. It
// reads what the report to hand over reads (readReport), and as root
// compares the host with hardn check's baseline (checkRunOn). It writes no
// file, takes no lock, opens no log and writes no audit record.

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/abbott/hardn/pkg/output"
)

func init() { rootCmd.AddCommand(statusCmd(runHostStatus)) }

// StatusForm is what hardn status's flags ask for: the text or, with JSON,
// hardn's JSON document.
type StatusForm struct {
	JSON bool
}

// statusNoDryRun is -n's refusal, in system-details' form (sdRefused).
const statusNoDryRun = "hardn status has no dry run"

// statusFlags are the command's flags as given.
type statusFlags struct {
	output string
}

// form is the command line as a StatusForm. Root's operation flags, which
// this command would not run, are refused, and so are -n, which previews a
// change and has nothing to preview here, and any --output but json: each
// the error, for exit status 2 (output.ExitUsage). given says which flags
// were on the command line.
func (f statusFlags) form(given func(name string) bool) (StatusForm, error) {
	if err := refuseRootOperations(given, "status"); err != nil {
		return StatusForm{}, err
	}
	switch {
	case given("dry-run"):
		return StatusForm{}, fmt.Errorf(sdRefused, "-n", statusNoDryRun)
	case given("output") && f.output != "json":
		return StatusForm{}, fmt.Errorf(sdRefused, "--output "+f.output, sdUseJSON)
	}
	return StatusForm{JSON: given("output")}, nil
}

// statusCmd returns the status command, whose flags it reads and whose
// work is run's: run gets the form, or the refusal. It shows no revert
// notice (noRevertNotices): it reads, as hardn check does.
func statusCmd(run func(StatusForm, error)) *cobra.Command {
	var f statusFlags
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show how the host stands: its risk level and each control's state",
		Long: `Print how the host stands, as the main menu shows it: the risk level, each
control's state, and what lowers the level. It reads hardn.yml as hardn config
does, changes nothing and makes no network request.

It doesn't need root. As another user, what only root can read shows Unknown.

--output json prints one JSON document for a program to read: the risk level,
each control's state, the findings, the hardn.yml values hardn uses and System
Details. As root, with a baseline saved by hardn check --accept, it holds
hardn check's differences too.

It exits 0 whatever it finds. hardn check is the one that fails a cron job.

Examples (doas in place of sudo on a doas host):
  hardn status
  sudo hardn status --output json`,
		Args:             cobra.NoArgs,
		PersistentPreRun: noRevertNotices,
		Run: func(cmd *cobra.Command, _ []string) {
			run(f.form(cmd.Flags().Changed))
		},
	}
	cmd.Flags().StringVar(&f.output, "output", "", "Print the result in this format (json)")
	return cmd
}

// runHostStatus is hardn status: the form's refusal on stderr, exit status
// 2, nothing read; no root check, as system-details; hardn.yml read as the
// report to hand over reads it (readConfig: one that does not load is said,
// exit status 1); then the reading (readReport), and as root for the JSON
// document the comparison with the baseline (checkRunOn), whose refusals
// are the document's findings, never an error. The text or the document on
// stdout, exit status 0 whatever the host's state, after a warning on
// stderr as a user other than root (output.NotRootReading); an error of the reading
// or the write is said on stderr, exit status 1. Nothing is registered for
// Ctrl-C: it ends hardn by Go's default for SIGINT (130), as
// system-details', since nothing here is left half done.
func runHostStatus(form StatusForm, refused error) {
	if refuse(refused) {
		return
	}
	if form.JSON {
		outFrame.disarm() // stdout holds one document (frame.go)
	}
	c, found, ok := readConfig()
	if !ok {
		return
	}
	ctx := context.Background()
	sys := readerHost()
	facts := readerFacts(ctx, sys)
	run, h, err := readReport(ctx, sys, &facts, c)
	if err != nil {
		fmt.Fprintf(stderr, "hardn: %v\n", err)
		exit(output.ExitError)
		return
	}
	r := output.StatusRun{Run: run, Header: h, Config: c, Found: loadedFound(c, found), Time: revertNow(), Root: revertEUID() == 0}
	if u, err := lookupCurrentUser(); err == nil {
		r.User = u.Username
	}
	if !r.Root {
		// The level then counts each row only root reads as not configured,
		// so a hardened host reads Critical: say so before the report.
		sayWarning("%s", output.NotRootReading)
	}
	if form.JSON {
		if r.Root {
			cr := checkRunOn(ctx, sys, checkRunOf(ctx, sys, CheckForm{}), &facts, CheckForm{})
			r.Check = &cr
		}
		err = output.WriteJSON(engineStdout, output.BuildStatus(r))
	} else {
		err = output.WriteStatus(engineStdout, stdoutEnv(), r)
	}
	if err != nil {
		fmt.Fprintf(stderr, "hardn: %v\n", err)
		exit(output.ExitError)
	}
}
