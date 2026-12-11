package main

// hardn status (_internal/docs/engineering/engine/design-status.md, adopted
// 2026-12-11, units 1 and 2): how the host stands, as the main menu shows
// it, as text or, for a program on another machine, as one JSON document;
// with --save (unit 3), as root, that document kept on the host too.
// status.go is the main menu's status hook; this file is the command. It
// reads what the report to hand over reads (readReport), and as root
// compares the host with hardn check's baseline (checkRunOn). It writes no
// file but --save's (output.SaveStatus), takes no lock, opens no log and
// writes no audit record: a --save from cron would fill the audit log.

import (
	"context"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/output"
)

func init() { rootCmd.AddCommand(statusCmd(runHostStatus)) }

// StatusForm is what hardn status's flags ask for: the text or, with JSON,
// hardn's JSON document; with Save, the document written to
// output.StatusPath too.
type StatusForm struct {
	JSON bool
	Save bool
}

// statusNoDryRun is -n's refusal, in system-details' form (sdRefused).
const statusNoDryRun = "hardn status has no dry run"

// statusFlags are the command's flags as given.
type statusFlags struct {
	output string
	save   bool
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
	return StatusForm{JSON: given("output"), Save: f.save}, nil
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
does, changes nothing but what --save writes, and makes no network request.

It doesn't need root. As another user, what only root can read shows Unknown.

--output json prints one JSON document for a program to read: the risk level,
each control's state, the findings, the hardn.yml values hardn uses and System
Details. As root, with a baseline saved by hardn check --accept, it holds
hardn check's differences too.

With --save, as root, it also writes that document to
/var/lib/hardn-status/status.json, readable by root and the group hardn.yml's
statusGroup names. It still prints what it prints without --save. Run it from
cron to keep the file fresh; a program then reads the file over SSH, with no
root.

It exits 0 whatever it finds. hardn check is the one that fails a cron job.

Examples (doas in place of sudo on a doas host):
  hardn status
  sudo hardn status --output json
  sudo hardn status --save`,
		Args:             cobra.NoArgs,
		PersistentPreRun: noRevertNotices,
		Run: func(cmd *cobra.Command, _ []string) {
			run(f.form(cmd.Flags().Changed))
		},
	}
	cmd.Flags().StringVar(&f.output, "output", "", "Print the result in this format (json)")
	cmd.Flags().BoolVar(&f.save, "save", false, "Also write the JSON document to /var/lib/hardn-status/status.json (root)")
	return cmd
}

// runHostStatus is hardn status: the form's refusal on stderr, exit status
// 2, nothing read; no root check, as system-details, but for --save, which
// refuses a user other than root as hardn check does (sayNotRoot, exit
// status 1, nothing read); hardn.yml read as the report to hand over reads
// it (readConfig: one that does not load is said, exit status 1); for
// --save, statusGroup's group looked up (statusGroupID: one hardn won't
// use is said, exit status 1, nothing written or printed); then the
// reading (readReport), and as root for the JSON document the comparison
// with the baseline (checkRunOn), whose refusals are the document's
// findings, never an error. --save writes that document before anything is
// printed (output.SaveStatus): a failed save is said on stderr, exit status
// 1, nothing on stdout. Then the text or the document on stdout, exit
// status 0 whatever the host's state, after a warning on stderr as a user
// other than root (output.NotRootReading); an error of the reading or the
// write is said on stderr, exit status 1. Nothing is registered for
// Ctrl-C: it ends hardn by Go's default for SIGINT (130), as
// system-details', since nothing here is left half done: the save is by
// rename.
func runHostStatus(form StatusForm, refused error) {
	if refuse(refused) {
		return
	}
	if form.Save && revertEUID() != 0 {
		sayNotRoot()
		exit(output.ExitError)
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
	gid := 0
	if form.Save {
		var err error
		if gid, err = statusGroupID(ctx, sys, c); err != nil {
			fmt.Fprintf(stderr, "hardn: %v\n", err)
			exit(output.ExitError)
			return
		}
	}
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
	if r.Root && (form.JSON || form.Save) {
		cr := checkRunOn(ctx, sys, checkRunOf(ctx, sys, CheckForm{}), &facts, CheckForm{})
		r.Check = &cr
	}
	d := output.BuildStatus(r)
	if form.Save {
		if err := output.SaveStatus(ctx, sys, output.StatusPath, d, gid); err != nil {
			fmt.Fprintf(stderr, "hardn: %v\n", err)
			exit(output.ExitError)
			return
		}
	}
	if form.JSON {
		err = output.WriteJSON(engineStdout, d)
	} else {
		err = output.WriteStatus(engineStdout, stdoutEnv(), r)
	}
	if err != nil {
		fmt.Fprintf(stderr, "hardn: %v\n", err)
		exit(output.ExitError)
	}
}

// statusGroupID is the group id hardn status --save gives its directory
// and file: hardn.yml's statusGroup's (Config.StatusGroupAsked), looked up
// on sys; root's group, 0, where it names none. A name that is no plain
// name, or a group the host does not have, is the error, in words that
// name the key.
func statusGroupID(ctx context.Context, sys host.System, c *config.Config) (int, error) {
	name, err := c.StatusGroupAsked()
	switch {
	case err != nil:
		return 0, err
	case name == "":
		return 0, nil
	}
	g, err := sys.LookupGroup(ctx, name)
	switch {
	case errors.Is(err, host.ErrUnknownGroup):
		return 0, fmt.Errorf("hardn.yml's %s: no group %q on this host", config.StatusGroupKey, name)
	case err != nil:
		return 0, fmt.Errorf("hardn.yml's %s: %w", config.StatusGroupKey, err)
	}
	return g.GID, nil
}
