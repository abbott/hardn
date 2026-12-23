package main

// DNS on the plan/apply engine (refactor plan slice 2, the DNS pilot,
// unit (d), next/s2-replace; the maintainer, 2026-10-22: the legacy path
// replaced, not gated): -g plans and applies the DNS control, and the
// Configuration group's DNS Settings item (main menu 8, then 2; main menu 4
// until v0.10.0) runs the DNS screen (pkg/screens/dns), which the group
// reaches through readers.go's runConfigGroup, so that no screen package
// builds an engine. The engine's options are engine.go's.

import (
	"context"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	dnsctl "github.com/abbott/hardn/pkg/engine/controls/dns"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/output"
	dnsscreen "github.com/abbott/hardn/pkg/screens/dns"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/nav"
)

// configureDNS is -g: the DNS control over hardn.yml's own list
// (dnsctl.Controls(c)) planned and applied as runControls runs a flag's
// controls, without a question (off a terminal, with --yes alone: refactor
// plan §3.11, approved 2026-11-04) (the maintainer, 2026-10-23: "apply
// without asking, -n -g shows the plan and writes nothing, and no udhcpc
// flag (the warning only)"). The list is the file's, so hardn.yml is not
// saved. udhcpc is not stopped (StopUDHCPC false): on Alpine the plan's
// finding says it may rewrite the file. A plan refused (a manager hardn
// only reports, a container, an empty list, a fact not established, ...)
// is reported with its code and how to go on, and not applied.
func configureDNS(c *config.Config) int {
	return runControls(c, dnsctl.Controls(c), nil, nil)
}

// runControls runs an operation flag's controls on the plan/apply engine:
// planned over the configuration c with engineOptions, then applied
// without a question, unless the plan is refused or c.DryRun (-n) asks
// for the plan alone; its report on stdout (output.Human). refuse, when
// not nil, is the flag's own refusal of a plan the engine made (-c's of a
// lockout-risk plan, users.go): an error from it is the run's, the
// plan shown with it and not applied, under -n too, so that the plan
// alone says what the flag would do. A failed apply is rolled back. The apply alone runs under engineSignals: Ctrl-C,
// SIGTERM and a hangup during it cancel it, rolled back, and end hardn
// at once with 130, once reported; before it they end hardn as they
// always have, a plan having written nothing. One that reaches the apply
// without cancelling it, SIGTERM or a hangup during the rollback of a
// failure (the engine's hold ignores Ctrl-C), or any of the three after
// the apply's last step or while the report is written, ends hardn too,
// once reported, the next flags not run: with the failure's status, or
// 130 for a change applied, so that a script never reads 0 for a run
// whose later flags did not run (since next/s3-hangup; the maintainer,
// 2026-10-28: "Yes, catch it"). A hangup's watch (watchHangup), registered
// first, around the same window, marks hardn's terminal gone as the
// hangup comes, so that the report is dropped rather than left blocking
// on a terminal nothing reads (sudo-rs's, once the session has dropped);
// a hangup it alone catches, before engineSignals' registration, ends
// hardn as one that reached the apply does.
// confirm, when not nil, is the flag's confirmation of a lockout-risk plan
// (typedConfirm, typed.go: -w's), or of any plan with changes where it
// says always (-r's). A plain plan is otherwise applied as any flag's,
// unasked, on a terminal, and off one (stdin not a terminal) with --yes
// alone: without it, shown and not applied (gatePlan,
// CONFIRMATION_REQUIRED, exit status 2). Live on a terminal, a plan
// confirm asks for, planned here first and not refused, goes to the
// canonical flow instead (runTyped), which plans again and confirms by
// the hostname typed, --yes or not; live off a terminal a lockout-risk
// one is refused, after refuse, --yes or not, and -r's plain one applied
// with --yes alone (gatePlan). Under plan only confirm and --yes play no
// part.
// Each run, its plan alone or refused included, is one record of the audit
// log once reported (audit; runTyped's for the flow it hands on to).
// It returns the exit status (output.ExitCode, Phase 3's): 0 for applied
// or nothing to change, 3 for a dry run with changes to make (or, with
// confirm, a plan declined), 1 for a refusal or a failure.
// Under --output json (outputJSON) the report is the one document on stdout
// (reportControls), and nothing asks: a plan confirm asks for never goes to
// runTyped, which draws on stdout and reads the hostname, so a lockout-risk
// one is refused as off a terminal, and a plain one needs --yes as off a
// terminal (output.Confirmation's JSON), a terminal on stdin or not.
func runControls(c *config.Config, controls []engine.Control, refuse func(*engine.Plan) error, confirm *typedConfirm) int {
	return runFlag(c, controls, refuse, confirm, nil)
}

// runFlag is runControls with skipped, the controls the flag left out,
// each refused alone before its plan or left to the next run (-r's rows,
// runAllFlag): each in the document's errors[] and the audit record's; a
// run otherwise applied, or with nothing to change, is then incomplete,
// exit status 3, and its report ends by naming them (output.Run.Skipped).
func runFlag(c *config.Config, controls []engine.Control, refuse func(*engine.Plan) error, confirm *typedConfirm, skipped []output.Skipped) int {
	live := confirm != nil && !c.DryRun
	typed := live && onTerminal() && !outputJSON
	ctx := context.Background()
	sys := engineHost()
	e := engine.New(sys, engineOptions(ctx, sys, c))
	run := output.Run{Mode: output.ModeApply, Skipped: skipped}
	if c.DryRun {
		run.Mode = output.ModePlan
	}
	run.Plan, run.Err = e.Plan(ctx, controls, c)
	if run.Err == nil && run.Plan != nil {
		run.Err = gatePlan(c, run.Plan, refuse, confirm, typed)
	}
	if typed && run.Err == nil && run.Plan != nil && run.Plan.Err() == nil && confirm.asks(run.Plan) {
		return runTyped(c, controls, *confirm, skipped)
	}
	signalled := func() bool { return false } // around the apply and its report alone
	if run.Mode == output.ModeApply && run.Err == nil && run.Plan.Err() == nil {
		w := openApplyWindow(ctx)
		defer w.close()
		signalled = w.close
		res, err := e.Apply(w.ctx, run.Plan)
		run.Result, run.Err = &res, err
	}
	run = withBaseline(ctx, sys, run)
	reportControls(sys, c, run)
	return endControls(run, signalled)
}

// reportControls reports a flag's run, on sys with the configuration c: on
// stdout output.Human's report or, under --output json, the one document,
// its version, hostname and deprecations those of the audit record
// (documentRun), the output frame disarmed first; then the run's record in
// the audit log (audit). A report not written is said on stderr.
func reportControls(sys host.System, c *config.Config, run output.Run) {
	format := output.FormatHuman
	if outputJSON {
		outFrame.disarm() // stdout holds one document (frame.go)
		format, run = output.FormatJSON, documentRun(sys, c, run)
	}
	if err := output.Emit(output.Streams{Stdout: engineStdout, Out: stdoutEnv()}, format, run, revertNow()); err != nil {
		sayError("%v", err)
	}
	audit(sys, c, run)
}

// gatePlan is what refuses a flag's plan p before its apply, in order:
// the flag's own refusal (refuse: -c's of a lockout-risk plan), the
// plan alone under plan only; then, live, for a plan with changes: a plan
// the flag confirms by the hostname typed (confirm.asks: a lockout-risk
// plan of -w, -d or -r, and any plan of -r's) goes to the hostname typed
// on a terminal (typed, runControls), --yes or not; off one a
// lockout-risk plan is refused (confirm.offTerminal, PLAN_REFUSED), --yes
// or not, and -r's plain plan (confirm.always) is gated as any flag's
// below, off a terminal whatever stdin is; any other plan with changes,
// without a terminal on stdin and without --yes, is shown and not
// applied, ErrConfirmationRequired naming --yes (exit status 2;
// output.Confirmation, refactor plan §3.11, approved 2026-11-04). A plan
// with nothing to change, or one the engine refused, is not gated by
// --yes. -r keeps slice 8's decision 6 (a), the hostname typed on a
// terminal; its decision 8 (a) is amended for plain plans (the
// maintainer, 2026-11-04: "Adopt, sign off"): off a terminal --yes
// applies them, as any flag's.
//
// --yes never applies a lockout-risk plan off a terminal: the maintainer's
// answer, 2026-11-18 (design-ansible.md D6 (a)), a separate flag if ever.
// Such a flag would land here.
// To let it apply a lockout-risk plan off a terminal, held by the
// revert timer as on one: the asks branch would return nil for it when
// assumeYes, and runControls would then apply it as any plan (the engine
// arms the timer for a lockout-risk plan whatever confirmed it), with the
// countdown said after the report (output.AfterFlow is drawn by runTyped
// alone today).
func gatePlan(c *config.Config, p *engine.Plan, refuse func(*engine.Plan) error, confirm *typedConfirm, typed bool) error {
	if refuse != nil {
		if err := refuse(p); err != nil {
			return err
		}
	}
	if c.DryRun || p.Empty() {
		return nil
	}
	if confirm != nil && confirm.asks(p) {
		if typed {
			return nil
		}
		if !confirm.always || p.Risk == engine.RiskLockout || p.Err() != nil {
			return confirm.offTerminal // --yes never stands for the hostname typed
		}
		// -r's plain plan off a terminal: --yes, or CONFIRMATION_REQUIRED
		_, err := output.Confirmation(output.Interaction{JSON: outputJSON, Yes: assumeYes})
		return err
	}
	if p.Err() != nil {
		return nil
	}
	_, err := output.Confirmation(output.Interaction{InputTTY: stdoutEnv().InputTTY, JSON: outputJSON, Yes: assumeYes})
	return err
}

// endControls is the exit status of a flag's run, output.ExitCode's, and
// ends hardn at once when it was interrupted, or when a signal reached its
// apply's window, as settle reports it (an applyWindow's close): with 130
// for a change applied, the flags after it not run (runControls).
func endControls(run output.Run, settle func() bool) int {
	code := output.ExitCode(run)
	signalled := settle()
	whole := run
	whole.Skipped = nil // -r's rows left out make an applied run 3
	if signalled && output.ExitCode(whole) == output.ExitOK {
		code = output.ExitInterrupted // applied, but the flags after it are not run
	}
	if code == output.ExitInterrupted || signalled {
		exit(code)
	}
	return code
}

// runDNSScreen is the Configuration group's DNS Settings item (main menu
// 8, then 2; main menu 4 until v0.10.0): the DNS screen until the user
// goes back (nil) or quits (nav.ErrQuit), or the input ends
// (prompt.ErrAborted). It runs on the host hardn builds, with its run log
// in hardn's log, the facts detected once, through the one line reader
// every prompt shares and stdout's render environment; each change on an
// engine with engineOptions, a dry run when c says so as the item is
// chosen (the dry-run setting as the legacy menus read it). The screen
// adopts hardn.yml as each change saved it into c (dnsscreen.Options), the
// configuration the main menu holds. Each change's run is a record of the
// audit log (Options.Ran, auditRan).
//
// Each change's apply, and nothing else, runs under engineSignals
// (dnsscreen.Options.ApplyContext, screenApplyContext; engine.md §2.14):
// Ctrl-C, SIGTERM and a hangup during it cancel it, and the change is
// rolled back here rather than left half applied; the screen then goes
// on, but after a hangup, during the apply or its rollback, hardn ends
// once the apply has returned. They are registered again for each apply,
// since the hold around a rollback ends a registration of Ctrl-C made
// before it. Elsewhere, at a prompt among them, they
// end hardn as they always have: Ctrl-C at a prompt as the prompt reports
// it (prompt.ErrInterrupted), SIGTERM and a hangup by Go's default.
func runDNSScreen(ctx context.Context, c *config.Config) error {
	sys := engineHost()
	facts, err := engineDetect(ctx, sys)
	if err != nil {
		return err
	}
	env := stdoutEnv()
	return dnsscreen.Run(ctx, dnsscreen.Options{
		Prompter:     nav.Prompter{Ctx: component.NewCtx(env), In: engineInput(), Out: env.Writer(engineStdout), Terminal: stdoutEnv},
		System:       sys,
		Facts:        facts,
		Config:       c,
		NewEngine:    newEngine(sys, engineOptions(ctx, sys, c)),
		ApplyContext: screenApplyContext,
		DryRun:       c.DryRun,
		LogPath:      output.LegacyLogPath,
		Now:          revertNow,
		Ran:          auditRan(sys, c),
	})
}
