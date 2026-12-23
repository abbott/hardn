package output_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/revert"
	"github.com/abbott/hardn/pkg/output"
)

// The rows hardn -r leaves out: refused for a reason of its own, whose
// code alone would make a run refused, exit 1; nobody logged in to confirm
// it; and left to the next run.
var (
	skipReason = output.Skipped{Control: "firewall.incoming", Title: "Firewall", Err: &steps.Refusal{Code: "PLAN_REFUSED", Why: "ufw isn't installed",
		Fix: "install it, then try again", Err: fmt.Errorf("%w: ufw is not installed", engine.ErrRefused)}}
	skipLogin = output.Skipped{Control: "ssh.root-login", Title: "SSH Login", Err: steps.NoLogin(revert.Session{Remote: true, Source: revert.SourceNoLogin})}
	skipAgain = output.Skipped{Control: "ssh.users", Title: "Allowed Users", Err: fmt.Errorf("%w: After the user: run Run All again", output.ErrRunAgain)}
)

// TestSkipped: a control the run left out (hardn -r's row skipped) is one
// of the document's errors, after the run's own, with its control and
// code. A run that would be applied or have nothing to do is incomplete,
// exit status 3 (the maintainer, 2026-12-22); any other ends as it does
// without the row, whatever the row's code.
func TestSkipped(t *testing.T) {
	change := engine.Change{ID: "sysctl/write", Control: "sysctl", Title: "Write the kernel settings"}
	for _, tc := range []struct {
		name       string
		run        output.Run
		incomplete bool
	}{
		{"a plan with nothing to change", output.Run{Mode: output.ModePlan, Plan: &engine.Plan{ID: "p1"}}, true},
		{"nothing to change", output.Run{Mode: output.ModeApply, Plan: &engine.Plan{ID: "p1"}, Result: &engine.Result{Nothing: true}}, true},
		{"applied", output.Run{Mode: output.ModeApply, Plan: &engine.Plan{ID: "p1", Changes: []engine.Change{change}}, Result: &engine.Result{ID: "p1"}}, true},
		{"a plan with changes", output.Run{Mode: output.ModePlan, Plan: &engine.Plan{ID: "p1", Changes: []engine.Change{change}}}, false},
		{"waiting for hardn confirm", output.Run{Mode: output.ModeApply, Plan: &engine.Plan{ID: "p1", Risk: engine.RiskLockout, Changes: []engine.Change{change}},
			Result: &engine.Result{ID: "p1", Confirm: &engine.Confirm{}}}, false},
		{"declined", output.Run{Mode: output.ModeApply, Plan: &engine.Plan{ID: "p1", Changes: []engine.Change{change}}, Declined: true}, false},
		{"refused", output.Run{Mode: output.ModeApply, Plan: &engine.Plan{ID: "p1", Risk: engine.RiskLockout}, Err: fmt.Errorf("%w: lockout", engine.ErrRefused)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			with := tc.run
			with.Skipped = []output.Skipped{skipReason, {Control: "none"}}
			plain, d := output.Build(tc.run), output.Build(with)
			want := plain.Result
			if tc.incomplete {
				want.Outcome, want.ExitCode = output.OutcomeIncomplete, output.ExitChanges
			}
			if d.Result.Outcome != want.Outcome || d.Result.ExitCode != want.ExitCode || output.ExitCode(with) != want.ExitCode {
				t.Errorf("%s, exit %d (%d); want %s, %d", d.Result.Outcome, d.Result.ExitCode, output.ExitCode(with), want.Outcome, want.ExitCode)
			}
			if len(d.Errors) != len(plain.Errors)+1 {
				t.Fatalf("%d errors, want %d", len(d.Errors), len(plain.Errors)+1)
			}
			if e := d.Errors[len(d.Errors)-1]; e.Code != "PLAN_REFUSED" || e.Control != skipReason.Control || e.Why == "" || e.Fix == "" {
				t.Errorf("the row's error %+v", e)
			}
			now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
			for name, report := range map[string]func(output.Run) string{
				"Human":     func(r output.Run) string { return output.Human(plainEnv(), r, now) },
				"AfterFlow": func(r output.Run) string { return output.AfterFlow(plainEnv(), r, now) },
			} {
				got, without := report(with), report(tc.run)
				if !tc.incomplete && got != without {
					t.Errorf("%s names the row skipped:\n%s", name, got)
				}
				if tc.incomplete && (!strings.HasPrefix(got, strings.TrimSuffix(without, "\n")) || !strings.Contains(got, "Not applied: Firewall, none.")) {
					t.Errorf("%s does not end by naming the rows:\n%s", name, got)
				}
			}
		})
	}
}

// TestSkippedWords: what the end of an incomplete run says to do: log in
// where nobody was, run it again for a row left to the next run, and the
// reason said above for any row refused for its own, with the host's own
// way to root.
func TestSkippedWords(t *testing.T) {
	sudo, doas := detect.Facts{Elevation: detect.Elevation{Sudo: detect.Tool{Present: detect.Yes}}},
		detect.Facts{Elevation: detect.Elevation{Sudo: detect.Tool{Present: detect.No}, Doas: detect.Tool{Present: detect.Yes}}}
	for _, tc := range []struct {
		facts   detect.Facts
		skipped []output.Skipped
		want    string
	}{
		{sudo, []output.Skipped{skipLogin}, "Not applied: SSH Login. Log in, then run `sudo hardn -r`."},
		{doas, []output.Skipped{skipLogin}, "Not applied: SSH Login. Log in, then run `doas hardn -r`."},
		{sudo, []output.Skipped{skipAgain}, "Not applied: Allowed Users. Run `sudo hardn -r` again."},
		{sudo, []output.Skipped{skipLogin, skipAgain}, "Not applied: SSH Login, Allowed Users. Log in, then run `sudo hardn -r`."},
		{sudo, []output.Skipped{skipReason}, "Not applied: Firewall. The reason is above."},
		{sudo, []output.Skipped{skipLogin, skipReason}, "Not applied: SSH Login, Firewall. The reasons are above."},
	} {
		run := output.Run{Mode: output.ModeApply, Plan: &engine.Plan{ID: "p1", Facts: tc.facts}, Result: &engine.Result{Nothing: true}, Skipped: tc.skipped}
		got := strings.Join(strings.Fields(strings.ReplaceAll(output.Human(plainEnv(), run, time.Time{}), "#", " ")), " ")
		if !strings.HasSuffix(got, tc.want) || !strings.Contains(got, "Warning") {
			t.Errorf("got %q, want it to end %q", got, tc.want)
		}
	}
}
