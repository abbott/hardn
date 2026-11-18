package output_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/output"
)

// TestSkipped: a control the run left out (hardn -r's row skipped) is one
// of the document's errors, after the run's own, with its control and
// code; it changes neither the outcome nor the exit status, and the report
// for a person is as without it.
func TestSkipped(t *testing.T) {
	// A refusal's code, which alone would make a run refused, exit 1.
	skip := output.Skipped{Control: "firewall.incoming", Err: &steps.Refusal{Code: "PLAN_REFUSED", Why: "ufw isn't installed",
		Fix: "install it, then try again", Err: fmt.Errorf("%w: ufw is not installed", engine.ErrRefused)}}
	for _, run := range []output.Run{
		{Mode: output.ModePlan, Plan: &engine.Plan{ID: "p1"}},
		{Mode: output.ModeApply, Plan: &engine.Plan{ID: "p1"}, Result: &engine.Result{Nothing: true}},
		{Mode: output.ModeApply, Plan: &engine.Plan{ID: "p1", Risk: engine.RiskLockout}, Err: fmt.Errorf("%w: lockout", engine.ErrRefused)},
	} {
		with := run
		with.Skipped = []output.Skipped{skip, {Control: "none"}}
		plain, d := output.Build(run), output.Build(with)
		if d.Result != plain.Result || output.ExitCode(with) != output.ExitCode(run) {
			t.Errorf("%s: result %+v, exit %d; without the row %+v, %d", run.Mode, d.Result, output.ExitCode(with), plain.Result, output.ExitCode(run))
		}
		if len(d.Errors) != len(plain.Errors)+1 {
			t.Fatalf("%s: %d errors, want %d", run.Mode, len(d.Errors), len(plain.Errors)+1)
		}
		if e := d.Errors[len(d.Errors)-1]; e.Code != "PLAN_REFUSED" || e.Control != skip.Control || e.Why == "" || e.Fix == "" {
			t.Errorf("%s: the row's error %+v", run.Mode, e)
		}
		now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
		if output.Human(plainEnv(), with, now) != output.Human(plainEnv(), run, now) || output.AfterFlow(plainEnv(), with, now) != output.AfterFlow(plainEnv(), run, now) {
			t.Errorf("%s: the human report names the row skipped", run.Mode)
		}
	}
}
