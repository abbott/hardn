// Package mainmenu reads the main menu's status on a host (refactor plan
// slice 2, next/s2-menu-live; the maintainer, 2026-10-23: "Main menu goes
// live"): the header, the host block, the risk level and the status rows,
// from the main menu's status controls (controls.Status, in its rows'
// order), the header probe and the risk level, mapped by pkg/output
// into pkg/ui/screen's main-menu layout exactly as the gallery's status
// hosts and internal/tools/p4status map them: Status, which cmd/hardn's
// hook on the main menu calls on every pass (Options.Status). Run is the
// main menu itself: it fills in the menu heading, the mode indicator, the
// items and the prompt, draws the whole layout and runs the item chosen
// (slice 2b, next/s2b-menu; legacy-left.md §2, step 7).
// _internal/docs/engineering/engine/menu-live.md says what the status reads and costs.
//
// It reaches the host only through host.System and the engine's Check,
// which only reads (depguard rule screens-through-host), and maps only
// through pkg/output into pkg/ui's view-models; Run draws through pkg/ui
// on the terminal and stdout cmd/hardn gives it.
package mainmenu

import (
	"context"
	"fmt"
	"time"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls"
	"github.com/abbott/hardn/pkg/engine/header"
	"github.com/abbott/hardn/pkg/engine/risk"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/revert"
	"github.com/abbott/hardn/pkg/output"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/screen"
)

// StatusOptions is what the main menu's status is read with: what
// cmd/hardn has when it draws its main menu.
type StatusOptions struct {
	// System is the host the checks and the header probe read.
	System host.System
	// Detect establishes the host's facts, once a pass (detect.Detect);
	// the checks and the probe read them.
	Detect func(ctx context.Context, sys host.System) (detect.Facts, error)
	// Config is hardn.yml as loaded: the lists DNS, NTP and Syslog are
	// checked against.
	Config *config.Config
	// Version is hardn's, as the header shows it ("v0.4.0").
	Version string
	// Now is the host's clock, which the end-of-support notice counts
	// from (output.NoticeOf), and Auto Updates' last run (the engine's
	// clock: engine.Clocked); nil is time.Now.
	Now func() time.Time
	// Fixes, where set, reads the CVE check's saved result on each pass,
	// as cve.View decides it on the pass's facts at Now
	// (pkg/screens/cvefixes' Alert): the warning of CVEs fixed by updates
	// (screen.MainMenu.Fixes), for a count above zero; the check itself is
	// never run here. Nil, as with hardn.yml's checkCVEs off: nothing is
	// read or drawn.
	Fixes func(ctx context.Context, facts detect.Facts, now time.Time) *screen.Alert
	// Log, where set, takes the line for hardn's log where the warning of
	// a pending reboot not read sends the user there (output.RebootLogOf),
	// on each pass that draws it; nil logs nothing.
	Log func(line string)
}

// Status reads the host as the main menu's status, through o, and returns
// the main menu's view-model with the blocks the status model fills: the
// Header (o.Version), the ContextBar, the HostBlock, the RiskSummary and
// the StatusList, with the rows of what has a problem under it
// (output.MainMenuOf). Its Heading, Mode, Menu and Prompt are left for
// Run, which draws the layout.
//
// The reading is detect's facts, once; Engine.Check over controls.Menu
// on them (the scored rows' controls, Kernel among them on every host,
// then DNS, NTP Settings and Syslog Settings, each drawn only while it
// has a problem: output.StatusViewOf); the header probe on the same
// facts; and the risk level over both. A check only reads, never plans or applies (Engine.Check), and the
// engine's signal hold, which only an apply takes, is never taken. A
// check that fails, or a fact not established, is its row's Unknown, and
// the status is returned. With Fixes set, the CVE check's saved result
// adds the warning of CVEs fixed by updates, only for a count above zero.
// With Log set, a warning of a pending reboot that sends the user to the
// log gives Log its line. The error is ctx's alone (Engine.Check's:
// detect fails only with ctx), with the zero view-model: a reading cut
// short is never returned as a whole one.
func Status(ctx context.Context, o StatusOptions) (screen.MainMenu, error) {
	var facts detect.Facts
	e := engine.New(o.System, engine.Options{
		Detect: func(ctx context.Context, sys host.System) (detect.Facts, error) {
			var err error
			facts, err = o.Detect(ctx, sys)
			return facts, err
		},
		Revert: revert.Options{Now: o.Now},
	})
	reports, err := e.Check(ctx, controls.Menu(o.Config))
	if err != nil {
		return screen.MainMenu{}, fmt.Errorf("main menu: %w", err)
	}
	h := header.Read(ctx, o.System, facts)
	if err := ctx.Err(); err != nil {
		return screen.MainMenu{}, fmt.Errorf("main menu: header: %w", err)
	}
	vm := output.MainMenuOf(screen.MainMenu{Header: component.Header{Version: o.Version}}, h, reports, risk.Assess(reports, h))
	if line := output.RebootLogOf(h); line != "" && o.Log != nil {
		o.Log(line)
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	vm.Notice = output.NoticeOf(facts.Platform, now())
	if o.Fixes != nil {
		vm.Fixes = o.Fixes(ctx, facts, now())
	}
	return vm, nil
}
