package updates

import (
	"context"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	updatesctl "github.com/abbott/hardn/pkg/engine/controls/updates"
	"github.com/abbott/hardn/pkg/screens/screenkit"
	"github.com/abbott/hardn/pkg/ui/flow"
	"github.com/abbott/hardn/pkg/ui/nav"
	"github.com/abbott/hardn/pkg/ui/screen"
)

// draw reads the host and returns the screen, its item bound: an
// unavailable item has no action, as nav.Menu takes it.
//
// With checkCVEs on (Options.CVEs), the CVE check's saved result is read
// on each draw too: the Security Fixes row, and, with a list, the Security
// fixes option, which opens the Security Fixes screen. Auto Updates on
// (screen.Updates.Off: the item turns it off, or there is none because the
// system turned it on) drops the screen's closing line's second clause.
//
// On dnf's family with dnf-plugins-core missing (screen.Updates.NoPlugin),
// the Reboot check option, last, installs it (plugin).
func (r *runner) draw(ctx context.Context) nav.Screen {
	v := mainView(r.read(ctx))
	var list *screen.SecurityFixes
	v.Fixes, list = r.fixes(ctx, v.Off())
	sub := v.SubMenu()
	menu := nav.Menu{Exit: sub.Menu.Exit}
	for _, it := range sub.Menu.Items {
		o := nav.Option{Item: it}
		switch {
		case v.NoPlugin && it.Key == v.RebootCheckKey():
			o.Action = func() error { return r.plugin(ctx) }
		case list != nil && it.Key == v.FixesItemKey():
			o.Action = r.showFixes(*list)
		case !it.Disabled:
			o.Action = func() error { return r.change(ctx, v) }
		}
		menu.Options = append(menu.Options, o)
	}
	return sub.Screen(r.o.Prompter.Ctx, menu)
}

// edit sets in cfg what action saves: enableAutoUpdates true at on,
// false at off, which the control saves where the loaded hardn.yml says
// otherwise.
func edit(action updatesctl.AutoAction, cfg *config.Config) {
	cfg.EnableAutoUpdates = action == updatesctl.AutoOn
}

// change runs the item, on or off as v draws it, through the flow
// (screenkit.Session.Change), plain y/N: planned first
// (screenkit.Session.Preplan) and refused before asking; its review, the
// row as the change leaves it and the control's notes; its plan from a
// fresh reading; the question. Each plans with a copy of hardn.yml edited
// as the change saves it (edit).
func (r *runner) change(ctx context.Context, v screen.Updates) error {
	action := updatesctl.AutoOn
	if v.Off() {
		action = updatesctl.AutoOff
	}
	c := r.control(action)
	edited := *r.cfg // as screenkit.Session.Change edits its copy
	edit(action, &edited)
	switch words, err := r.s.Preplan(ctx, &edited, c); {
	case err != nil:
		return err
	case words != "":
		return r.s.Say(screenkit.Warnings(words))()
	}
	ns, err := c.Notes(ctx, r.o.System, engine.Input{Facts: r.o.Facts, Config: &edited})
	if err != nil {
		return err
	}
	ch := v.Change(notes(ns))
	return r.s.Change(ctx, screenkit.Change{
		Step: ch.Step,
		Flow: flow.Flow{Review: func() flow.Review { return ch.Review }, Confirm: func(flow.Plan) flow.Confirm { return flow.Confirm{Question: ch.Question} }},
		Controls: func(edited *config.Config) []engine.Control {
			edit(action, edited) // saved as edited, so that Adopt finds the bytes written
			return []engine.Control{c}
		},
	})
}

// plugin is the Reboot check option: dnf-plugins-core installed through
// the control (updates.AutoPlugin), as Enable updates installs
// dnf-automatic, plain y/N: planned first (screenkit.Session.Preplan), its
// simulation run, and refused before asking, as where it would upgrade or
// remove another package; its review, the row as the install leaves it;
// its plan from a fresh reading; the question; the install, its undo
// journaled. A dry run stops at the plan. hardn.yml is not changed.
func (r *runner) plugin(ctx context.Context) error {
	c := r.control(updatesctl.AutoPlugin)
	switch words, err := r.s.Preplan(ctx, r.cfg, c); {
	case err != nil:
		return err
	case words != "":
		return r.s.Say(screenkit.Warnings(words))()
	}
	ch := screen.RebootCheckChange()
	return r.s.Change(ctx, screenkit.Change{
		Step:     ch.Step,
		Flow:     flow.Flow{Review: func() flow.Review { return ch.Review }, Confirm: func(flow.Plan) flow.Confirm { return flow.Confirm{Question: ch.Question} }},
		Controls: func(*config.Config) []engine.Control { return []engine.Control{c} },
	})
}
