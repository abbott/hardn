package main

import (
	"context"
	"errors"
	"io"
	"strings"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/updates"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/flow"
	"github.com/abbott/hardn/pkg/ui/nav"
	"github.com/abbott/hardn/pkg/ui/prompt"
	"github.com/abbott/hardn/pkg/ui/screen"
)

// The mocks of a pending reboot hardn cannot read
// (_internal/docs/engineering/engine/gallery-reboot.md): "uigallery
// reboot" lists them. Each is drawn through the real view-models, mock
// data only: the main menu's warning for each lasting cause
// (screen.RebootAlert, MainMenu.Reboot), beside the other callouts; the
// Auto Updates screen with dnf-plugins-core missing (Updates.NoPlugin);
// and the Reboot check's review, plan and question
// (screen.RebootCheckChange) over a fixed plan. The words are the
// maintainer's (2026-12-14) but the question's (gallery-reboot.md, Not
// worded).

// rebootPrefix names the listing and its goldens.
const rebootPrefix = "reboot"

// rebootLabel is the source label every mock's note opens with.
const rebootLabel = "Proposed: no Figma frame."

// The mocks' distribution bars.
var (
	rebootRocky  = component.ContextBar{Name: "Rocky Linux", Version: "10.1"}
	rebootArch   = component.ContextBar{Name: "Arch Linux"}
	rebootDebian = component.ContextBar{Name: "Debian", Version: "13", Codename: "Trixie"}
)

// rebootMenu is the fixture's main menu on bar, with hardn's own items
// (el: firewalld's item 3) and the warning for cause; distro names the
// distribution for RebootNoCheck.
func rebootMenu(bar component.ContextBar, el bool, cause screen.RebootCause, distro string) screen.MainMenu {
	vm := mainFixture()
	vm.Context = bar
	vm.Menu.Items = mainItems(screen.MainMenuItems(false, el, ""))
	vm.Reboot = screen.RebootAlert(cause, distro)
	return vm
}

// rebootAll is eol's with-cve mock (Alpine 3.22, the sshd CVE alert and the
// end-of-support notice) with the CVE count's warning and this one.
func rebootAll() screen.MainMenu {
	vm := cveAllThree()
	vm.Reboot = screen.RebootAlert(screen.RebootUnread, "")
	return vm
}

// rebootRockyOff is Rocky Linux 10 with dnf-automatic not installed:
// Enable updates installs it.
func rebootRockyOff() screen.Updates {
	return screen.Updates{Status: urStatus(engine.Status{State: engine.NotConfigured, Detail: updates.DetailNoDnfAuto}), Dnf: true, Install: true,
		Rows: []component.KeyValue{{Key: screen.UpdatesDnfAutoKey, Value: "Not installed", State: component.ValueBad}}}
}

// rebootRockySystem is Rocky Linux 10 on by the system: no item of its own.
func rebootRockySystem() screen.Updates {
	u := urRocky()
	u.Item = screen.UpdatesOutside
	u.Rows = append(u.Rows, urKV(screen.UpdatesByKey, "System", ""))
	return u
}

// rebootPlan is the Reboot check's plan: the install, with the
// dependency dnf's simulation lists on Rocky Linux 10.
func rebootPlan() flow.Plan {
	return flow.Plan{View: component.PlanView{Changes: []component.PlanChange{{
		Title: "Install " + updates.PluginPackage, Target: updates.PluginPackage,
		Before: "not installed", After: "installed, with python3-dnf-plugins-core",
		Commands: []string{"dnf install -y --setopt=install_weak_deps=False --setopt=exit_on_lock=True " + updates.PluginPackage},
	}}}}
}

// rebootReview runs the Reboot check's flow over rebootPlan, its question
// left unanswered: the title bar, the review, the plan and the question.
func rebootReview(ctx context.Context, c component.Ctx) (string, error) {
	ch := screen.RebootCheckChange()
	var out strings.Builder
	f := flow.Flow{Engine: flow.Fixture{Planned: rebootPlan()}, Review: func() flow.Review { return ch.Review },
		Confirm: func(flow.Plan) flow.Confirm { return flow.Confirm{Question: ch.Question} }}
	_, err := ch.Step.Run(ctx, nav.Prompter{Ctx: c, In: prompt.New(strings.NewReader(""), false), Out: &out}, f)
	if err != nil && !errors.Is(err, prompt.ErrAborted) && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.Trim(out.String(), "\n"), nil
}

// rebootMocks are the listing's mocks, in order.
func rebootMocks() []listMock {
	const (
		lasting = " The same on every start: the warning, and the risk level's 10 points."
		plugin  = " dnf-plugins-core is missing (dnf says \"No such command: needs-restarting\")."
	)
	menu := func(name, note string, vm func() screen.MainMenu) listMock {
		return listMock{name: name, note: note, draw: func(_ context.Context, c component.Ctx) (string, error) {
			return vm().Render(c), nil
		}}
	}
	upd := func(name, note string, u func() screen.Updates) listMock {
		return listMock{name: name, note: note, draw: func(_ context.Context, c component.Ctx) (string, error) {
			return u().SubMenu().Render(c), nil
		}}
	}
	return []listMock{
		menu("menu-no-plugin", "Rocky Linux 10.1:"+plugin+lasting+" Routed to Auto Updates, which installs it.",
			func() screen.MainMenu { return rebootMenu(rebootRocky, true, screen.RebootNoPlugin, "") }),
		menu("menu-no-check", "Arch Linux, a distribution hardn has no reboot check for."+lasting+" No route.",
			func() screen.MainMenu { return rebootMenu(rebootArch, false, screen.RebootNoCheck, "Arch Linux") }),
		menu("menu-unread", "Debian 13 whose kernel files cannot be read, or not in a form hardn recognises."+lasting+" No route.",
			func() screen.MainMenu { return rebootMenu(rebootDebian, false, screen.RebootUnread, "") }),
		menu("menu-with-cve", "Rocky Linux 10.1 with 12 CVEs fixed by updates: the CVE count's warning, then this one.",
			func() screen.MainMenu {
				vm := rebootMenu(rebootRocky, true, screen.RebootNoPlugin, "")
				vm.Fixes = screen.FixesAlert(12, 0)
				return vm
			}),
		menu("menu-all", "Alpine 3.22 with all four: the sshd CVE warning, the CVE count's, this one, end of support.", rebootAll),
		upd("updates-enable-fixes", "Auto Updates on Rocky Linux 10:"+plugin+" Enable updates and Security fixes keep 1 and 2; the row before Security Fixes, the warning routed to 3) Reboot check.",
			func() screen.Updates {
				u := rebootRockyOff()
				u.Fixes, u.NoPlugin = &screen.Fixes{CVEs: 6, Packages: 2}, true
				return u
			}),
		upd("updates-neither", "Auto Updates on Rocky Linux 10, on by the system, checkCVEs off:"+plugin+" no other option, so Reboot check is 1.",
			func() screen.Updates {
				u := rebootRockySystem()
				u.NoPlugin = true
				return u
			}),
		upd("updates-installed", "Auto Updates on Rocky Linux 10 with dnf-plugins-core installed: the screen as today.", rebootRockyOff),
		{name: "plan", note: "Reboot check chosen: the review, the plan (dnf's install, its dependency named) and the question, y/N. Its undo, dnf's removal of the package alone, is journaled. Plan only stops at the plan.",
			draw: rebootReview},
	}
}

// rebootUsage is the listing's usage line.
const rebootUsage = "usage: go run ./internal/tools/uigallery reboot [flags] [mock | all]..."

// rebootListing is the pending reboot's listing.
var rebootListing = listing{prefix: rebootPrefix, usage: rebootUsage, label: rebootLabel, mocks: rebootMocks}
