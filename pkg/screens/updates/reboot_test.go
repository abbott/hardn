package updates_test

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	updatesctl "github.com/abbott/hardn/pkg/engine/controls/updates"
	"github.com/abbott/hardn/pkg/host/detect"
	updscreen "github.com/abbott/hardn/pkg/screens/updates"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/nav"
	"github.com/abbott/hardn/pkg/ui/prompt"
	"github.com/abbott/hardn/pkg/ui/screen"
	"github.com/abbott/hardn/pkg/ui/term"
	"github.com/abbott/hardn/pkg/ui/uitest"
)

// The Reboot check on the Auto Updates screen (the maintainer,
// 2026-12-14): on a dnf host without dnf's needs-restarting command, the
// dnf-plugins-core row, the warning routed to the option, and the option,
// last, which installs the package as Enable updates installs
// dnf-automatic. Synthetic hosts only.

// The plugin's words.
const (
	pluginRow     = "[ ] dnf-plugins-core     Not installed"
	pluginWarning = "   # Warning: Pending reboot status unknown\n   # Install dnf-plugins-core.\n"
	pluginAsk     = "Install dnf-plugins-core?"
)

// noPluginHost is host name without dnf-plugins-core.
func noPluginHost(t *testing.T, name string) *model {
	m := newHost(t, name)
	m.pluginMissing = true
	return m
}

// withFixes sets a listed CVE result on the screen: the Security Fixes row
// and its option.
func withFixes(o *updscreen.Options) {
	o.Fixes = func(context.Context, detect.Facts, time.Time, bool) (*screen.Fixes, *screen.SecurityFixes) {
		return &screen.Fixes{CVEs: 6, Packages: 2}, &screen.SecurityFixes{Family: screen.FixesDnf}
	}
}

// TestRebootCheckGolden pins the screen with the plugin missing, on the
// core set: Rocky Linux 10.2 with Enable updates and Security fixes (the
// option is 3), with neither (on outside hardn, checkCVEs off: the option
// is 1); and the install's review, plan and question, declined. The files
// are testdata/golden/reboot/*.golden.
func TestRebootCheckGolden(t *testing.T) {
	for _, tc := range []struct {
		name, host string
		set        func(*updscreen.Options)
		typed      []string
	}{
		{"screen-enable-fixes", "rocky102", withFixes, []string{"0"}},
		{"screen-neither", "rocky-all-updates", nil, []string{"0"}},
		{"plan", "rocky102", nil, []string{"2", "n", "0"}},
	} {
		uitest.Golden(t, "reboot/"+tc.name, uitest.Core(), func(env term.Env) string {
			m := noPluginHost(t, tc.host)
			var out bytes.Buffer
			p := playWith(m, false, func(o *updscreen.Options) {
				if tc.set != nil {
					tc.set(o)
				}
				o.Prompter = nav.Prompter{Ctx: component.NewCtx(env), In: prompt.New(uitest.NewTypist(&out, tc.typed...), false), Out: env.Writer(&out)}
			})
			if p.err != nil {
				t.Errorf("%s: Run = %v", tc.name, p.err)
			}
			return out.String()
		})
	}
}

// TestRebootCheckScreen: the row, after the section's rows and before
// Security Fixes; the warning routed to the option; the option last, its
// number after the others'; and with the plugin there, the screen as
// before: no row, no warning, no option.
func TestRebootCheckScreen(t *testing.T) {
	for _, tc := range []struct {
		name, host string
		fixes      bool
		key        string
	}{
		{"Enable updates and Security fixes", "rocky102", true, "3"},
		{"Enable updates alone", "rocky102", false, "2"},
		{"neither", "rocky-all-updates", false, "1"},
		{"Disable updates", "by-hardn-rocky", false, "2"},
	} {
		var set func(*updscreen.Options)
		if tc.fixes {
			set = withFixes
		}
		p := playWith(noPluginHost(t, tc.host), false, set, "0")
		out := p.out
		route := "   # Select option: " + tc.key + ") Reboot check\n"
		option := "   " + tc.key + ") Reboot check         Install dnf-plugins-core\n\n   0) Return"
		if p.err != nil || !strings.Contains(out, pluginRow) || !strings.Contains(out, pluginWarning+route) || !strings.Contains(out, option) {
			t.Errorf("%s: Run = %v, drawn\n%s", tc.name, p.err, out)
		}
		if tc.fixes && strings.Index(out, pluginRow) > strings.Index(out, "Security Fixes") {
			t.Errorf("%s: the row after Security Fixes:\n%s", tc.name, out)
		}

		p = playWith(newHost(t, tc.host), false, set, "0")
		if strings.Contains(p.out, "dnf-plugins-core") || strings.Contains(p.out, "Reboot check") || strings.Contains(p.out, "Pending reboot") {
			t.Errorf("%s, the plugin there: drawn\n%s", tc.name, p.out)
		}
	}
	if p := play(newHost(t, "debian13"), false, "0"); strings.Contains(p.out, "dnf-plugins-core") {
		t.Errorf("Debian: drawn\n%s", p.out)
	}
}

// TestRebootCheckInstall: the option end to end on the fake host: the
// review, the plan (the simulation's install with its dependency), y/N, the
// install, its undo journaled (dnf's removal of the package alone); the
// next draw has no row, no warning and no option. It is not Enable
// updates: dnf-automatic is untouched, and hardn.yml is not saved.
func TestRebootCheckInstall(t *testing.T) {
	m := noPluginHost(t, "rocky102")
	p := play(m, false, "2", "y", "0")
	if p.err != nil || p.unread != 0 || len(p.runs) != 1 || p.runs[0].Err != nil || !strings.Contains(p.out, pluginAsk+" [y/N") {
		t.Fatalf("Run = %v, %d unread, runs %+v:\n%s", p.err, p.unread, p.runs, p.out)
	}
	if m.pluginMissing || m.dnfAuto {
		t.Errorf("after: plugin missing %v, dnf-automatic %v", m.pluginMissing, m.dnfAuto)
	}
	r := p.runs[0]
	if r.Plan == nil || len(r.Plan.Changes) != 1 || r.Result == nil || r.Result.ID == "" || len(r.Result.Applied) != 1 {
		t.Fatalf("run %+v", r)
	}
	c := r.Plan.Changes[0]
	if c.ID != updatesctl.ChangePlugin || c.Risk != engine.RiskPackageInstall || len(c.Rollback.Steps) != 1 ||
		strings.Join(c.Rollback.Steps[0].Argv, " ") != "dnf remove -y --noautoremove --setopt=exit_on_lock=True dnf-plugins-core" {
		t.Errorf("change %+v", c)
	}
	if !shows(p.out, "python3-dnf-plugins-core") {
		t.Errorf("the plan names no dependency:\n%s", p.out)
	}
	ss := screens(p.out)
	last := ss[len(ss)-1]
	if strings.Contains(last, "dnf-plugins-core") || strings.Contains(last, "Reboot check") || strings.Contains(last, "Pending reboot") {
		t.Errorf("after the install: drawn\n%s", last)
	}
	installs := slices.DeleteFunc(m.f.Runs(), func(argv []string) bool {
		return strings.Join(argv, " ") != "dnf install -y --setopt=install_weak_deps=False --setopt=exit_on_lock=True dnf-plugins-core"
	})
	if len(installs) != 1 {
		t.Errorf("installs %v", installs)
	}
}

// TestRebootCheckRefused: a simulation that would upgrade another package
// is refused before anything is asked, in Enable updates' words, and
// nothing is installed; n installs nothing.
func TestRebootCheckRefused(t *testing.T) {
	m := noPluginHost(t, "rocky102")
	m.pluginUpgrades = true
	n := len(m.f.Calls())
	p := play(m, false, "2", "0")
	if p.err != nil || asked(p.out) || !shows(p.out, "Installing dnf-plugins-core would upgrade other packages: dnf") || !m.pluginMissing {
		t.Errorf("Run = %v, asked %v:\n%s", p.err, asked(p.out), p.out)
	}
	if w := writes(m, n); len(w) != 0 {
		t.Errorf("wrote %v", w)
	}

	m = noPluginHost(t, "rocky102")
	n = len(m.f.Calls())
	p = play(m, false, "2", "n", "0")
	if p.err != nil || !asked(p.out) || !m.pluginMissing || len(p.runs) != 1 || !p.runs[0].Declined {
		t.Errorf("declined: Run = %v, runs %+v:\n%s", p.err, p.runs, p.out)
	}
	if w := writes(m, n); len(w) != 0 {
		t.Errorf("declined: wrote %v", w)
	}
}

// TestRebootCheckPlanOnly: plan only stops at the plan: nothing asked,
// nothing installed, and the option still offered.
func TestRebootCheckPlanOnly(t *testing.T) {
	m := noPluginHost(t, "rocky102")
	n := len(m.f.Calls())
	p := play(m, true, "2", "0")
	ss := screens(p.out)
	if p.err != nil || asked(p.out) || !m.pluginMissing || !shows(p.out, "Install dnf-plugins-core") || !strings.Contains(ss[len(ss)-1], "Reboot check") {
		t.Errorf("Run = %v:\n%s", p.err, p.out)
	}
	if w := writes(m, n); len(w) != 0 {
		t.Errorf("wrote %v", w)
	}
}

// TestRebootCheckNotRunAll: the action is the option's alone: Enable
// updates' plan (Run All's) installs no plugin.
func TestRebootCheckNotRunAll(t *testing.T) {
	m := noPluginHost(t, "rocky102")
	p, err := m.engine(nil).Plan(context.Background(), []engine.Control{control(updatesctl.AutoOn)}, &config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range p.Changes {
		if c.ID == updatesctl.ChangePlugin || c.Target == "dnf-plugins-core" {
			t.Errorf("Enable updates plans %+v", c)
		}
	}
}

// TestRebootCheckPluginState: dnf says it has no needs-restarting command
// alike with dnf-plugins-core not installed and with it installed and the
// plugin disabled. The row, the warning and the option are for the first
// alone, as rpm -q says; installed, or rpm's answer in no form known,
// there is none of them, nor any Pending reboot line (the main menu's
// warning sends the user to the log). The option is never offered with
// nothing to install: where it is offered, Reboot check plans the
// install; where the package is installed it plans nothing.
func TestRebootCheckPluginState(t *testing.T) {
	for _, tc := range []struct {
		name  string
		set   func(*model)
		offer bool
	}{
		{"not installed", func(m *model) { m.pluginMissing = true }, true},
		{"installed, the plugin disabled", func(m *model) { m.pluginDisabled = true }, false},
		{"rpm's answer in no form known", func(m *model) { m.pluginUnread = true }, false},
	} {
		m := newHost(t, "rocky102")
		tc.set(m)
		out := play(m, false, "0").out
		drawn := strings.Contains(out, pluginRow) || strings.Contains(out, "Reboot check") || strings.Contains(out, "Pending reboot")
		if drawn != tc.offer || tc.offer && (!strings.Contains(out, pluginRow) || !strings.Contains(out, pluginWarning) || !strings.Contains(out, "Reboot check")) {
			t.Errorf("%s: drawn %v, want %v:\n%s", tc.name, drawn, tc.offer, out)
		}
		p, err := m.engine(nil).Plan(context.Background(), []engine.Control{control(updatesctl.AutoPlugin)}, &config.Config{})
		switch {
		case tc.offer && (err != nil || len(p.Changes) != 1 || p.Changes[0].ID != updatesctl.ChangePlugin):
			t.Errorf("%s: offered, plan %+v (%v), want the install", tc.name, p.Changes, err)
		case tc.name == "installed, the plugin disabled" && (err != nil || len(p.Changes) != 0):
			t.Errorf("%s: plan %+v (%v), want nothing to install", tc.name, p.Changes, err)
		}
	}
}
