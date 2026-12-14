package mainmenu

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/cve"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/screens/cvefixes"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/screen"
	"github.com/abbott/hardn/pkg/ui/term"
	"github.com/abbott/hardn/pkg/ui/uitest"
)

// The CVE check's warning on the main menu (StatusOptions.Fixes): read from
// the saved result on each pass, drawn only for a count above zero, routed
// to item 5, Auto Updates. Synthetic results only.

// cveResult is a Listed result of Debian 13, fresh at statusDay, whose
// updates fix n CVEs (none for 0).
func cveResult(n int) cve.Result {
	day := statusDay()
	r := cve.Result{Format: cve.Format, State: cve.Listed, Family: cve.FamilyDebian,
		Release:        cve.Release{Distro: "debian", Name: "Debian", Version: "13"},
		ListsRefreshed: day.Add(-48 * time.Hour), DataGenerated: day.Add(-24 * time.Hour), Checked: day.Add(-time.Hour)}
	if n > 0 {
		g := cve.Group{Title: "openssl", Installed: "3.5.1-1", Update: "3.5.4-1~deb13u1", Packages: []string{"openssl"}, Reboot: cve.RebootNone}
		for i := range n {
			g.CVEs = append(g.CVEs, fmt.Sprintf("CVE-2026-%04d", i+1))
		}
		r.Groups = []cve.Group{g}
	}
	return r
}

// withGroups is cveResult(0) with gs listed.
func withGroups(gs ...cve.Group) cve.Result {
	r := cveResult(0)
	r.Groups = gs
	return r
}

// cveGroup is a group of title with reboot, listing n CVEs from
// CVE-2026-<from>.
func cveGroup(title string, reboot cve.Reboot, from, n int) cve.Group {
	g := cve.Group{Title: title, Installed: "1", Update: "2", Packages: []string{title}, Reboot: reboot}
	for i := range n {
		g.CVEs = append(g.CVEs, fmt.Sprintf("CVE-2026-%04d", from+i))
	}
	return g
}

// cveStatus is the debian13 status host's main menu, its status read once
// with read through cvefixes.Alert as StatusOptions.Fixes, with the main menu's items, heading and
// prompt, as a pass draws it.
func cveStatus(t *testing.T, read cvefixes.Load) screen.MainMenu {
	t.Helper()
	ctx := context.Background()
	_, sys := loadStatusHost(t, "debian13")
	cfg, err := config.Read(ctx, sys, hardnYML)
	if errors.Is(err, fs.ErrNotExist) {
		cfg, err = config.DefaultConfig(), nil
	}
	if err != nil {
		t.Fatal(err)
	}
	vm, err := Status(ctx, StatusOptions{System: sys, Detect: detect.Detect, Config: cfg, Version: "v0.4.0", Now: statusDay, Fixes: cvefixes.Alert(read)})
	if err != nil {
		t.Fatal(err)
	}
	vm.Heading, vm.Prompt = mainHeading, mainPrompt
	vm.Menu = Options{}.items().View()
	return vm
}

// saved reads r as the saved result.
func saved(r cve.Result) cvefixes.Load {
	return func(context.Context) (cve.Result, bool) { return r, true }
}

// TestCVEMenuGolden pins the main menu with the warning, on the core set:
// the debian13 status host, 12 CVEs fixed by updates; 338 fixed by a
// reboot alone (the fixed kernel installed, not running); and 12 and 338,
// some of each. The files are testdata/golden/cve/menu-warning*.golden.
func TestCVEMenuGolden(t *testing.T) {
	for name, r := range map[string]cve.Result{
		"menu-warning":        cveResult(12),
		"menu-warning-reboot": withGroups(cveGroup("linux", cve.RebootNeeded, 1, 338)),
		"menu-warning-both":   withGroups(cveGroup("openssl", cve.RebootNone, 1001, 12), cveGroup("linux", cve.RebootNeeded, 1, 338)),
	} {
		vm := cveStatus(t, saved(r))
		uitest.Golden(t, "cve/"+name, uitest.Core(), func(env term.Env) string {
			return vm.Render(component.NewCtx(env))
		})
	}
}

// TestCVEMenuForms: the warning's three forms, from saved results with
// groups needing only updates, only a reboot, and both; the singulars; a
// CVE listed by an update and a reboot-only group is fixed by the update;
// groups listing no CVE id raise none.
func TestCVEMenuForms(t *testing.T) {
	const (
		updates = "   # Install updates.\n"
		reboot  = "   # Reboot.\n"
		both    = "   # Install updates, then reboot.\n"
	)
	other := cveGroup("xen", cve.RebootNone, 0, 0)
	other.Other = []string{"XSA-238"}
	for _, tc := range []struct {
		name       string
		r          cve.Result
		title, fix string
	}{
		{"updates", withGroups(cveGroup("openssl", cve.RebootNone, 1, 2), cveGroup("linux", cve.RebootAfterUpdate, 3, 7)), "9 CVEs fixed by updates", updates},
		{"one update", withGroups(cveGroup("linux", cve.RebootAfterUpdate, 3, 1)), "1 CVE fixed by updates", updates},
		{"a reboot", withGroups(cveGroup("linux", cve.RebootNeeded, 1, 338)), "338 CVEs fixed by a reboot", reboot},
		{"one reboot", withGroups(cveGroup("linux", cve.RebootNeeded, 1, 1)), "1 CVE fixed by a reboot", reboot},
		{"both", withGroups(cveGroup("openssl", cve.RebootNone, 1001, 12), cveGroup("linux", cve.RebootNeeded, 1, 338)), "350 CVEs fixed by updates and a reboot", both},
		{"in both: the update", withGroups(cveGroup("linux", cve.RebootAfterUpdate, 1, 1), cveGroup("linux", cve.RebootNeeded, 1, 1)), "1 CVE fixed by updates", updates},
		{"other ids only", withGroups(other), "", ""},
	} {
		vm := cveStatus(t, saved(tc.r))
		out := plain80(t, vm)
		if tc.title == "" {
			if vm.Fixes != nil || strings.Contains(out, "# Warning: ") && strings.Contains(out, " fixed by ") {
				t.Errorf("%s: warning %+v", tc.name, vm.Fixes)
			}
			continue
		}
		if want := "   # Warning: " + tc.title + "\n" + tc.fix + "   # Select option: 5) Auto Updates\n"; !strings.Contains(out, want) {
			t.Errorf("%s: no %q in\n%s", tc.name, want, out)
		}
	}
}

// plain80 is vm drawn plain, 80 columns wide.
func plain80(t *testing.T, vm screen.MainMenu) string {
	t.Helper()
	env := term.Resolve(term.Options{}, term.Facts{Width: 80})
	var b strings.Builder
	if _, err := env.Writer(&b).Write([]byte(vm.Render(component.NewCtx(env)))); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// TestCVEMenuWarning: the warning for a count above zero alone, the
// singular at one; none with checkCVEs off (no read), with no result, a
// result of another release, a stale one, or none waiting. Without an
// Auto Updates item the warning has no route line.
func TestCVEMenuWarning(t *testing.T) {
	const warn = "   # Warning: 12 CVEs fixed by updates\n   # Install updates.\n   # Select option: 5) Auto Updates\n"
	plainOut := func(vm screen.MainMenu) string {
		env := term.Resolve(term.Options{}, term.Facts{Width: 80})
		var b strings.Builder
		if _, err := env.Writer(&b).Write([]byte(vm.Render(component.NewCtx(env)))); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	if out := plainOut(cveStatus(t, saved(cveResult(12)))); !strings.Contains(out, warn) {
		t.Errorf("12 CVEs: drawn\n%s", out)
	}
	if out := plainOut(cveStatus(t, saved(cveResult(1)))); !strings.Contains(out, "# Warning: 1 CVE fixed by updates\n") {
		t.Errorf("1 CVE: drawn\n%s", out)
	}
	other := cveResult(12)
	other.Release.Version = "12"
	stale := cveResult(12)
	stale.DataGenerated = statusDay().Add(-5 * 24 * time.Hour)
	for name, read := range map[string]cvefixes.Load{
		"off":             nil,
		"none waiting":    saved(cveResult(0)),
		"no result":       func(context.Context) (cve.Result, bool) { return cve.Result{}, false },
		"another release": saved(other),
		"stale data":      saved(stale),
	} {
		vm := cveStatus(t, read)
		if vm.Fixes != nil || strings.Contains(plainOut(vm), "fixed by updates") {
			t.Errorf("%s: warning %+v", name, vm.Fixes)
		}
	}
	vm := cveStatus(t, saved(cveResult(12)))
	var items []component.MenuItem
	for _, it := range vm.Menu.Items {
		if it.Label != "Auto Updates" {
			items = append(items, it)
		}
	}
	vm.Menu.Items = items
	if out := plainOut(vm); !strings.Contains(out, "   # Warning: 12 CVEs fixed by updates\n   # Install updates.\n\n") {
		t.Errorf("no Auto Updates item: drawn\n%s", out)
	}
}

// TestCVEMenuReadsEachPass: Status reads the saved result on each call, so
// each pass shows what the last check saved.
func TestCVEMenuReadsEachPass(t *testing.T) {
	n := 0
	read := func(context.Context) (cve.Result, bool) {
		n++
		return cveResult(n), true
	}
	_, sys := loadStatusHost(t, "debian13")
	o := StatusOptions{System: sys, Detect: detect.Detect, Config: config.DefaultConfig(), Version: "v0.4.0", Now: statusDay, Fixes: cvefixes.Alert(read)}
	for want := 1; want <= 2; want++ {
		vm, err := Status(context.Background(), o)
		if err != nil {
			t.Fatal(err)
		}
		if vm.Fixes == nil || !strings.HasPrefix(vm.Fixes.Title, fmt.Sprint(want)+" CVE") {
			t.Errorf("pass %d: %+v", want, vm.Fixes)
		}
	}
}
