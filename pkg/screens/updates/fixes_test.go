package updates_test

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/cve"
	"github.com/abbott/hardn/pkg/screens/cvefixes"
	updscreen "github.com/abbott/hardn/pkg/screens/updates"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/nav"
	"github.com/abbott/hardn/pkg/ui/prompt"
	"github.com/abbott/hardn/pkg/ui/term"
	"github.com/abbott/hardn/pkg/ui/uitest"
)

// The CVE check on the Auto Updates screen (fixes.go): the saved result
// as cve.View decides it, mapped to the approved words
// (_internal/docs/engineering/engine/gallery-cve.md), and drawn from
// result.json on a fake host. Synthetic values only; no network.

// at is the test clock less d.
func at(d time.Duration) time.Time { return clock().Add(-d) }

const day = 24 * time.Hour

// listed is a Listed result of the family on the release, fresh.
func listed(fam cve.Family, rel cve.Release) cve.Result {
	r := cve.Result{Format: cve.Format, State: cve.Listed, Family: fam, Release: rel, ListsRefreshed: at(2 * day), Checked: at(time.Hour)}
	if fam != cve.FamilyDNF {
		r.DataGenerated = at(day)
	}
	return r
}

var (
	relDebian = cve.Release{Distro: "debian", Name: "Debian", Version: "13"}
	relAlpine = cve.Release{Distro: "alpine", Name: "Alpine", Version: "3.23"}
	relRocky  = cve.Release{Distro: "rocky", Name: "Rocky Linux", Version: "10"}
	relUbuntu = cve.Release{Distro: "ubuntu", Name: "Ubuntu", Version: "26.04"}
	relPVE    = cve.Release{Distro: "proxmox", Name: "Proxmox VE", Version: "9"}
)

// ids are n CVE ids from CVE-2026-<from>.
func ids(from, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("CVE-2026-%04d", from+i)
	}
	return out
}

// aptGroups are Debian 13's: openssl, a kernel whose fix is a new kernel
// package, a held package: 12 CVEs in 3 packages.
func aptGroups() []cve.Group {
	return []cve.Group{
		{Title: "openssl", Installed: "3.5.1-1", Update: "3.5.4-1~deb13u1", Packages: []string{"libssl3t64", "openssl"}, CVEs: ids(1, 2), Reboot: cve.RebootNone},
		{Title: "linux", Installed: "6.12.41-1", Update: "6.12.57-1", Packages: []string{"linux-image-amd64"}, CVEs: ids(3, 7), Reboot: cve.RebootAfterUpdate},
		{Title: "libxml2", Installed: "2.12.7+dfsg-3", Update: "2.12.7+dfsg-3+deb13u1", Packages: []string{"libxml2"}, CVEs: ids(10, 3), Reboot: cve.RebootNone, Held: true},
	}
}

// xenGroups are Alpine's: updates whose fixes name no CVE id, 3 fixes in
// 2 packages.
func xenGroups() []cve.Group {
	return []cve.Group{
		{Title: "xen", Installed: "4.20.1-r0", Update: "4.20.1-r2", Packages: []string{"xen-libs"}, Other: []string{"XSA-238", "XSA-239"}, Reboot: cve.RebootNone},
		{Title: "xen", Installed: "4.20.1-r0", Update: "4.20.1-r2", Packages: []string{"xen-hypervisor"}, Other: []string{"XSA-240"}, Reboot: cve.RebootAfterUpdate},
		{Title: "qemu", Installed: "10.0.2-r0", Update: "10.0.2-r1", Packages: []string{"qemu"}, Other: []string{"XSA-241"}, Reboot: cve.RebootNone},
	}
}

// notChecked are n packages not checked, the first with two CVEs.
func notChecked(n int) []cve.NotChecked {
	reasons := []cve.Reason{cve.NotFromVendor, cve.VersionNotRead, cve.NotInData, cve.Incomplete}
	names := []string{"zoom", "libfoo1", "curl", "libbar2"}
	out := []cve.NotChecked{{Name: names[0], Reason: reasons[0], CVE: "CVE-2026-0100"}}
	for i := range n {
		out = append(out, cve.NotChecked{Name: names[i], Reason: reasons[i], CVE: "CVE-2026-0101"})
	}
	return out[:n+1]
}

// cveState is one saved result on one host: nil saves none.
type cveState struct {
	name, host string
	result     func() *cve.Result
	// lines are the answers, after which the screen returns.
	lines []string
}

func ptr(r cve.Result) *cve.Result { return &r }

// cveStates are the Auto Updates screen's goldens, one per row state, and
// the Security Fixes screen's, opened from it.
func cveStates() []cveState {
	with := func(r cve.Result, f func(*cve.Result)) func() *cve.Result {
		return func() *cve.Result { f(&r); return &r }
	}
	deb := listed(cve.FamilyDebian, relDebian)
	return []cveState{
		{"count", "debian13", with(deb, func(r *cve.Result) { r.Groups = aptGroups() }), []string{"0"}},
		{"one", "debian13", with(deb, func(r *cve.Result) { r.Groups = aptGroups()[:1]; r.Groups[0].CVEs = ids(1, 1) }), []string{"0"}},
		{"none", "debian13", with(deb, func(*cve.Result) {}), []string{"0"}},
		{"lists-old", "debian13", with(deb, func(r *cve.Result) { r.Groups, r.ListsRefreshed = aptGroups(), at(9*day+time.Hour) }), []string{"0"}},
		{"data-old", "debian13", with(deb, func(r *cve.Result) { r.Groups, r.DataGenerated = aptGroups(), at(4*day+time.Hour) }), []string{"0"}},
		{"failed", "debian13", func() *cve.Result {
			return ptr(cve.Result{Format: cve.Format, State: cve.Failed, Fail: cve.FailFetch, Family: cve.FamilyDebian, Release: relDebian, Checked: at(time.Hour)})
		}, []string{"0"}},
		{"no-data", "debian13", func() *cve.Result {
			return ptr(cve.Result{Format: cve.Format, State: cve.NoData, Family: cve.FamilyDebian, Release: relDebian, Checked: at(time.Hour)})
		}, []string{"0"}},
		{"not-covered", "pve9", func() *cve.Result {
			return ptr(cve.Result{Format: cve.Format, State: cve.NotCovered, Release: relPVE, Checked: at(time.Hour)})
		}, []string{"0"}},
		{"no-result", "debian13", func() *cve.Result { return nil }, []string{"0"}},
		{"no-lists", "debian13", func() *cve.Result {
			return ptr(cve.Result{Format: cve.Format, State: cve.NoLists, Family: cve.FamilyDebian, Release: relDebian, Checked: at(time.Hour)})
		}, []string{"0"}},
		{"not-checked", "debian13", with(deb, func(r *cve.Result) { r.NotChecked = notChecked(4) }), []string{"0"}},
		{"not-checked-one", "debian13", with(deb, func(r *cve.Result) { r.NotChecked = notChecked(1) }), []string{"0"}},
		{"count-not-checked", "debian13", with(deb, func(r *cve.Result) { r.Groups, r.NotChecked = aptGroups(), notChecked(4) }), []string{"0"}},
		// Expired lists win over their age and the count.
		{"lists-expired", "debian13", with(deb, func(r *cve.Result) {
			r.Groups, r.ListsRefreshed, r.ValidUntil = aptGroups(), at(9*day+time.Hour), at(time.Minute)
		}), []string{"0"}},
		{"fixes-only", "alpine323", with(listed(cve.FamilyAlpine, relAlpine), func(r *cve.Result) { r.Groups = xenGroups() }), []string{"0"}},
		// The Security Fixes screen: chosen, then 0 twice.
		{"fixes-apt", "debian13", with(deb, func(r *cve.Result) { r.Groups, r.NotChecked = aptGroups(), notChecked(4) }), []string{"1", "0", "0"}},
		{"fixes-not-checked-only", "debian13", with(deb, func(r *cve.Result) { r.NotChecked = notChecked(2) }), []string{"1", "0", "0"}},
		{"fixes-apk", "alpine323", with(listed(cve.FamilyAlpine, relAlpine), func(r *cve.Result) {
			r.Groups = []cve.Group{
				{Title: "openssh", Installed: "10.0_p1-r9", Update: "10.0_p1-r10", Packages: []string{"openssh", "openssh-server"}, CVEs: ids(21, 1), Reboot: cve.RebootNone},
				{Title: "xen", Installed: "4.20.1-r0", Update: "4.20.1-r2", Packages: []string{"xen-libs"}, CVEs: ids(31, 1), Other: []string{"XSA-238", "XSA-239", "XSA-240"}, Reboot: cve.RebootNone},
			}
		}), []string{"2", "0", "0"}},
		{"fixes-dnf", "rocky102", with(listed(cve.FamilyDNF, relRocky), func(r *cve.Result) {
			r.Groups = []cve.Group{
				{Title: "kernel", Installed: "6.12.0-55.12.1.el10_0", Update: "6.12.0-55.20.1.el10_0", Packages: []string{"kernel-core", "kernel-modules"}, CVEs: ids(5, 4), Reboot: cve.RebootAfterUpdate},
				{Title: "openssl", Installed: "1:3.2.2-16.el10_0.2", Update: "1:3.2.2-16.el10_0.4", Packages: []string{"openssl", "openssl-libs"}, CVEs: ids(1, 2), Reboot: cve.RebootNone},
			}
			r.NotChecked = []cve.NotChecked{{Name: "kernel", Reason: cve.KernelNotRecognised}}
		}), []string{"2", "0", "0"}},
		// Every group needs only a reboot: nothing to install.
		{"fixes-reboot", "debian13", with(deb, func(r *cve.Result) {
			r.Groups = []cve.Group{{Title: "linux", Installed: "6.12.41-1", Update: "6.12.57-1", Packages: []string{"linux-image-amd64"}, CVEs: ids(3, 7), Reboot: cve.RebootNeeded}}
		}), []string{"1", "0", "0"}},
		{"fixes-reboot-mixed", "debian13", with(deb, func(r *cve.Result) {
			r.Groups = []cve.Group{aptGroups()[0], {Title: "linux", Installed: "6.12.41-1", Update: "6.12.57-1", Packages: []string{"linux-image-amd64"}, CVEs: ids(3, 7), Reboot: cve.RebootNeeded}}
		}), []string{"1", "0", "0"}},
		{"fixes-not-carried", "ubuntu2604", with(listed(cve.FamilyUbuntu, relUbuntu), func(r *cve.Result) {
			r.NotChecked = []cve.NotChecked{{Name: "lxc", Reason: cve.NotCarried}}
		}), []string{"1", "0", "0"}},
	}
}

// playCVE runs the screen on host with the result saved (none for nil) and
// checkCVEs on, on env, answering lines.
func playCVE(t *testing.T, env term.Env, st cveState) (string, *model) {
	t.Helper()
	m := newHost(t, st.host)
	if r := st.result(); r != nil {
		if err := cve.Save(context.Background(), m.f, "", *r); err != nil {
			t.Fatalf("%s: save: %v", st.name, err)
		}
	}
	var out bytes.Buffer
	p := playWith(m, false, func(o *updscreen.Options) {
		o.Prompter = nav.Prompter{Ctx: component.NewCtx(env), In: prompt.New(uitest.NewTypist(&out, st.lines...), false), Out: env.Writer(&out)}
		o.Fixes = cvefixes.Updates(func(ctx context.Context) (cve.Result, bool) { return cve.Load(ctx, m.f, "") })
	})
	if p.err != nil {
		t.Errorf("%s: Run = %v", st.name, p.err)
	}
	return out.String(), m
}

// TestCVEGoldens pins the Auto Updates screen with each saved result, and
// the Security Fixes screen it opens, on the core set. The files are
// testdata/golden/cve/<state>.golden.
func TestCVEGoldens(t *testing.T) {
	for _, st := range cveStates() {
		uitest.Golden(t, "cve/"+st.name, uitest.Core(), func(env term.Env) string {
			out, _ := playCVE(t, env, st)
			return out
		})
	}
}

// TestCVEScreens holds the screens to the approved words, plain at 120
// columns: the row, the option where there is a list, the list's
// sections and closing line.
func TestCVEScreens(t *testing.T) {
	const (
		row    = "Security Fixes       "
		option = ") Security fixes       List CVEs and updates"
	)
	tests := map[string]struct{ want, not []string }{
		"count":             {[]string{"[ ] " + row + "12 CVEs in 3 packages", "1" + option}, nil},
		"one":               {[]string{"[ ] " + row + "1 CVE in 1 package", "1" + option}, nil},
		"none":              {[]string{" -  " + row + "None waiting"}, []string{option}},
		"lists-old":         {[]string{"[ ] " + row + "Package lists 9 days old"}, []string{option}},
		"data-old":          {[]string{"[ ] " + row + "CVE data 4 days old"}, []string{option}},
		"failed":            {[]string{"[ ] " + row + "Check failed"}, []string{option}},
		"no-data":           {[]string{" -  " + row + "No data for Debian 13"}, []string{option}},
		"not-covered":       {[]string{" -  " + row + "Not covered on Proxmox VE 9"}, []string{option}},
		"no-result":         {[]string{" -  " + row + "Not checked yet"}, []string{option}},
		"no-lists":          {[]string{"[ ] " + row + "No package lists"}, []string{option}},
		"not-checked":       {[]string{"[ ] " + row + "4 packages not checked", "1" + option}, nil},
		"not-checked-one":   {[]string{"[ ] " + row + "1 package not checked", "1" + option}, nil},
		"count-not-checked": {[]string{"[ ] " + row + "12 CVEs in 3 packages", "1" + option}, []string{"packages not checked"}},
		"lists-expired":     {[]string{"[ ] " + row + "Package lists expired"}, []string{option, "days old"}},
		"fixes-only":        {[]string{"[ ] " + row + "3 fixes in 2 packages", "2" + option}, []string{"CVEs in", "CVE in"}},
		"fixes-apt": {[]string{"# Security Fixes #", "CVE-2026-0003 and 6 more", "Needed after the update", "Hold                 On",
			"  Not checked ---", "zoom                 Not from Debian", "libbar2              Install not finished",
			"  Install with apt upgrade.\n"}, []string{"or turn on"}},
		"fixes-not-checked-only": {[]string{"  Not checked ---", "libfoo1              Version not read"}, []string{" -  Installed "}},
		"fixes-apk": {[]string{"2" + option, "Use Upgrade openssh on SSH.", "Other IDs            XSA-238 and 2 more",
			"  Install with apk -U upgrade, or turn on Auto Updates.\n"}, []string{"Not checked"}},
		"fixes-dnf": {[]string{"2" + option, "  openssl ---", "  kernel ---", " -  Installed            1:3.2.2-16.el10_0.2",
			" -  Installed            6.12.0-55.12.1.el10_0", "kernel               Kernel not recognized",
			"  Install with dnf upgrade --security, or turn on Auto Updates.\n"}, []string{"RLSA-"}},
		"fixes-reboot":       {[]string{"Reboot               Needed\n", "  Reboot to use the installed kernel.\n"}, []string{"Install with", "or turn on"}},
		"fixes-reboot-mixed": {[]string{"Reboot               Needed\n", "  Install with apt upgrade.\n"}, []string{"Reboot to use"}},
		"fixes-not-carried":  {[]string{"  Not checked ---", "lxc                  Update not in repositories"}, nil},
	}
	env := term.Resolve(term.Options{}, term.Facts{Width: 120})
	for _, st := range cveStates() {
		tt, ok := tests[st.name]
		if !ok {
			t.Errorf("%s: not tested", st.name)
			continue
		}
		out, m := playCVE(t, env, st)
		for _, w := range tt.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: no %q in\n%s", st.name, w, out)
			}
		}
		for _, n := range tt.not {
			if strings.Contains(out, n) {
				t.Errorf("%s: %q in\n%s", st.name, n, out)
			}
		}
		for _, c := range m.f.Calls() {
			if c.Op == "run" && len(c.Argv) > 0 && strings.Contains(strings.Join(c.Argv, " "), "debsecan") {
				t.Errorf("%s: the check ran: %v", st.name, c.Argv)
			}
		}
	}
}

// TestCVEOff: with checkCVEs off (Options.Fixes nil) nothing is read of the
// CVE cache and the screen is drawn as without the check.
func TestCVEOff(t *testing.T) {
	env := term.Resolve(term.Options{}, term.Facts{Width: 120})
	st := cveStates()[0]
	m := newHost(t, st.host)
	if err := cve.Save(context.Background(), m.f, "", *st.result()); err != nil {
		t.Fatal(err)
	}
	before := len(m.f.Calls())
	var out bytes.Buffer
	p := playWith(m, false, func(o *updscreen.Options) {
		o.Prompter = nav.Prompter{Ctx: component.NewCtx(env), In: prompt.New(uitest.NewTypist(&out, "0"), false), Out: env.Writer(&out)}
	})
	if p.err != nil {
		t.Fatal(p.err)
	}
	if strings.Contains(out.String(), "Security Fixes") || strings.Contains(out.String(), "Security fixes") {
		t.Errorf("drawn:\n%s", out.String())
	}
	for _, c := range m.f.Calls()[before:] {
		if strings.HasPrefix(c.Path, "/var/lib/hardn/cve") {
			t.Errorf("read with checkCVEs off: %s %s", c.Op, c.Path)
		}
	}
}
