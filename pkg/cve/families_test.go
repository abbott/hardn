package cve

import (
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/cve/apk"
	"github.com/abbott/hardn/pkg/cve/apt"
	"github.com/abbott/hardn/pkg/cve/deb"
	"github.com/abbott/hardn/pkg/cve/dnf"
	"github.com/abbott/hardn/pkg/cve/ubuntu"
)

// Each family's answer with something not established carries every such
// thing as a NotChecked entry: nothing a family package reports as unknown
// is dropped. One more reason value than any family names today maps to
// Other, never to nothing.

func listOf(fill func(*list)) Result {
	var l list
	fill(&l)
	var r Result
	l.into(&r)
	return r
}

// byName is entries as "name reason cve".
func byName(ns []NotChecked) map[string]bool {
	out := map[string]bool{}
	for _, n := range ns {
		out[n.Name+" "+string(n.Reason)+" "+n.CVE] = true
	}
	return out
}

func TestAptUnknownsCarried(t *testing.T) {
	var r apt.Result
	r.Status = apt.StatusChecked
	for w := apt.WhyVersion; w <= apt.WhySignedSource+1; w++ {
		r.Unknown = append(r.Unknown, apt.Unknown{Package: "pkg" + strconv.Itoa(int(w)), Why: w})
	}
	r.NotFromVendor = []apt.NotFromVendor{{Package: "nginx", Source: "nginx"}}
	r.Incomplete = []apt.Incomplete{{Package: "halfpkg", State: deb.HalfConfigured}}
	r.Lists = apt.Lists{Missing: []string{"deb.debian.org_debian_dists_trixie_InRelease"}, Unread: []string{"x_InRelease"}}
	got := listOf(func(l *list) { l.addApt(r) })
	if want := len(r.Unknown) + 4; len(got.NotChecked) != want {
		t.Fatalf("%d entries, want %d: %+v", len(got.NotChecked), want, got.NotChecked)
	}
	have := byName(got.NotChecked)
	for _, w := range []string{
		"pkg1 version-not-read ", "pkg10 not-in-data ", "pkg12 version-not-read ", "pkg13 other ",
		"nginx not-from-vendor ", "halfpkg incomplete ", "deb.debian.org_debian_dists_trixie_InRelease other ", "x_InRelease other ",
	} {
		if !have[w] {
			t.Errorf("no %q in %+v", w, got.NotChecked)
		}
	}
}

func TestAptKernelUnknownsCarried(t *testing.T) {
	running := apt.KernelBuild{Package: "linux-image-6.12.121+deb13-cloud-amd64", Version: "6.12.121-1"}
	// A checked kernel: its fixes are groups, its unknown CVEs entries.
	k := apt.Kernels{State: apt.KernelChecked, Source: "linux", Running: running,
		CVEs: []apt.KernelCVE{
			{ID: "CVE-2026-0301", Fix: apt.NeedsNewKernel, FixedIn: "6.12.123-1"},
			{ID: "CVE-2026-0303", Fix: apt.FixedAfterReboot, FixedIn: "6.12.122-1"},
			{ID: "CVE-2026-99988", Fix: apt.KernelNotListed},
		},
		Tools: []apt.KernelTool{{Package: "bpftool", Source: "linux", Installed: "7.7.0+7.0.0-44.44", Candidate: "7.7.0+7.0.0-48.48",
			CVEs: []apt.KernelCVE{{ID: "CVE-2026-0400", Fix: apt.UpdateFixes}, {ID: "CVE-2026-0401", Fix: apt.KernelNotListed}}}},
	}
	for w := apt.KernelWhyNoData; w <= apt.KernelWhyName+1; w++ {
		k.Unknown = append(k.Unknown, apt.UnknownKernel{Package: running.Package, CVE: "CVE-2026-" + strconv.Itoa(1000+int(w)), Why: w})
	}
	got := listOf(func(l *list) { l.addAptKernels(k) })
	want := []Group{
		{Title: "linux", Installed: "7.7.0+7.0.0-44.44", Update: "7.7.0+7.0.0-48.48", Packages: []string{"bpftool"}, CVEs: []string{"CVE-2026-0400"}, Reboot: RebootNone},
		{Title: "linux", Installed: "6.12.121-1", Update: "6.12.123-1", Packages: []string{running.Package}, CVEs: []string{"CVE-2026-0301"}, Reboot: RebootAfterUpdate},
		{Title: "linux", Installed: "6.12.121-1", Update: "6.12.122-1", Packages: []string{running.Package}, CVEs: []string{"CVE-2026-0303"}, Reboot: RebootNeeded},
	}
	if !reflect.DeepEqual(got.Groups, want) {
		t.Errorf("groups\n got %+v\nwant %+v", got.Groups, want)
	}
	if len(got.NotChecked) != len(k.Unknown) {
		t.Errorf("%d entries, want %d", len(got.NotChecked), len(k.Unknown))
	}
	if have := byName(got.NotChecked); !have[running.Package+" not-in-data CVE-2026-1017"] || !have[running.Package+" other CVE-2026-1019"] ||
		!have[running.Package+" kernel-not-recognised CVE-2026-1003"] || !have[running.Package+" not-from-vendor CVE-2026-1006"] {
		t.Errorf("%+v", got.NotChecked)
	}
	// A kernel not established: one entry for it, besides its CVEs'.
	u := apt.Kernels{State: apt.KernelUnknown, Why: apt.KernelWhyRelease, Unknown: []apt.UnknownKernel{{Package: "linux-image-x", Why: apt.KernelWhyData}}}
	got = listOf(func(l *list) { l.addAptKernels(u) })
	if want := []NotChecked{{Name: "kernel", Reason: KernelNotRecognised}, {Name: "linux-image-x", Reason: Other}}; !reflect.DeepEqual(got.NotChecked, want) || got.Groups != nil {
		t.Errorf("%+v", got)
	}
}

func TestUbuntuUnknownsCarried(t *testing.T) {
	var r ubuntu.Result
	for w := ubuntu.WhyNone + 1; w <= ubuntu.WhyKernel+1; w++ {
		r.Unknown = append(r.Unknown, ubuntu.Unknown{Package: "pkg" + strconv.Itoa(int(w)), Why: w, CVE: "CVE-2026-" + strconv.Itoa(1000+int(w))})
	}
	r.ProFix = []ubuntu.Group{{Source: "7zip", Binaries: []ubuntu.Binary{{Name: "7zip"}, {Name: "7zip-standalone"}}}}
	r.NotFromVendor = []ubuntu.Group{{Source: "nginx", Binaries: []ubuntu.Binary{{Name: "nginx"}}, WouldApply: 3}}
	r.Groups = []ubuntu.Group{{Source: "accountsservice", Binaries: []ubuntu.Binary{
		{Name: "accountsservice", Installed: "23.13.9-8ubuntu5.1", Candidate: "23.13.9-8ubuntu5.2"},
		{Name: "libaccountsservice0", Installed: "23.13.9-8ubuntu5", Candidate: "23.13.9-8ubuntu5.2", Held: true}},
		CVEs: []ubuntu.Listed{{ID: "CVE-2026-61898"}, {ID: "CVE-2026-61897"}}}}
	r.NotCarried = []ubuntu.Carried{{Source: "lxc", CVE: "CVE-2026-39402"}, {Source: "lxc", CVE: "CVE-2026-39403"}, {Source: "zlib", CVE: "CVE-2026-4738"}}
	inv := apt.Inventory{Native: "amd64", Incomplete: []deb.Package{{Name: "halfpkg", Arch: "amd64"}}}
	got := listOf(func(l *list) { l.addUbuntu(r); l.addIncomplete(inv) })
	if want := len(r.Unknown) + 6; len(got.NotChecked) != want {
		t.Fatalf("%d entries, want %d: %+v", len(got.NotChecked), want, got.NotChecked)
	}
	have := byName(got.NotChecked)
	for _, w := range []string{"7zip pro-fix ", "7zip-standalone pro-fix ", "nginx not-from-vendor ", "halfpkg incomplete ", "lxc not-carried ", "zlib not-carried ",
		"pkg1 other CVE-2026-1001", "pkg8 other CVE-2026-1008", "pkg9 version-not-read CVE-2026-1009", "pkg14 kernel-not-recognised CVE-2026-1014", "pkg15 other CVE-2026-1015"} {
		if !have[w] {
			t.Errorf("no %q in %+v", w, got.NotChecked)
		}
	}
	want := []Group{{Title: "accountsservice", Installed: "23.13.9-8ubuntu5", Update: "23.13.9-8ubuntu5.2",
		Packages: []string{"accountsservice", "libaccountsservice0"}, CVEs: []string{"CVE-2026-61897", "CVE-2026-61898"}, Reboot: RebootNone, Held: true}}
	if !reflect.DeepEqual(got.Groups, want) {
		t.Errorf("groups\n got %+v\nwant %+v", got.Groups, want)
	}
}

// TestUbuntuKernelNotCarried: a CVE the running kernel or a tool package
// is affected by, and no kernel or candidate the host has fixes, is its
// kernel source not checked, once, NotCarried; a kernel not checked adds
// none of these (addAptKernels notes it whole).
func TestUbuntuKernelNotCarried(t *testing.T) {
	k := apt.Kernels{State: apt.KernelChecked, Source: "linux", Running: apt.KernelBuild{Package: "linux-image-7.0.0-44-generic", Version: "7.0.0-44.44"},
		CVEs: []apt.KernelCVE{
			{ID: "CVE-2026-0301", Fix: apt.KernelNotListed, Affected: true},
			{ID: "CVE-2026-0302", Fix: apt.KernelNotListed, Affected: true},
			{ID: "CVE-2026-0303", Fix: apt.KernelNotListed},
			{ID: "CVE-2026-0304", Fix: apt.NeedsNewKernel, Affected: true, FixedIn: "7.0.0-48.48"},
		},
		Tools: []apt.KernelTool{
			{Package: "linux-tools-common", Source: "linux-hwe", CVEs: []apt.KernelCVE{{ID: "CVE-2026-0400", Fix: apt.KernelNotListed, Affected: true}}},
			{Package: "bpftool", Source: "linux", Installed: "1", Candidate: "2", CVEs: []apt.KernelCVE{{ID: "CVE-2026-0401", Fix: apt.UpdateFixes, Affected: true}}},
		},
	}
	got := listOf(func(l *list) { l.addUbuntuNotCarried(k) })
	if want := []NotChecked{{Name: "linux", Reason: NotCarried}, {Name: "linux-hwe", Reason: NotCarried}}; !reflect.DeepEqual(got.NotChecked, want) {
		t.Errorf("%+v", got.NotChecked)
	}
	k.State = apt.KernelUnknown
	if got := listOf(func(l *list) { l.addUbuntuNotCarried(k) }); got.NotChecked != nil {
		t.Errorf("kernel not checked: %+v", got.NotChecked)
	}
}

// TestApkArchUnknown: with apk's arch not known and a network repository,
// which repositories have lists is not established: one entry, Other.
func TestApkArchUnknown(t *testing.T) {
	for _, tc := range []struct {
		lists apk.Lists
		entry bool
	}{
		{apk.Lists{Network: true}, true},
		{apk.Lists{Network: true, Arch: "x86_64"}, false},
		{apk.Lists{}, false}, // local repositories only: no index is cached
	} {
		got := listOf(func(l *list) { l.addApk(apk.Result{Status: apk.StatusChecked, Lists: tc.lists}) })
		want := []NotChecked(nil)
		if tc.entry {
			want = []NotChecked{{Name: apk.ArchFile, Reason: Other}}
		}
		if !reflect.DeepEqual(got.NotChecked, want) {
			t.Errorf("%+v: %+v", tc.lists, got.NotChecked)
		}
	}
}

// TestNoUserinfo: a repository's credentials are not saved, in a name or
// in Error.
func TestNoUserinfo(t *testing.T) {
	for in, want := range map[string]string{
		"https://user:tok@repo.example/alpine/v3.23/main":      "https://repo.example/alpine/v3.23/main",
		"http://u@p@repo.example:8080/x?y@z":                   "http://repo.example:8080/x?y@z",
		"apk: repository HTTPS://a:b@h/v3.22/main is of v3.22": "apk: repository HTTPS://h/v3.22/main is of v3.22",
		"https://repo.example/alpine/v3.23/main":               "https://repo.example/alpine/v3.23/main",
		"/home/builder@x/packages/main":                        "/home/builder@x/packages/main",
		"nginx":                                                "nginx",
	} {
		if got := noUserinfo(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	got := listOf(func(l *list) {
		l.addApk(apk.Result{Status: apk.StatusChecked, Other: []apk.Repository{{URL: "https://user:tok@repo.example/alpine/v3.23/main"}},
			Lists: apk.Lists{Missing: []string{"https://ci:secret@mirror.example/alpine/v3.23/community"}}})
	})
	for _, n := range got.NotChecked {
		if strings.Contains(n.Name, "tok") || strings.Contains(n.Name, "secret") {
			t.Errorf("saved %q", n.Name)
		}
	}
}

func TestApkUnknownsCarried(t *testing.T) {
	r := apk.Result{Status: apk.StatusChecked}
	for w := apk.WhyNoOrigin; w <= apk.WhyName+1; w++ {
		r.Unknown = append(r.Unknown, apk.Unknown{Package: "pkg" + strconv.Itoa(int(w)), Why: w})
	}
	r.Other = []apk.Repository{{URL: "/home/builder/packages/main"}}
	r.Lists.Missing = []string{"https://dl-cdn.alpinelinux.org/alpine/v3.23/community"}
	r.Groups = []apk.Group{{Origin: "zlib", Binaries: []apk.Binary{{Name: "zlib", Installed: "1.3.1-r2", Candidate: "1.4-r0"}},
		Advisories: []apk.Advisory{{ID: "CVE-2026-85091", CVE: true}, {ID: "XSA-349"}, {ID: "CVE-2026-4738", CVE: true}}}}
	got := listOf(func(l *list) { l.addApk(r) })
	if want := len(r.Unknown) + 2; len(got.NotChecked) != want {
		t.Fatalf("%d entries, want %d: %+v", len(got.NotChecked), want, got.NotChecked)
	}
	have := byName(got.NotChecked)
	for _, w := range []string{"pkg2 version-not-read ", "pkg7 other ", "/home/builder/packages/main not-from-vendor ",
		"https://dl-cdn.alpinelinux.org/alpine/v3.23/community other "} {
		if !have[w] {
			t.Errorf("no %q in %+v", w, got.NotChecked)
		}
	}
	want := []Group{{Title: "zlib", Installed: "1.3.1-r2", Update: "1.4-r0", Packages: []string{"zlib"},
		CVEs: []string{"CVE-2026-4738", "CVE-2026-85091"}, Other: []string{"XSA-349"}, Reboot: RebootNone}}
	if !reflect.DeepEqual(got.Groups, want) {
		t.Errorf("groups\n got %+v\nwant %+v", got.Groups, want)
	}
}

// TestDnfGroupsBySource: dnf's advisories grouped by source package (rpm's
// answer, dnf.ReadSources): one group per source and reboot, its Installed
// the lowest installed instance, its Update the highest fix, its CVEs the
// union of its advisories', sorted, each once. An advisory of the kernel
// flavour not running is an ordinary group; a package rpm did not answer
// for, or whose instances' sources disagree, its own group; a kernel not
// established is NotChecked, KernelNotRecognised, whatever the reason.
func TestDnfGroupsBySource(t *testing.T) {
	kernelPkg := dnf.NEVRA{Name: "kernel-core", Version: "5.14.0", Release: "687.34.1.el9_8", Arch: "x86_64"}
	newKernel := dnf.Advisory{ID: "RLSA-2026:49870", CVEs: []string{"CVE-2026-10001"}, Packages: []dnf.NEVRA{kernelPkg,
		{Name: "kernel-tools", Version: "5.14.0", Release: "687.34.1.el9_8", Arch: "x86_64"}}, Kernel: true}
	other := dnf.Advisory{ID: "ELSA-2026-1", CVEs: []string{"CVE-2026-10002"}, Packages: []dnf.NEVRA{{Name: "kernel-core", Version: "5.14.0", Release: "1.el9", Arch: "x86_64"}}, Kernel: true}
	openssl := dnf.Advisory{ID: "RLSA-2026:2", CVEs: []string{"CVE-2026-10003", "CVE-2026-10004"}, Packages: []dnf.NEVRA{
		{Name: "openssl", Epoch: 1, Version: "3.5.1", Release: "4.el9_8", Arch: "x86_64"},
		{Name: "openssl-libs", Epoch: 1, Version: "3.5.1", Release: "5.el9_8", Arch: "x86_64"}}}
	openssl2 := dnf.Advisory{ID: "RLSA-2026:4", CVEs: []string{"CVE-2025-9000", "CVE-2026-10004"}, Packages: []dnf.NEVRA{
		{Name: "openssl-libs", Epoch: 1, Version: "3.5.1", Release: "7.el9_8", Arch: "x86_64"}}}
	noCVE := dnf.Advisory{ID: "RLSA-2026:3", Packages: []dnf.NEVRA{{Name: "tzdata", Version: "2026a", Release: "1.el9", Arch: "noarch"}}}
	mixed := dnf.Advisory{ID: "RLSA-2026:5", CVEs: []string{"CVE-2026-10006"}, Packages: []dnf.NEVRA{{Name: "odd", Version: "2", Release: "1.el9", Arch: "x86_64"}}}
	reboot := dnf.Advisory{ID: "RLSA-2026:111239", CVEs: []string{"CVE-2026-10005"}, Packages: []dnf.NEVRA{{Name: "kernel-core", Version: "5.14.0", Release: "741.33.1.el9_9", Arch: "x86_64"}}, Kernel: true}
	r := dnf.Result{State: dnf.Listed, Advisories: []dnf.Advisory{newKernel, other, openssl, openssl2, noCVE, mixed}}
	k := dnf.Kernels{State: dnf.KernelUnknown, Reason: dnf.KernelInstalled, Err: errors.New("x"), Advisories: []dnf.KernelAdvisory{
		{Advisory: newKernel, Fix: dnf.NeedsNewKernel}, {Advisory: other, Fix: dnf.OtherFlavour}, {Advisory: reboot, Fix: dnf.FixedAfterReboot}}}
	in := func(name, version, release, src string) dnf.Installed {
		e := dnf.EVR{Version: version, Release: release}
		if strings.HasPrefix(name, "openssl") {
			e.Epoch = 1
		}
		return dnf.Installed{Name: name, EVR: e, Arch: "x86_64", Source: src}
	}
	installed := map[string][]dnf.Installed{
		"kernel-core":  {in("kernel-core", "5.14.0", "741.34.1.el9_9", "kernel"), in("kernel-core", "5.14.0", "687.10.1.el9_8.0.1", "kernel")},
		"kernel-tools": {in("kernel-tools", "5.14.0", "687.10.1.el9_8.0.1", "kernel")},
		"openssl":      {in("openssl", "3.5.1", "2.el9", "openssl")},
		"openssl-libs": {in("openssl-libs", "3.5.1", "1.el9", "openssl")},
		"odd":          {in("odd", "1", "1.el9", "odd-a"), in("odd", "1", "1.el9", "odd-b")},
	}
	got := listOf(func(l *list) { l.addDnf(r, k, installed) })
	want := []Group{
		{Title: "kernel", Installed: "5.14.0-687.10.1.el9_8.0.1", Update: "5.14.0-1.el9", Packages: []string{"kernel-core"}, CVEs: []string{"CVE-2026-10002"}, Reboot: RebootNone},
		{Title: "kernel", Installed: "5.14.0-687.10.1.el9_8.0.1", Update: "5.14.0-687.34.1.el9_8", Packages: []string{"kernel-core", "kernel-tools"}, CVEs: []string{"CVE-2026-10001"}, Reboot: RebootAfterUpdate},
		{Title: "kernel", Installed: "5.14.0-687.10.1.el9_8.0.1", Update: "5.14.0-741.33.1.el9_9", Packages: []string{"kernel-core"}, CVEs: []string{"CVE-2026-10005"}, Reboot: RebootNeeded},
		{Title: "odd", Installed: "1-1.el9", Update: "2-1.el9", Packages: []string{"odd"}, CVEs: []string{"CVE-2026-10006"}, Reboot: RebootNone},
		{Title: "openssl", Installed: "1:3.5.1-1.el9", Update: "1:3.5.1-7.el9_8", Packages: []string{"openssl", "openssl-libs"},
			CVEs: []string{"CVE-2025-9000", "CVE-2026-10003", "CVE-2026-10004"}, Reboot: RebootNone},
		{Title: "tzdata", Update: "2026a-1.el9", Packages: []string{"tzdata"}, Reboot: RebootNone},
	}
	if !reflect.DeepEqual(got.Groups, want) {
		t.Errorf("groups\n got %+v\nwant %+v", got.Groups, want)
	}
	if want := []NotChecked{{Name: "kernel", Reason: KernelNotRecognised}}; !reflect.DeepEqual(got.NotChecked, want) {
		t.Errorf("not checked %+v", got.NotChecked)
	}

	// rpm not read: each package its own group, as dnf names it.
	got = listOf(func(l *list) {
		l.addDnf(dnf.Result{State: dnf.Listed, Advisories: []dnf.Advisory{openssl, openssl2}}, dnf.Kernels{State: dnf.KernelChecked}, nil)
	})
	if titles := []string{got.Groups[0].Title, got.Groups[1].Title}; len(got.Groups) != 2 || !slices.Equal(titles, []string{"openssl", "openssl-libs"}) ||
		got.Groups[1].Installed != "" || len(got.NotChecked) != 0 {
		t.Errorf("no rpm answer: %+v, %+v", got.Groups, got.NotChecked)
	}

	for _, reason := range []dnf.KernelReason{dnf.KernelReasonNone, dnf.KernelNotListed, dnf.KernelRunning, dnf.KernelInstalled, dnf.KernelNotRead, dnf.KernelPackages, dnf.KernelPackages + 1} {
		got := listOf(func(l *list) { l.addDnf(dnf.Result{State: dnf.Listed}, dnf.Kernels{Reason: reason}, nil) })
		if len(got.NotChecked) != 1 || got.NotChecked[0] != (NotChecked{Name: "kernel", Reason: KernelNotRecognised}) {
			t.Errorf("kernel reason %d: %+v", reason, got.NotChecked)
		}
	}
}

// TestCVEOrder: CVE ids by year, then number; each once.
func TestCVEOrder(t *testing.T) {
	got := sortedSet([]string{"CVE-2026-10000", "TEMP-1", "CVE-2025-9999", "CVE-2026-9999", "CVE-2026-9999", "CVE-2026-1000"}, compareCVE)
	if want := []string{"CVE-2025-9999", "CVE-2026-1000", "CVE-2026-9999", "CVE-2026-10000", "TEMP-1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("%q", got)
	}
}

// TestOddNamesSaved: a name a family returns with a control character in
// it is made printable, so that Save takes the Result.
func TestOddNamesSaved(t *testing.T) {
	r := listOf(func(l *list) {
		l.addApk(apk.Result{Status: apk.StatusChecked,
			Groups:  []apk.Group{{Origin: "zlib\x1b[2J", Binaries: []apk.Binary{{Name: "zlib\n", Installed: "1.3.1-r2", Candidate: "1.4-r0"}}, Advisories: []apk.Advisory{{ID: "CVE-2026-4738", CVE: true}}}},
			Unknown: []apk.Unknown{{Package: "\x00", Why: apk.WhyName}}})
	})
	if r.Groups[0].Title != "zlib [2J" || r.Groups[0].Packages[0] != "zlib" || r.NotChecked[0].Name != "unnamed" {
		t.Errorf("%+v", r)
	}
	r.Format, r.State, r.Family, r.Checked, r.DataGenerated = Format, Listed, FamilyAlpine, storeNow, storeNow
	if err := r.validate(); err != nil {
		t.Error(err)
	}
}
