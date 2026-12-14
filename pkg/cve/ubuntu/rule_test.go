package ubuntu

import (
	"reflect"
	"testing"

	"github.com/abbott/hardn/pkg/cve/deb"
)

func pkg(name, version, src string) deb.Package {
	return deb.Package{Name: name, Arch: "amd64", Version: version, Source: src, SourceVersion: version, State: deb.Installed}
}

func ubuntu(version string) Candidate {
	return Candidate{Version: version, Origin: OriginUbuntu, Installed: OriginUbuntu}
}

func key(name string) Key { return Key{name, "amd64"} }

func TestCheck(t *testing.T) {
	d := mustFixture(t)
	held := pkg("znc", "1.10.1-1", "znc")
	held.Hold = true
	inv := []deb.Package{
		// Listed: below 23.13.9-8ubuntu5.2, the candidate at it.
		pkg("accountsservice", "23.13.9-8ubuntu5.1", "accountsservice"),
		pkg("libaccountsservice0", "23.13.9-8ubuntu5.1", "accountsservice"),
		// Not affected: at the fix.
		pkg("gir1.2-accountsservice-1.0", "23.13.9-8ubuntu5.2", "accountsservice"),
		// ProFix: the candidate only ESM's.
		pkg("7zip", "26.00+dfsg-1", "7zip"),
		// Not carried: the candidate is the installed version.
		pkg("lxc", "1:6.0.6-1ubuntu1", "lxc"),
		// The highest fix: tomcat11's are 11.0.27~us1-… and 11.0.18-…~esm1;
		// at the ESM one is still below the other.
		pkg("libtomcat11-java", "11.0.18-1ubuntu0.1~esm1", "tomcat11"),
		// Fixed per binary: fitsverify's is 4.22+cfitsio4.6.3-1ubuntu0.1~esm1.
		pkg("fitsverify", "4.22+cfitsio4.6.3-1", "cfitsio"),
		pkg("libcfitsio10t64", "4.6.3-1ubuntu0.1~esm1", "cfitsio"),
		// Held, and phased.
		held,
		pkg("znc-push", "1.0.0+git20190521.78d0385+1.10.1-1", "znc"),
		// Not from Ubuntu.
		pkg("znc-backlog", "0.20180824+1.10.1-1", "znc"),
		// Kernels, and a header package left out.
		pkg("linux-image-7.0.0-1007-vmware", "7.0.0-1007.7", "linux-signed-vmware"),
		pkg("linux-headers-7.0.0-1007-vmware", "7.0.0-1007.7", "linux-vmware"),
		pkg("linux-image-virtual", "7.0.0-48.48", "linux-meta"),
		// In no source of the data.
		pkg("bash", "5.3-1ubuntu1", "bash"),
	}
	cands := map[Key]Candidate{
		key("accountsservice"):     ubuntu("23.13.9-8ubuntu5.2"),
		key("libaccountsservice0"): ubuntu("23.13.9-8ubuntu5.3"),
		key("7zip"):                {Version: "26.00+dfsg-1ubuntu0.1~esm1", Origin: OriginESM, Installed: OriginUbuntu},
		key("lxc"):                 ubuntu("1:6.0.6-1ubuntu1"),
		key("libtomcat11-java"):    ubuntu("11.0.27~us1-0ubuntu1~26.04.1"),
		key("fitsverify"):          ubuntu("4.22+cfitsio4.6.3-1ubuntu0.1~esm1"),
		key("znc"):                 ubuntu("1.10.1-1ubuntu0.1~esm1"),
		key("znc-push"):            {Version: "1.0.0+git20190521.78d0385+1.10.1-1ubuntu0.1~esm1", Origin: OriginUbuntu, Installed: OriginUbuntu, Phased: true},
		key("znc-backlog"):         {Version: "0.20180824+1.10.1-1ubuntu0.1~esm1", Origin: OriginOther, Installed: OriginUbuntu},
	}
	got := Check(d, inv, cands)

	want := []Group{
		{Source: "accountsservice",
			Binaries: []Binary{
				{Name: "accountsservice", Arch: "amd64", Installed: "23.13.9-8ubuntu5.1", Candidate: "23.13.9-8ubuntu5.2"},
				{Name: "libaccountsservice0", Arch: "amd64", Installed: "23.13.9-8ubuntu5.1", Candidate: "23.13.9-8ubuntu5.3"},
			},
			CVEs: []Listed{{"CVE-2026-61897", "high", "23.13.9-8ubuntu5.2"}, {"CVE-2026-61898", "high", "23.13.9-8ubuntu5.2"}}},
		{Source: "cfitsio",
			Binaries: []Binary{{Name: "fitsverify", Arch: "amd64", Installed: "4.22+cfitsio4.6.3-1", Candidate: "4.22+cfitsio4.6.3-1ubuntu0.1~esm1"}},
			CVEs:     []Listed{{"CVE-2026-111125", "medium", "4.22+cfitsio4.6.3-1ubuntu0.1~esm1"}, {"CVE-2026-115504", "medium", "4.22+cfitsio4.6.3-1ubuntu0.1~esm1"}}},
		{Source: "tomcat11",
			Binaries: []Binary{{Name: "libtomcat11-java", Arch: "amd64", Installed: "11.0.18-1ubuntu0.1~esm1", Candidate: "11.0.27~us1-0ubuntu1~26.04.1"}},
			CVEs:     []Listed{{"CVE-2026-41284", "medium", "11.0.27~us1-0ubuntu1~26.04.1"}}},
		{Source: "znc",
			Binaries: []Binary{
				{Name: "znc", Arch: "amd64", Installed: "1.10.1-1", Candidate: "1.10.1-1ubuntu0.1~esm1", Held: true},
				{Name: "znc-push", Arch: "amd64", Installed: "1.0.0+git20190521.78d0385+1.10.1-1", Candidate: "1.0.0+git20190521.78d0385+1.10.1-1ubuntu0.1~esm1", Phased: true},
			},
			CVEs: []Listed{{"CVE-2026-82373", "medium", "1.10.1-1ubuntu0.1~esm1"}, {"CVE-2026-82374", "medium", "1.10.1-1ubuntu0.1~esm1"}}},
	}
	if !reflect.DeepEqual(got.Groups, want) {
		t.Errorf("Groups:\n%+v\nwant\n%+v", got.Groups, want)
	}
	wantPro := []Group{{Source: "7zip",
		Binaries: []Binary{{Name: "7zip", Arch: "amd64", Installed: "26.00+dfsg-1", Candidate: "26.00+dfsg-1ubuntu0.1~esm1"}},
		CVEs:     []Listed{{"CVE-2026-14266", "medium", "26.00+dfsg-1ubuntu0.1~esm1"}, {"CVE-2026-125742", "medium", "26.00+dfsg-1ubuntu0.1~esm1"}}}}
	if !reflect.DeepEqual(got.ProFix, wantPro) {
		t.Errorf("ProFix:\n%+v\nwant\n%+v", got.ProFix, wantPro)
	}
	// znc-backlog is below both of znc's CVEs' fixes: two would apply.
	wantOther := []Group{{Source: "znc", Binaries: []Binary{{Name: "znc-backlog", Arch: "amd64", Installed: "0.20180824+1.10.1-1", Candidate: "0.20180824+1.10.1-1ubuntu0.1~esm1"}}, WouldApply: 2}}
	if !reflect.DeepEqual(got.NotFromVendor, wantOther) {
		t.Errorf("NotFromVendor:\n%+v\nwant\n%+v", got.NotFromVendor, wantOther)
	}
	if want := []Carried{{Source: "lxc", CVE: "CVE-2026-39402"}}; !reflect.DeepEqual(got.NotCarried, want) {
		t.Errorf("NotCarried = %+v; want %+v", got.NotCarried, want)
	}
	if len(got.Kernels) != 1 || got.Kernels[0].Name != "linux-image-7.0.0-1007-vmware" || got.Kernels[0].Class != KernelImage {
		t.Errorf("Kernels = %+v; want linux-image-7.0.0-1007-vmware, image", got.Kernels)
	}
	wantUnknown := []Unknown{{Package: "linux-image-virtual", Arch: "amd64", Source: "linux-meta", Why: WhyKernel}}
	if !reflect.DeepEqual(got.Unknown, wantUnknown) {
		t.Errorf("Unknown = %+v; want %+v", got.Unknown, wantUnknown)
	}
	wantCVEs := []string{"CVE-2026-41284", "CVE-2026-61897", "CVE-2026-61898", "CVE-2026-82373", "CVE-2026-82374", "CVE-2026-111125", "CVE-2026-115504"}
	if !reflect.DeepEqual(got.CVEs(), wantCVEs) {
		t.Errorf("CVEs() = %v; want %v", got.CVEs(), wantCVEs)
	}

	wantAffected := []Key{key("7zip"), key("accountsservice"), key("fitsverify"), key("libaccountsservice0"), key("libtomcat11-java"), key("lxc"), key("znc"), key("znc-backlog"), key("znc-push")}
	if a := Affected(d, inv); !reflect.DeepEqual(a, wantAffected) {
		t.Errorf("Affected = %v; want %v", a, wantAffected)
	}
}

// TestCheckUnknown: each case is one affected package not established.
func TestCheckUnknown(t *testing.T) {
	d := mustFixture(t)
	p := pkg("accountsservice", "23.13.9-8ubuntu5.1", "accountsservice")
	cases := []struct {
		name    string
		p       deb.Package
		cands   map[Key]Candidate
		why     Why
		version string
	}{
		{"no candidate", p, nil, WhyNoCandidate, ""},
		{"installed origin not known", p, map[Key]Candidate{key(p.Name): {Version: "23.13.9-8ubuntu5.2", Origin: OriginUbuntu}}, WhyOrigin, p.Version},
		{"candidate origin not known", p, map[Key]Candidate{key(p.Name): {Version: "23.13.9-8ubuntu5.2", Installed: OriginUbuntu}}, WhyOrigin, "23.13.9-8ubuntu5.2"},
		{"candidate not compared", p, map[Key]Candidate{key(p.Name): ubuntu("23.13.9-")}, WhyCandidate, "23.13.9-"},
		{"candidate below installed", p, map[Key]Candidate{key(p.Name): ubuntu("23.13.9-8ubuntu5")}, WhyDisagree, "23.13.9-8ubuntu5"},
		{"installed not compared", pkg("accountsservice", "23.13.9-", "accountsservice"), nil, WhyInstalled, "23.13.9-"},
		// The candidate is asked for another architecture's package.
		{"other architecture", deb.Package{Name: p.Name, Arch: "i386", Version: p.Version, Source: p.Source, State: deb.Installed}, map[Key]Candidate{key(p.Name): ubuntu("23.13.9-8ubuntu5.2")}, WhyNoCandidate, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := Check(d, []deb.Package{c.p}, c.cands)
			if len(r.Groups) != 0 || len(r.ProFix) != 0 || len(r.NotCarried) != 0 {
				t.Errorf("listed or counted: %+v", r)
			}
			want := []Unknown{{Package: c.p.Name, Arch: c.p.Arch, Source: c.p.Source, Version: c.version, Why: c.why}}
			if !reflect.DeepEqual(r.Unknown, want) {
				t.Errorf("Unknown = %+v; want %+v", r.Unknown, want)
			}
		})
	}
}

// TestCheckDataUnknown: a CVE the data does not establish makes every
// installed package of its source Unknown, matched by dpkg's source where
// no test names the binary.
func TestCheckDataUnknown(t *testing.T) {
	d := mustFixture(t, `<criterion test_ref="oval:com.ubuntu.resolute:tst:24600000"`, `<criterion test_ref="oval:com.ubuntu.resolute:tst:999"`)
	inv := []deb.Package{pkg("lxc", "1:6.0.6-1ubuntu1+esm1", "lxc"), pkg("lxc-utils", "1:6.0.6-1ubuntu1+esm1", "lxc"), pkg("bash", "5.3-1", "bash")}
	r := Check(d, inv, nil)
	want := []Unknown{
		{Package: "lxc", Arch: "amd64", Source: "lxc", CVE: "CVE-2026-39402", Why: WhyData, Data: WhyRef},
		{Package: "lxc-utils", Arch: "amd64", Source: "lxc", CVE: "CVE-2026-39402", Why: WhyData, Data: WhyRef},
	}
	if !reflect.DeepEqual(r.Unknown, want) {
		t.Errorf("Unknown = %+v; want %+v", r.Unknown, want)
	}
	if a := Affected(d, inv); len(a) != 0 {
		t.Errorf("Affected = %v; want none", a)
	}

	d = mustFixture(t, `>CVE-2026-39402</cve>`, `>CVE 2026-39402</cve>`)
	r = Check(d, inv[:1], nil)
	// The criterion still gives CVE-2026-39402's fix, which lxc is at; the
	// source's list is not known all the same.
	want = []Unknown{{Package: "lxc", Arch: "amd64", Source: "lxc", Why: WhyData, Data: WhyID}}
	if !reflect.DeepEqual(r.Unknown, want) {
		t.Errorf("source Unknown: %+v; want %+v", r.Unknown, want)
	}
}

func TestCheckNoCandidateVersion(t *testing.T) {
	d := mustFixture(t)
	r := Check(d, []deb.Package{pkg("accountsservice", "23.13.9-8ubuntu5.1", "accountsservice")},
		map[Key]Candidate{key("accountsservice"): {Origin: OriginUbuntu, Installed: OriginUbuntu}})
	if want := []Carried{{"accountsservice", "CVE-2026-61897"}, {"accountsservice", "CVE-2026-61898"}}; !reflect.DeepEqual(r.NotCarried, want) || len(r.Groups) != 0 || len(r.Unknown) != 0 {
		t.Errorf("no candidate: %+v; want %+v not carried", r, want)
	}
	// Installed not from Ubuntu: not checked, whatever the candidate.
	r = Check(d, []deb.Package{pkg("accountsservice", "23.13.9-8ubuntu5.1", "accountsservice")},
		map[Key]Candidate{key("accountsservice"): {Version: "23.13.9-8ubuntu5.2", Origin: OriginUbuntu, Installed: OriginOther}})
	if len(r.NotFromVendor) != 1 || len(r.Groups) != 0 || r.NotFromVendor[0].WouldApply != 2 || len(r.NotFromVendor[0].CVEs) != 0 {
		t.Errorf("installed from another origin: %+v; want NotFromVendor, 2 would apply", r)
	}
	// Two binaries of one source, both from another origin: each CVE once.
	r = Check(d, []deb.Package{pkg("accountsservice", "23.13.9-8ubuntu5.1", "accountsservice"), pkg("libaccountsservice0", "23.13.9-8ubuntu5.1", "accountsservice")},
		map[Key]Candidate{
			key("accountsservice"):     {Version: "23.13.9-8ubuntu5.2", Origin: OriginOther, Installed: OriginUbuntu},
			key("libaccountsservice0"): {Version: "23.13.9-8ubuntu5.2", Origin: OriginUbuntu, Installed: OriginOther},
		})
	if len(r.NotFromVendor) != 1 || len(r.NotFromVendor[0].Binaries) != 2 || r.NotFromVendor[0].WouldApply != 2 {
		t.Errorf("two binaries from another origin: %+v; want one group, 2 would apply", r.NotFromVendor)
	}
	// An ESM candidate below the fix: not carried, not a Pro fix.
	r = Check(d, []deb.Package{pkg("7zip", "26.00+dfsg-1", "7zip")},
		map[Key]Candidate{key("7zip"): {Version: "26.00+dfsg-1ubuntu0.0~esm1", Origin: OriginESM, Installed: OriginUbuntu}})
	if len(r.NotCarried) != 2 || r.NotCarried[0].Source != "7zip" || len(r.ProFix) != 0 {
		t.Errorf("ESM candidate below the fix: %+v; want 2 not carried", r)
	}
}

// split is a Result's kernel packages, "name class", and its Unknown.
func split(r Result) (kernels []string, unknown []Unknown) {
	for _, k := range r.Kernels {
		kernels = append(kernels, k.Name+" "+k.Class.String())
	}
	return kernels, r.Unknown
}

func kernelUnknown(p deb.Package) Unknown {
	return Unknown{Package: p.Name, Arch: p.Arch, Source: p.Source, Why: WhyKernel}
}

// TestCheckKernelLike: a package of the kernel's family that no kernel of
// the data covers is Unknown, never clean; one a kernel covers is in
// Kernels, classed; headers and linux-libc-dev are in neither.
func TestCheckKernelLike(t *testing.T) {
	// Not covered by the data's kernels: an image, a module package of an
	// unmapped flavour, a metapackage (linux-meta*).
	lowlatency := pkg("linux-image-7.0.0-1001-lowlatency", "7.0.0-1001.1", "linux-signed-lowlatency")
	lowlatencyModules := pkg("linux-modules-7.0.0-1001-lowlatency", "7.0.0-1001.1", "linux-lowlatency")
	lowlatencyMeta := pkg("linux-lowlatency", "7.0.0.1001.1", "linux-meta-lowlatency")
	nvidia := pkg("linux-modules-nvidia-580-7.0.0-48-generic", "7.0.0-48.48+1", "linux-restricted-modules")
	hwe := pkg("linux-generic-hwe-22.04", "6.8.0-90.91~22.04.1", "linux-meta-hwe-22.04")
	// By name, whatever the source (made: a kernel built under another
	// source name).
	image := pkg("linux-image-6.12.0-custom", "6.12.0-1", "custom-kernel")
	restricted := pkg("linux-restricted-modules-6.12.0-custom", "6.12.0-1", "custom-lrm")
	// Of the kernel linux.
	modules := pkg("linux-modules-7.0.0-48-generic", "7.0.0-48.48", "linux")
	signed := pkg("linux-image-7.0.0-48-generic", "7.0.0-48.48", "linux-signed")
	meta := pkg("linux-virtual", "7.0.0-48.48", "linux-meta")
	tools := []deb.Package{
		pkg("bpftool", "7.7.0+7.0.0-48.48", "linux"),
		pkg("linux-perf", "7.0.0-48.48", "linux"),
		pkg("linux-tools-common", "7.0.0-48.48", "linux"),
		pkg("linux-tools-7.0.0-48-generic", "7.0.0-48.48", "linux"),
		pkg("linux-cloud-tools-common", "7.0.0-48.48", "linux"),
	}
	// Never either.
	never := []deb.Package{
		pkg("linux-headers-7.0.0-48", "7.0.0-48.48", "linux"),
		pkg("linux-headers-7.0.0-48-generic", "7.0.0-48.48", "linux"),
		pkg("linux-libc-dev", "7.0.0-48.48", "linux"),
		pkg("util-linux", "2.41-4ubuntu1", "util-linux"),
		// Ordinary packages whose source starts with "linux-" and is
		// neither a kernel of the data nor linux-signed* or linux-meta*:
		// silent, the data having nothing on them (made where not
		// recorded: the lowlatency tool, the restricted modules' objects).
		pkg("linux-lowlatency-tools-7.0.0-1001", "7.0.0-1001.1", "linux-lowlatency"),
		pkg("linux-objects-nvidia-580-7.0.0-48-generic", "7.0.0-48.48+1", "linux-restricted-modules"),
		pkg("linux-main-modules-zfs-7.0.0-48-generic", "7.0.0-48.48", "linux-main-signed"),
		pkg("linux-firmware", "20260410.git1a2b3c4d-0ubuntu1", "linux-firmware"),
	}
	unmapped := []deb.Package{lowlatency, lowlatencyModules, lowlatencyMeta, nvidia, hwe, image, restricted}

	// resolute's kernel linux.
	inv := append(append(append([]deb.Package{modules, signed, meta}, tools...), never...), unmapped...)
	kernels, unknown := split(Check(kernelData(t, "resolute"), inv, nil))
	wantK := []string{
		"linux-modules-7.0.0-48-generic image", "linux-image-7.0.0-48-generic image", "linux-virtual image",
		"bpftool tool", "linux-perf tool", "linux-tools-common tool", "linux-tools-7.0.0-48-generic tool", "linux-cloud-tools-common tool",
	}
	var wantU []Unknown
	for _, p := range unmapped {
		wantU = append(wantU, kernelUnknown(p))
	}
	if !reflect.DeepEqual(kernels, wantK) {
		t.Errorf("resolute: Kernels %v; want %v", kernels, wantK)
	}
	if !reflect.DeepEqual(unknown, wantU) {
		t.Errorf("resolute: Unknown\n%+v\nwant\n%+v", unknown, wantU)
	}

	// The trimmed file, whose one kernel is linux-vmware: linux's packages
	// too are Unknown, and still no header package.
	inv = append(append([]deb.Package{modules, signed, meta}, never...), lowlatency, nvidia)
	kernels, unknown = split(Check(mustFixture(t), inv, nil))
	wantU = []Unknown{kernelUnknown(modules), kernelUnknown(signed), kernelUnknown(meta), kernelUnknown(lowlatency), kernelUnknown(nvidia)}
	if len(kernels) != 0 || !reflect.DeepEqual(unknown, wantU) {
		t.Errorf("no kernel linux: Kernels %v, Unknown\n%+v\nwant none,\n%+v", kernels, unknown, wantU)
	}

	// jammy's kernel linux: the HWE metapackage maps to no kernel
	// (linux-hwe-22.04 is none of jammy's).
	kernels, unknown = split(Check(kernelData(t, "jammy"), []deb.Package{hwe, pkg("linux-image-5.15.0-208-generic", "5.15.0-208.218", "linux-signed")}, nil))
	if !reflect.DeepEqual(kernels, []string{"linux-image-5.15.0-208-generic image"}) || !reflect.DeepEqual(unknown, []Unknown{kernelUnknown(hwe)}) {
		t.Errorf("jammy: Kernels %v, Unknown %+v", kernels, unknown)
	}
}

// TestCheckLinuxNamedSource: a source named linux-… that is no kernel's is
// an ordinary package source: silent where the data has nothing on it,
// matched where it has.
func TestCheckLinuxNamedSource(t *testing.T) {
	libatm := pkg("libatm1", "1:6.0.6-1ubuntu1", "linux-atm")
	// Not in the data: silent, as any package the data does not name.
	if r := Check(mustFixture(t), []deb.Package{libatm}, nil); !reflect.DeepEqual(r, Result{}) {
		t.Errorf("linux-atm not in the data: %+v; want nothing", r)
	}
	// lxc's definition renamed linux-atm (made), its binaries libatm1's:
	// the fix applies as to any package.
	d := mustFixture(t, "<title>lxc</title>", "<title>linux-atm</title>", `ref_id="lxc"`, `ref_id="linux-atm"`,
		") lxc package in resolute", ") linux-atm package in resolute", "<value>lxc</value>", "<value>libatm1</value>")
	if a := Affected(d, []deb.Package{libatm}); !reflect.DeepEqual(a, []Key{key("libatm1")}) {
		t.Errorf("linux-atm a package source: Affected %v; want libatm1", a)
	}
	r := Check(d, []deb.Package{libatm}, map[Key]Candidate{key("libatm1"): ubuntu("1:6.0.6-1ubuntu1+esm1")})
	if len(r.Unknown) != 0 || len(r.Kernels) != 0 || len(r.Groups) != 1 || r.Groups[0].Source != "linux-atm" {
		t.Errorf("linux-atm a package source: %+v; want listed", r)
	}
}
