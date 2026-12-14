package apt_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/cve/apt"
	"github.com/abbott/hardn/pkg/cve/deb"
	"github.com/abbott/hardn/pkg/cve/ubuntu"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

// pick is the paragraphs of testdata file whose Package is one of names,
// in the file's order.
func pick(t *testing.T, file string, names ...string) string {
	t.Helper()
	var b strings.Builder
	for _, p := range strings.Split(read(t, file), "\n\n") {
		p = strings.Trim(p, "\n")
		for _, n := range names {
			if strings.HasPrefix(p, "Package: "+n+"\n") {
				b.WriteString(p + "\n\n")
			}
		}
	}
	return b.String()
}

// blocksOf splits apt-cache policy output into its blocks by name.
func blocksOf(text string) map[string]string {
	out := map[string]string{}
	var name string
	for _, l := range strings.SplitAfter(text, "\n") {
		if l != "" && l[0] != ' ' {
			name = strings.TrimSuffix(strings.TrimSuffix(l, "\n"), ":")
		}
		out[name] += l
	}
	return out
}

// showOf is a status paragraph as apt-cache show prints the version: its
// fields but Status. Made, not recorded: no apt-cache show of a kernel
// package was recorded, and the control fields are the same.
func showOf(paragraph string) string {
	var b strings.Builder
	for _, l := range strings.SplitAfter(strings.Trim(paragraph, "\n")+"\n", "\n") {
		if !strings.HasPrefix(l, "Status: ") {
			b.WriteString(l)
		}
	}
	return b.String() + "\n"
}

// kernelHost is a host running release, with status as dpkg's status
// file, apt-cache policy answering each name with its block in blocks
// and apt-cache show each "name=version" with its paragraph in shows.
func kernelHost(t *testing.T, status, release string, blocks, shows map[string]string) (*hostfake.System, apt.Inventory) {
	t.Helper()
	sys := hostfake.New(host.Options{})
	sys.AddFile(detect.KernelRelease, []byte(release+"\n"), 0o444, 0, 0)
	sys.Handler = func(argv []string, _ []byte) hostfake.Response {
		var b strings.Builder
		for _, a := range argv[2:] {
			switch argv[1] {
			case "policy":
				b.WriteString(blocks[a])
			case "show":
				b.WriteString(shows[a])
			}
		}
		return hostfake.Response{Stdout: b.String()}
	}
	st, err := deb.ParseStatus([]byte(status))
	if err != nil {
		t.Fatal(err)
	}
	return sys, apt.InventoryOf(st)
}

func filesOf(t *testing.T, name string) deb.PackageFiles {
	t.Helper()
	files, err := deb.ParsePackageFiles([]byte(read(t, name)))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func ubuntuData(t *testing.T, name, series string) *ubuntu.Data {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	d, err := ubuntu.Parse(data, series)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// fixes is each CVE's fix, as "ID fix affected by version".
func fixes(cs []apt.KernelCVE) []string {
	var out []string
	for _, c := range cs {
		s := c.ID + " " + map[apt.KernelFix]string{apt.KernelNotListed: "not-listed", apt.NeedsNewKernel: "new-kernel",
			apt.FixedAfterReboot: "after-reboot", apt.UpdateFixes: "update"}[c.Fix]
		if c.Affected {
			s += " affected"
		}
		if c.FixedBy != "" {
			s += " " + c.FixedBy + " " + c.FixedIn
		}
		out = append(out, s)
	}
	return out
}

func aptRuns(sys *hostfake.System) [][]string {
	var out [][]string
	for _, r := range sys.Runs() {
		if r[0] == "apt-cache" {
			out = append(out, r)
		}
	}
	return out
}

// TestDebianKernelsRecorded is deb13-vm as recorded: running
// 6.12.116+deb13-cloud-amd64, 6.12.121 installed and the metapackage's.
// CVE-2026-99988's feed line names 6.12.121-1 and not 6.12.116-1: fixed
// after a reboot. CVE-2024-58094's names 6.12.116-1: not affected.
func TestDebianKernelsRecorded(t *testing.T) {
	status := read(t, "status-deb13") + "\n" + read(t, "kernel-status-deb13")
	meta := pick(t, "kernel-status-deb13", "linux-image-cloud-amd64")
	sys, inv := kernelHost(t, status, "6.12.116+deb13-cloud-amd64", blocksOf(read(t, "kernel-policy-deb13")),
		map[string]string{"linux-image-cloud-amd64=6.12.121-1": showOf(meta)})
	k := apt.DebianKernels(context.Background(), sys, inv, filesOf(t, "policy-noarg-deb13"), feedOf(t, read(t, "debsecan-trixie-linux")))
	if k.State != apt.KernelChecked || !k.Covered() {
		t.Fatalf("%+v", k)
	}
	want := []string{
		"CVE-2024-58094 not-listed",
		"CVE-2026-99988 after-reboot affected linux-image-6.12.121+deb13-cloud-amd64 6.12.121-1",
	}
	if got := fixes(k.CVEs); !reflect.DeepEqual(got, want) {
		t.Errorf("fixes %q\nwant %q", got, want)
	}
	if k.Source != "linux" || k.ABI != "6.12.116+deb13" || k.Flavour != "cloud-amd64" ||
		k.Running.Kernel != "6.12.116-1" || k.Running.SourceVersion != "6.12.116+1" ||
		k.Next.Package != "linux-image-6.12.121+deb13-cloud-amd64" || k.Candidate.Kernel != "6.12.121-1" ||
		!reflect.DeepEqual(k.Meta, []string{"linux-image-cloud-amd64"}) {
		t.Errorf("%+v", k)
	}
	wantRuns := [][]string{
		{"apt-cache", "policy", "linux-image-6.12.116+deb13-cloud-amd64", "linux-image-6.12.121+deb13-cloud-amd64", "linux-image-cloud-amd64"},
		{"apt-cache", "show", "linux-image-cloud-amd64=6.12.121-1"},
	}
	if got := aptRuns(sys); !reflect.DeepEqual(got, wantRuns) {
		t.Errorf("runs %q", got)
	}
}

// debBlock is a made-up policy block on deb13-vm's indexes.
func debBlock(name, installed, candidate string) string {
	b := name + ":\n  Installed: " + installed + "\n  Candidate: " + candidate + "\n  Version table:\n"
	if candidate != installed {
		b += "     " + candidate + " 500\n" + idxSecurity
	}
	if installed != "(none)" {
		b += " *** " + installed + " 500\n" + idxSecurity + idxStatus
	}
	return b
}

// TestDebianKernelsABIBump: running 6.12.121, the metapackage's candidate
// depends on a new ABI package, 6.12.123, not installed. Made up: no
// recorded host had a kernel update waiting.
//   - CVE-2026-0301, fixed in 6.12.123-1: a new kernel, then a reboot;
//   - CVE-2026-99988, whose line names 6.12.121-1: not affected;
//   - CVE-2026-0302, fixed in 6.12.122-1 only: the new kernel is above
//     every named fix and still vulnerable by the test: Unknown, never
//     fixed.
func TestDebianKernelsABIBump(t *testing.T) {
	status := read(t, "status-deb13") + "\n" + pick(t, "kernel-status-deb13", "linux-image-cloud-amd64")
	blocks := map[string]string{
		"linux-image-6.12.121+deb13-cloud-amd64": debBlock("linux-image-6.12.121+deb13-cloud-amd64", "6.12.121-1", "6.12.121-1"),
		"linux-image-cloud-amd64":                debBlock("linux-image-cloud-amd64", "6.12.121-1", "6.12.123-1"),
		"linux-image-6.12.123+deb13-cloud-amd64": debBlock("linux-image-6.12.123+deb13-cloud-amd64", "(none)", "6.12.123-1"),
	}
	shows := map[string]string{
		"linux-image-cloud-amd64=6.12.123-1": "Package: linux-image-cloud-amd64\nSource: linux-signed-amd64 (6.12.123+1)\nVersion: 6.12.123-1\n" +
			"Architecture: amd64\nDepends: linux-image-6.12.123+deb13-cloud-amd64 (= 6.12.123-1)\n\n",
		"linux-image-6.12.123+deb13-cloud-amd64=6.12.123-1": "Package: linux-image-6.12.123+deb13-cloud-amd64\n" +
			"Source: linux-signed-amd64 (6.12.123+1)\nVersion: 6.12.123-1\nArchitecture: amd64\n\n",
	}
	sys, inv := kernelHost(t, status, "6.12.121+deb13-cloud-amd64", blocks, shows)
	feed := feedOf(t, "VERSION 1\nCVE-2026-0301,,\nCVE-2026-99988,,\nCVE-2026-0302,,\n\n"+
		"linux,0,S  F,7.3.4-1,6.12.123-1\nlinux,1,S  F,7.3.4-1,6.1.194-1 6.12.118-1 6.12.121-1\nlinux,2,S  F,7.3.4-1,6.12.122-1\n\nlinux,\n")
	k := apt.DebianKernels(context.Background(), sys, inv, filesOf(t, "policy-noarg-deb13"), feed)
	if k.State != apt.KernelChecked {
		t.Fatalf("%+v", k)
	}
	want := []string{
		"CVE-2026-0301 new-kernel affected linux-image-6.12.123+deb13-cloud-amd64 6.12.123-1",
		"CVE-2026-99988 not-listed",
	}
	if got := fixes(k.CVEs); !reflect.DeepEqual(got, want) {
		t.Errorf("fixes %q\nwant %q", got, want)
	}
	wantUnknown := []apt.UnknownKernel{{Package: "linux-image-6.12.121+deb13-cloud-amd64", CVE: "CVE-2026-0302", Version: "6.12.123-1", Why: apt.KernelWhyNotInFeed}}
	if !reflect.DeepEqual(k.Unknown, wantUnknown) || k.Covered() {
		t.Errorf("unknown %+v", k.Unknown)
	}
	if k.Next.Package != "" || k.Candidate.SourceVersion != "6.12.123+1" {
		t.Errorf("next %+v, candidate %+v", k.Next, k.Candidate)
	}
}

// TestDebianKernelsUnknown: what is not established makes the whole
// result Unknown, its CVEs none, never fixed.
func TestDebianKernelsUnknown(t *testing.T) {
	dpkg := pick(t, "status-deb13", "dpkg")
	image := func(name, version, source string) string { return paragraph(name, source, version, "installed") }
	signed := image("linux-image-6.12.121+deb13-cloud-amd64", "6.12.121-1", "linux-signed-amd64 (6.12.121+1)")
	for _, c := range []struct {
		name, status, release string
		why                   apt.KernelWhy
		kernel                string
	}{
		{"no metapackage, the signed image mapped", dpkg + signed, "6.12.121+deb13-cloud-amd64", apt.KernelWhyNoMeta, "6.12.121-1"},
		{"the unsigned image, mapped", dpkg + image("linux-image-6.12.121+deb13-cloud-amd64-unsigned", "6.12.121-1", "linux"),
			"6.12.121+deb13-cloud-amd64", apt.KernelWhyNoMeta, "6.12.121-1"},
		{"a signed source version that is not the binary's", dpkg + image("linux-image-6.12.121+deb13-cloud-amd64", "6.12.121-1", "linux-signed-amd64 (6.12.121+2)"),
			"6.12.121+deb13-cloud-amd64", apt.KernelWhyVersion, ""},
		{"the unsigned image at another source version", dpkg + image("linux-image-6.12.121+deb13-cloud-amd64-unsigned", "6.12.121-1", "linux (6.12.121-2)"),
			"6.12.121+deb13-cloud-amd64", apt.KernelWhyVersion, ""},
		{"a version not the release's ABI", dpkg + image("linux-image-6.12.121+deb13-cloud-amd64", "6.12.122-1", "linux-signed-amd64 (6.12.122+1)"),
			"6.12.121+deb13-cloud-amd64", apt.KernelWhyVersion, ""},
		{"another kernel source", dpkg + image("linux-image-6.12.121+deb13-cloud-amd64", "6.12.121-1", "linux-6.12 (6.12.121-1)"),
			"6.12.121+deb13-cloud-amd64", apt.KernelWhySource, ""},
		{"signed and unsigned both installed", dpkg + signed + image("linux-image-6.12.121+deb13-cloud-amd64-unsigned", "6.12.121-1", "linux"),
			"6.12.121+deb13-cloud-amd64", apt.KernelWhyRunning, ""},
		{"the running kernel's package removed", dpkg + paragraph("linux-image-6.12.121+deb13-cloud-amd64", "linux-signed-amd64 (6.12.121+1)", "6.12.121-1", "config-files"),
			"6.12.121+deb13-cloud-amd64", apt.KernelWhyRunning, ""},
		{"Debian 12's release form, not recorded", dpkg + image("linux-image-6.1.0-18-amd64", "6.1.76-1", "linux-signed-amd64 (6.1.76+1)"),
			"6.1.0-18-amd64", apt.KernelWhyRelease, ""},
	} {
		sys, inv := kernelHost(t, c.status, c.release, nil, nil)
		k := apt.DebianKernels(context.Background(), sys, inv, filesOf(t, "policy-noarg-deb13"), feedOf(t, read(t, "debsecan-trixie-linux")))
		if k.State != apt.KernelUnknown || k.Why != c.why || k.CVEs != nil || k.Covered() || k.Running.Kernel != c.kernel {
			t.Errorf("%s: state %v, why %v, running %+v, CVEs %d; want why %v", c.name, k.State, k.Why, k.Running, len(k.CVEs), c.why)
		}
		if runs := aptRuns(sys); len(runs) != 0 {
			t.Errorf("%s: apt-cache run: %q", c.name, runs)
		}
	}
}

// TestDebianKernelsBlankKey: a line for linux with "F" and a blank key.
func TestDebianKernelsBlankKey(t *testing.T) {
	sys, inv := kernelHost(t, read(t, "status-deb13"), "6.12.121+deb13-cloud-amd64", nil, nil)
	k := apt.DebianKernels(context.Background(), sys, inv, nil, feedOf(t, "VERSION 1\nCVE-2026-1,,\n\nlinux,0,   F,7.3.4-1,\n\nlinux,\n"))
	if k.State != apt.KernelUnknown || k.Why != apt.KernelWhyKey {
		t.Errorf("%+v", k)
	}
}

// TestUbuntuKernelsRecorded is ubu2204-test-123 as recorded: running
// 5.15.0-203-generic, 5.15.0-208 installed and linux-image-virtual's, with
// jammy's data cut to four CVEs of "linux" (and one of linux-hwe-6.8): fixed
// at 5.15.0-53.59 and 5.15.0-130.140, not affected; at 5.15.0-204.214 and
// 5.15.0-208.218, fixed after a reboot, the other installed image being of
// the running kernel's line (TestUbuntuKernelsOtherLine has one that is
// not).
func TestUbuntuKernelsRecorded(t *testing.T) {
	status := read(t, "kernel-status-ubu2204")
	meta := pick(t, "kernel-status-ubu2204", "linux-image-virtual")
	sys, inv := kernelHost(t, status, "5.15.0-203-generic", blocksOf(read(t, "kernel-policy-ubu2204")),
		map[string]string{"linux-image-virtual=5.15.0.208.180": showOf(meta)})
	k := apt.UbuntuKernels(context.Background(), sys, inv, filesOf(t, "policy-noarg-ubu2204"), ubuntuData(t, "kernel-jammy.xml.bz2", "jammy"), nil)
	if k.State != apt.KernelChecked || !k.Covered() {
		t.Fatalf("%+v", k)
	}
	want := []string{
		"CVE-2019-25162 not-listed",
		"CVE-2020-12351 not-listed",
		"CVE-2022-49622 after-reboot affected linux-image-5.15.0-208-generic 5.15.0-208.218",
		"CVE-2024-53224 after-reboot affected linux-image-5.15.0-208-generic 5.15.0-208.218",
	}
	if got := fixes(k.CVEs); !reflect.DeepEqual(got, want) {
		t.Errorf("fixes %q\nwant %q", got, want)
	}
	if k.Source != "linux" || k.Flavour != "generic" || k.Running.Kernel != "5.15.0-203.213" || k.Candidate.Package != "linux-image-5.15.0-208-generic" {
		t.Errorf("%+v", k)
	}
	wantRuns := [][]string{
		{"apt-cache", "policy", "linux-image-5.15.0-203-generic", "linux-image-5.15.0-208-generic", "linux-image-virtual"},
		{"apt-cache", "show", "linux-image-virtual=5.15.0.208.180"},
	}
	if got := aptRuns(sys); !reflect.DeepEqual(got, wantRuns) {
		t.Errorf("runs %q", got)
	}
}

// TestUbuntuKernelsOtherLine is ubu2204-test-123 as recorded with one
// more image of the running flavour installed, made up, of another kernel
// line: the next boot may run it, so the running kernel's CVEs are not
// established, never "fixed after a reboot" by a kernel whose versions
// are not linux's (6.8.0-90 is above every fix of linux's).
//   - linux-image-6.8.0-90-generic from linux-signed-hwe-6.8, the data's
//     linux-hwe-6.8;
//   - the same image from linux-signed: linux's, whose uname patterns
//     (5\.15\.0\-\d+...) its release does not match.
func TestUbuntuKernelsOtherLine(t *testing.T) {
	d := ubuntuData(t, "kernel-jammy.xml.bz2", "jammy")
	if name, ok := d.KernelSource("linux-signed-hwe-6.8"); !ok || name != "linux-hwe-6.8" {
		t.Fatalf("linux-signed-hwe-6.8 maps to %q, %v", name, ok)
	}
	const (
		hwe     = "linux-image-6.8.0-90-generic"
		version = "6.8.0-90.91~22.04.1"
	)
	blocks := blocksOf(read(t, "kernel-policy-ubu2204"))
	blocks[hwe] = hwe + ":\n  Installed: " + version + "\n  Candidate: " + version + "\n  Version table:\n *** " + version + " 500\n" +
		"        500 http://archive.ubuntu.com/ubuntu jammy-updates/main amd64 Packages\n" + idxStatus
	meta := pick(t, "kernel-status-ubu2204", "linux-image-virtual")
	for _, source := range []string{"linux-signed-hwe-6.8", "linux-signed"} {
		status := read(t, "kernel-status-ubu2204") + paragraph(hwe, source, version, "installed")
		sys, inv := kernelHost(t, status, "5.15.0-203-generic", blocks, map[string]string{"linux-image-virtual=5.15.0.208.180": showOf(meta)})
		k := apt.UbuntuKernels(context.Background(), sys, inv, filesOf(t, "policy-noarg-ubu2204"), d, nil)
		if k.State != apt.KernelUnknown || k.Why != apt.KernelWhySource || k.CVEs != nil || k.Covered() || k.Next.Package != "" {
			t.Errorf("%s: state %v, why %v, next %+v, fixes %q", source, k.State, k.Why, k.Next, fixes(k.CVEs))
		}
		if runs := aptRuns(sys); len(runs) != 0 {
			t.Errorf("%s: apt-cache run: %q", source, runs)
		}
	}
}

// TestUbuntuKernelsRecorded26 is ubuntu26-vm as recorded: running
// 7.0.0-48-generic, its image from source linux-signed, 7.0.0-43 installed
// below it, linux-image-virtual's candidate 7.0.0-48 installed, and
// bpftool from "linux (7.0.0-48.48)", with resolute's data cut to two CVEs
// of "linux", fixed at 7.0.0-38.38 and 7.0.0-31.31: neither applies, to
// the kernel or to bpftool. The images' policy blocks were not recorded
// and are made up (ubuBlock); the rest is recorded.
func TestUbuntuKernelsRecorded26(t *testing.T) {
	status := read(t, "kernel-status-ubuntu26")
	blocks := blocksOf(read(t, "kernel-policy-ubuntu26"))
	for name, v := range map[string]string{"linux-image-7.0.0-48-generic": "7.0.0-48.48", "linux-image-7.0.0-43-generic": "7.0.0-43.43"} {
		blocks[name] = ubuBlock(name, v, v)
	}
	meta := pick(t, "kernel-status-ubuntu26", "linux-image-virtual")
	sys, inv := kernelHost(t, status, "7.0.0-48-generic", blocks, map[string]string{"linux-image-virtual=7.0.0-48.48": showOf(meta)})
	var kernels []ubuntu.KernelPackage
	for _, p := range inv.OnDisk {
		if p.Name == "bpftool" {
			kernels = append(kernels, ubuntu.KernelPackage{Package: p, Class: ubuntu.KernelTool})
		}
	}
	k := apt.UbuntuKernels(context.Background(), sys, inv, filesOf(t, "kernel-noarg-ubuntu26"), ubuntuData(t, "kernel-resolute.xml.bz2", "resolute"), kernels)
	if k.State != apt.KernelChecked || !k.Covered() || k.Err != nil {
		t.Fatalf("%+v", k)
	}
	want := []string{"CVE-2023-20585 not-listed", "CVE-2025-10263 not-listed"}
	if got := fixes(k.CVEs); !reflect.DeepEqual(got, want) {
		t.Errorf("fixes %q\nwant %q", got, want)
	}
	if k.Source != "linux" || k.Running.Source != "linux-signed" || k.Running.Kernel != "7.0.0-48.48" ||
		k.Next.Package != "" || k.Candidate.Package != "linux-image-7.0.0-48-generic" {
		t.Errorf("%+v", k)
	}
	wantTools := []apt.KernelTool{{Package: "bpftool", Source: "linux", Installed: "7.7.0+7.0.0-48.48", InstalledSource: "7.0.0-48.48",
		Candidate: "7.7.0+7.0.0-48.48", CandidateSource: "7.0.0-48.48"}}
	if !reflect.DeepEqual(k.Tools, wantTools) {
		t.Errorf("tools %+v", k.Tools)
	}
	wantRuns := [][]string{
		{"apt-cache", "policy", "linux-image-7.0.0-48-generic", "linux-image-7.0.0-43-generic", "linux-image-virtual"},
		{"apt-cache", "show", "linux-image-virtual=7.0.0-48.48"},
		{"apt-cache", "policy", "bpftool"},
	}
	if got := aptRuns(sys); !reflect.DeepEqual(got, wantRuns) {
		t.Errorf("runs %q", got)
	}
}

// ubuntu26Tools is ubuntu26-vm as recorded, with its tool packages
// (kernel-tools-ubuntu26: linux-tools of 7.0.0-43, still installed, and of
// 7.0.0-48, which runs), on status as status and data the data: each image
// and tool's policy block made up (ubuBlock), the tools' candidates their
// installed versions, as a tool package named for an ABI never has a newer
// one.
func ubuntu26Tools(t *testing.T, status string, d *ubuntu.Data) apt.Kernels {
	t.Helper()
	blocks := blocksOf(read(t, "kernel-policy-ubuntu26"))
	st, err := deb.ParseStatus([]byte(status))
	if err != nil {
		t.Fatal(err)
	}
	var kernels []ubuntu.KernelPackage
	for _, p := range apt.InventoryOf(st).OnDisk {
		switch {
		case strings.HasPrefix(p.Name, "linux-image-") && p.Name != "linux-image-virtual":
			blocks[p.Name] = ubuBlock(p.Name, p.Version, p.Version)
		case p.Name == "bpftool" || p.Name == "linux-perf" || strings.HasPrefix(p.Name, "linux-tools-"):
			if _, ok := blocks[p.Name]; !ok {
				blocks[p.Name] = ubuBlock(p.Name, p.Version, p.Version)
			}
			kernels = append(kernels, ubuntu.KernelPackage{Package: p, Class: ubuntu.KernelTool})
		}
	}
	meta := pick(t, "kernel-status-ubuntu26", "linux-image-virtual")
	sys, inv := kernelHost(t, status, "7.0.0-48-generic", blocks, map[string]string{"linux-image-virtual=7.0.0-48.48": showOf(meta)})
	return apt.UbuntuKernels(context.Background(), sys, inv, filesOf(t, "kernel-noarg-ubuntu26"), d, kernels)
}

// notCarried is what pkg/cve reads as a fix the repositories do not carry
// (addUbuntuNotCarried): a CVE of the running kernel or of a tool, affected
// and fixed by nothing the host has or can install.
func notCarried(k apt.Kernels) []string {
	var out []string
	add := func(who string, cs []apt.KernelCVE) {
		for _, c := range cs {
			if c.Affected && c.Fix == apt.KernelNotListed {
				out = append(out, who+" "+c.ID)
			}
		}
	}
	add("kernel", k.CVEs)
	for _, tl := range k.Tools {
		add(tl.Package, tl.CVEs)
	}
	return out
}

// TestUbuntuKernelsOldToolABI is ubuntu26-vm as the first real run saw it:
// running 7.0.0-48-generic, with linux-tools-7.0.0-43 and
// linux-tools-7.0.0-43-generic still installed beside 7.0.0-48's. Against
// resolute's data cut to two CVEs and CVE-2023-20585's fix moved to
// 7.0.0-44.44 (kernel-resolute-44.xml.bz2, made up), 7.0.0-43's tools are
// affected and can never be updated: compared, they read as a fix the
// repositories do not carry. They are left out; the running ABI's tools and
// the unversioned ones are compared, and fixed.
func TestUbuntuKernelsOldToolABI(t *testing.T) {
	k := ubuntu26Tools(t, read(t, "kernel-status-ubuntu26")+read(t, "kernel-tools-ubuntu26"), ubuntuData(t, "kernel-resolute-44.xml.bz2", "resolute"))
	if k.State != apt.KernelChecked || !k.Covered() || k.Err != nil {
		t.Fatalf("%+v", k)
	}
	if got := notCarried(k); got != nil {
		t.Errorf("not carried: %q", got)
	}
	var tools []string
	for _, tl := range k.Tools {
		tools = append(tools, tl.Package)
		if tl.CVEs != nil {
			t.Errorf("%s: %q", tl.Package, fixes(tl.CVEs))
		}
	}
	want := []string{"bpftool", "linux-perf", "linux-tools-7.0.0-48", "linux-tools-7.0.0-48-generic", "linux-tools-common"}
	if !reflect.DeepEqual(tools, want) {
		t.Errorf("tools %q\nwant %q", tools, want)
	}
}

// TestUbuntuKernelsOldToolABIRecorded is the same on the whole recording,
// with HARDN_CVE_RECORDINGS set to its directory (/tmp/hardn-cve on the
// workstation): ubuntu26-vm's dpkg status and resolute's whole data. No
// fix reads as one the repositories do not carry, and no tool of 7.0.0-43
// is compared.
func TestUbuntuKernelsOldToolABIRecorded(t *testing.T) {
	dir := os.Getenv("HARDN_CVE_RECORDINGS")
	if dir == "" {
		t.Skip("HARDN_CVE_RECORDINGS not set")
	}
	status, err := os.ReadFile(filepath.Join(dir, "fixtures", "ubuntu26-vm", "dpkg-status"))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "data", "com.ubuntu.resolute.pkg.oval.xml.bz2"))
	if err != nil {
		t.Fatal(err)
	}
	d, err := ubuntu.Parse(data, "resolute")
	if err != nil {
		t.Fatal(err)
	}
	k := ubuntu26Tools(t, string(status), d)
	if k.State != apt.KernelChecked || k.Err != nil {
		t.Fatalf("%+v", k)
	}
	if got := notCarried(k); got != nil {
		t.Errorf("not carried: %q", got)
	}
	for _, tl := range k.Tools {
		if strings.Contains(tl.Package, "7.0.0-43") {
			t.Errorf("compared: %+v", tl)
		}
	}
	t.Logf("%d kernel CVEs, %d tools, %d unknown", len(k.CVEs), len(k.Tools), len(k.Unknown))
}

// ubuBlock is a made-up policy block on ubuntu26-vm's indexes.
func ubuBlock(name, installed, candidate string) string {
	const (
		updates  = "        500 http://archive.ubuntu.com/ubuntu resolute-updates/main amd64 Packages\n"
		security = "        500 http://security.ubuntu.com/ubuntu resolute-security/main amd64 Packages\n"
	)
	b := name + ":\n  Installed: " + installed + "\n  Candidate: " + candidate + "\n  Version table:\n"
	if candidate != installed {
		b += "     " + candidate + " 500\n" + updates + security
	}
	if installed != "(none)" {
		b += " *** " + installed + " 500\n" + updates + idxStatus
	}
	return b
}

// ubuntuABIBump is a made-up ubuntu26-vm running 7.0.0-34-generic whose
// linux-image-virtual's candidate depends on 7.0.0-48, not installed;
// bpftool and linux-tools-7.0.0-34-generic are at 7.0.0-34, bpftool with
// an update to 7.0.0-48's build. imageSource is the new image's source.
func ubuntuABIBump(t *testing.T, release, imageSource string) (*hostfake.System, apt.Inventory, []ubuntu.KernelPackage) {
	bpftool := paragraph("bpftool", "linux (7.0.0-34.34)", "7.7.0+7.0.0-34.34", "installed")
	tools := paragraph("linux-tools-7.0.0-34-generic", "linux", "7.0.0-34.34", "installed")
	status := pick(t, "kernel-status-ubuntu26", "dpkg") +
		paragraph("linux-image-"+release, "linux-signed", "7.0.0-34.34", "installed") +
		paragraph("linux-image-virtual", "linux-meta", "7.0.0-34.34", "installed") + bpftool + tools
	blocks := map[string]string{
		"linux-image-" + release:       ubuBlock("linux-image-"+release, "7.0.0-34.34", "7.0.0-34.34"),
		"linux-image-virtual":          ubuBlock("linux-image-virtual", "7.0.0-34.34", "7.0.0-48.48"),
		"linux-image-7.0.0-48-generic": ubuBlock("linux-image-7.0.0-48-generic", "(none)", "7.0.0-48.48"),
		"bpftool":                      ubuBlock("bpftool", "7.7.0+7.0.0-34.34", "7.7.0+7.0.0-48.48"),
		"linux-tools-7.0.0-34-generic": ubuBlock("linux-tools-7.0.0-34-generic", "7.0.0-34.34", "7.0.0-34.34"),
	}
	shows := map[string]string{
		"linux-image-virtual=7.0.0-48.48": "Package: linux-image-virtual\nSource: linux-meta\nVersion: 7.0.0-48.48\nArchitecture: amd64\n" +
			"Depends: linux-image-7.0.0-48-generic\n\n",
		"linux-image-7.0.0-48-generic=7.0.0-48.48": "Package: linux-image-7.0.0-48-generic\nSource: " + imageSource + "\nVersion: 7.0.0-48.48\nArchitecture: amd64\n\n",
		"bpftool=7.7.0+7.0.0-48.48":                "Package: bpftool\nSource: linux (7.0.0-48.48)\nVersion: 7.7.0+7.0.0-48.48\nArchitecture: amd64\n\n",
	}
	sys, inv := kernelHost(t, status, release, blocks, shows)
	var kernels []ubuntu.KernelPackage
	for _, p := range inv.OnDisk {
		if p.Name == "bpftool" || strings.HasPrefix(p.Name, "linux-tools-") {
			kernels = append(kernels, ubuntu.KernelPackage{Package: p, Class: ubuntu.KernelTool})
		}
	}
	return sys, inv, kernels
}

// TestUbuntuKernelsABIBump: with resolute's data cut to two CVEs of
// "linux", CVE-2023-20585 fixed at 7.0.0-38.38 needs the metapackage's
// new kernel; CVE-2025-10263, fixed at 7.0.0-31.31, does not apply. The
// tools take linux's CVEs by their source version: bpftool's binary
// version, 7.7.0+7.0.0-34.34, is above 7.0.0-38.38 and would read as
// fixed; its source's, 7.0.0-34.34, is below, and its candidate's
// 7.0.0-48.48 reaches it. linux-tools-7.0.0-34-generic has no update.
func TestUbuntuKernelsABIBump(t *testing.T) {
	sys, inv, kernels := ubuntuABIBump(t, "7.0.0-34-generic", "linux-signed")
	k := apt.UbuntuKernels(context.Background(), sys, inv, filesOf(t, "kernel-noarg-ubuntu26"), ubuntuData(t, "kernel-resolute.xml.bz2", "resolute"), kernels)
	if k.State != apt.KernelChecked || !k.Covered() {
		t.Fatalf("%+v", k)
	}
	want := []string{
		"CVE-2023-20585 new-kernel affected linux-image-7.0.0-48-generic 7.0.0-48.48",
		"CVE-2025-10263 not-listed",
	}
	if got := fixes(k.CVEs); !reflect.DeepEqual(got, want) {
		t.Errorf("fixes %q\nwant %q", got, want)
	}
	if len(k.Tools) != 2 {
		t.Fatalf("tools %+v", k.Tools)
	}
	if b := k.Tools[0]; b.Package != "bpftool" || b.CandidateSource != "7.0.0-48.48" ||
		!reflect.DeepEqual(fixes(b.CVEs), []string{"CVE-2023-20585 update affected bpftool 7.7.0+7.0.0-48.48"}) {
		t.Errorf("bpftool %+v", b)
	}
	if lt := k.Tools[1]; lt.Package != "linux-tools-7.0.0-34-generic" ||
		!reflect.DeepEqual(fixes(lt.CVEs), []string{"CVE-2023-20585 not-listed affected"}) {
		t.Errorf("linux-tools %+v", lt)
	}
	// Three policy runs and three show runs, the most UbuntuKernels makes:
	// the kernels' twice, then the tools'.
	wantRuns := [][]string{
		{"apt-cache", "policy", "linux-image-7.0.0-34-generic", "linux-image-virtual"},
		{"apt-cache", "show", "linux-image-virtual=7.0.0-48.48"},
		{"apt-cache", "policy", "linux-image-7.0.0-48-generic"},
		{"apt-cache", "show", "linux-image-7.0.0-48-generic=7.0.0-48.48"},
		{"apt-cache", "policy", "bpftool", "linux-tools-7.0.0-34-generic"},
		{"apt-cache", "show", "bpftool=7.7.0+7.0.0-48.48"},
	}
	if got := aptRuns(sys); !reflect.DeepEqual(got, wantRuns) {
		t.Errorf("runs %q", got)
	}
}

// TestUbuntuKernelsToolsReadFails: a failed read of the tool packages
// makes those it leaves unread Unknown and keeps the running kernel's
// result. On ubuntuABIBump's host, apt-cache policy of the tools, then
// apt-cache show of bpftool's candidate, cannot run.
func TestUbuntuKernelsToolsReadFails(t *testing.T) {
	for _, c := range []struct {
		name, arg string
		tools     []string
		unknown   []apt.UnknownKernel
	}{
		{"policy", "bpftool", nil, []apt.UnknownKernel{
			{Package: "bpftool", Why: apt.KernelWhyPolicy},
			{Package: "linux-tools-7.0.0-34-generic", Why: apt.KernelWhyPolicy},
		}},
		{"show", "bpftool=7.7.0+7.0.0-48.48", []string{"linux-tools-7.0.0-34-generic"}, []apt.UnknownKernel{
			{Package: "bpftool", Version: "7.7.0+7.0.0-48.48", Why: apt.KernelWhyShow},
		}},
	} {
		sys, inv, kernels := ubuntuABIBump(t, "7.0.0-34-generic", "linux-signed")
		answer := sys.Handler
		sys.Handler = func(argv []string, stdin []byte) hostfake.Response {
			if argv[1] == c.name && slices.Contains(argv, c.arg) {
				return hostfake.Response{Err: errors.New("apt-cache did not run")}
			}
			return answer(argv, stdin)
		}
		k := apt.UbuntuKernels(context.Background(), sys, inv, filesOf(t, "kernel-noarg-ubuntu26"), ubuntuData(t, "kernel-resolute.xml.bz2", "resolute"), kernels)
		if k.State != apt.KernelChecked || k.Why != apt.KernelWhyNone || k.Covered() || k.Err == nil {
			t.Fatalf("%s: %+v", c.name, k)
		}
		want := []string{
			"CVE-2023-20585 new-kernel affected linux-image-7.0.0-48-generic 7.0.0-48.48",
			"CVE-2025-10263 not-listed",
		}
		if got := fixes(k.CVEs); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: fixes %q\nwant %q", c.name, got, want)
		}
		var tools []string
		for _, tl := range k.Tools {
			tools = append(tools, tl.Package)
		}
		if !reflect.DeepEqual(tools, c.tools) || !reflect.DeepEqual(k.Unknown, c.unknown) {
			t.Errorf("%s: tools %q, unknown %+v", c.name, tools, k.Unknown)
		}
	}
}

// TestUbuntuKernelsFlavour: a running flavour no uname pattern of the
// data's kernel matches ("linux" lists -generic and -generic-64k) is
// Unknown, never fixed; so is a running image whose source maps to no
// kernel of the data, and a metapackage's new image of another kernel
// than the running one's.
func TestUbuntuKernelsFlavour(t *testing.T) {
	d := ubuntuData(t, "kernel-resolute.xml.bz2", "resolute")
	sys, inv, kernels := ubuntuABIBump(t, "7.0.0-34-lowlatency", "linux-signed")
	k := apt.UbuntuKernels(context.Background(), sys, inv, filesOf(t, "kernel-noarg-ubuntu26"), d, kernels)
	if k.State != apt.KernelUnknown || k.Why != apt.KernelWhyFlavour || k.CVEs != nil || k.Covered() {
		t.Errorf("lowlatency: %+v", k)
	}

	status := pick(t, "kernel-status-ubuntu26", "dpkg") + paragraph("linux-image-7.0.0-34-generic", "linux-signed-oem", "7.0.0-34.34", "installed")
	sys, inv = kernelHost(t, status, "7.0.0-34-generic", nil, nil)
	k = apt.UbuntuKernels(context.Background(), sys, inv, filesOf(t, "kernel-noarg-ubuntu26"), d, nil)
	if k.State != apt.KernelUnknown || k.Why != apt.KernelWhySource {
		t.Errorf("another source: %+v", k)
	}

	sys, inv, kernels = ubuntuABIBump(t, "7.0.0-34-generic", "linux-signed-oem")
	k = apt.UbuntuKernels(context.Background(), sys, inv, filesOf(t, "kernel-noarg-ubuntu26"), d, kernels)
	if k.State != apt.KernelUnknown || k.Why != apt.KernelWhySource || k.CVEs != nil {
		t.Errorf("the new image of another kernel: %+v", k)
	}
}

// TestRecordedKernelPatterns runs the uname rule on the whole recorded
// data, with HARDN_CVE_RECORDINGS set to the recordings' directory: every
// pattern compiles, and each recorded release matches "linux"'s, and
// linux-riscv's too, which is why the uname does not choose the kernel.
func TestRecordedKernelPatterns(t *testing.T) {
	dir := os.Getenv("HARDN_CVE_RECORDINGS")
	if dir == "" {
		t.Skip("HARDN_CVE_RECORDINGS not set")
	}
	for series, releases := range map[string][]string{
		"jammy":    {"5.15.0-203-generic", "5.15.0-208-generic"},
		"resolute": {"7.0.0-48-generic", "7.0.0-43-generic"},
	} {
		data, err := os.ReadFile(filepath.Join(dir, "data", "com.ubuntu."+series+".pkg.oval.xml.bz2"))
		if err != nil {
			t.Fatal(err)
		}
		d, err := ubuntu.Parse(data, series)
		if err != nil {
			t.Fatal(err)
		}
		for _, rel := range releases {
			var matched []string
			for _, kern := range d.Kernels {
				for _, pat := range kern.Running {
					re, err := regexp.Compile(`^(?:` + pat + `)$`)
					if err != nil {
						t.Fatalf("%s: %s: %q: %v", series, kern.Name, pat, err)
					}
					if re.MatchString(rel) {
						matched = append(matched, kern.Name)
					}
				}
			}
			if !reflect.DeepEqual(matched, []string{"linux", "linux-riscv"}) {
				t.Errorf("%s: %s matches %q", series, rel, matched)
			}
			t.Logf("%s: %d kernels; %s matches %q", series, len(d.Kernels), rel, matched)
		}
	}
}
