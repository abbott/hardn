package dnf

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

// The running kernels the hosts printed (uname -r, testdata/README).
const (
	rocky9Running  = "5.14.0-687.10.1.el9_8.0.1.x86_64"
	oracle9Running = "6.12.0-204.92.4.2.el9uek.x86_64"
)

// rpm's answers to rpmArgs(FlavourRHCK) on rocky9-test-113 (round three,
// testdata/README): before the newer kernel was installed, and with
// kernel-core 741.34.1 installed beside the running one.
const (
	rpmBefore = "kernel-core 0 5.14.0 687.10.1.el9_8.0.1 x86_64\n"
	rpmAfter  = rpmBefore + "kernel-core 0 5.14.0 741.34.1.el9_9 x86_64\n"
)

// installedRecorded is rocky9-test-113's --installed list with 741.34.1
// installed, as recorded: the kernel-tools-libs lines of
// rocky9-kern-installed and RLSA-2026:111239's kernel-core line, the
// advisory's own line in rocky9-kern-installed-cve (testdata/README).
// withCVE is that --with-cve excerpt.
func installedRecorded(t *testing.T) (plain, withCVE string) {
	t.Helper()
	withCVE = testdata(t, "rocky9-kern-installed-cve")
	plain = testdata(t, "rocky9-kern-installed")
	for _, l := range strings.SplitAfter(withCVE, "\n") {
		if strings.HasPrefix(l, "RLSA-") {
			plain += l
		}
	}
	return plain, withCVE
}

// kernelHost answers the kernel reads on sys: the running kernel's
// release, rpm (either flavour's query) with rpm, and the --installed form
// with plain and withCVE.
func kernelHost(sys *hostfake.System, release string, rpm, plain, withCVE hostfake.Response) {
	sys.AddFile(detect.KernelRelease, []byte(release+"\n"), 0o444, 0, 0)
	sys.Respond(rpm, "rpm", rpmArgs(FlavourRHCK)...)
	sys.Respond(rpm, "rpm", rpmArgs(FlavourUEK)...)
	sys.Respond(plain, "dnf", installedArgs...)
	sys.Respond(withCVE, "dnf", installedCVEArgs...)
	sys.ResetCalls()
}

// rockyKernelHost is rocky9-test-113's round-one lists and cache (Read's
// Result r: RLSA-2026:49870 needs a new kernel), with the kernel reads
// answering as kernelHost.
func rockyKernelHost(t *testing.T, release string, rpm, plain, withCVE hostfake.Response) (*hostfake.System, Result) {
	t.Helper()
	sys := fakeHost(t, rockyCache, testdata(t, "rocky9-repolist"), testdata(t, "rocky9-list"), testdata(t, "rocky9-list-cve"))
	r := Read(context.Background(), sys, detect.DistroRocky)
	if r.State != Listed {
		t.Fatalf("state %d: %v", r.State, r.Err)
	}
	kernelHost(sys, release, rpm, plain, withCVE)
	return sys, r
}

// afterHost is rocky9-test-113 with 741.34.1 installed (round three):
// --updates as rocky9-kern-updates, no kernel line in it; its --with-cve
// form was not recorded, and answers empty.
func afterHost(t *testing.T, release, rpm string, plain, withCVE hostfake.Response) (*hostfake.System, Result) {
	t.Helper()
	sys := fakeHost(t, rockyCache, testdata(t, "rocky9-repolist"), testdata(t, "rocky9-kern-updates"), "")
	r := Read(context.Background(), sys, detect.DistroRocky)
	if r.State != Listed || len(r.Advisories) != 2 {
		t.Fatalf("state %d: %v, %v", r.State, r.Err, r.Advisories)
	}
	kernelHost(sys, release, out(rpm), plain, withCVE)
	return sys, r
}

func out(s string) hostfake.Response { return hostfake.Response{Stdout: s} }

func ids(k Kernels, fix KernelFix) []string {
	var out []string
	for _, a := range k.Advisories {
		if a.Fix == fix {
			out = append(out, a.ID)
		}
	}
	return out
}

func dnfRuns(args ...[]string) [][]string {
	var out [][]string
	for _, a := range args {
		out = append(out, append([]string{"dnf"}, a...))
	}
	return out
}

// kernelRuns are the commands ReadKernels runs on a RHCK host: rpm, then
// the dnf lists args.
func kernelRuns(args ...[]string) [][]string {
	return append([][]string{append([]string{"rpm"}, rpmArgs(FlavourRHCK)...)}, dnfRuns(args...)...)
}

// An ABI bump --updates lists (rocky9-test-113's recorded RLSA-2026:49870,
// kernel and kernel-core 687.34.1) needs a new kernel; --installed names
// no kernel package (the recorded kernel-tools-libs lines) and rpm only
// the running kernel, so --with-cve is not read. Each dnf list is a quiet
// run under maxOutput, from the cache, not waiting for dnf's lock.
func TestKernelsNewKernel(t *testing.T) {
	sys, r := rockyKernelHost(t, rocky9Running, out(rpmBefore), out(testdata(t, "rocky9-kern-installed")), out(""))
	k := ReadKernels(context.Background(), sys, r)
	if k.State != KernelChecked || k.Err != nil {
		t.Fatalf("state %d, reason %d: %v", k.State, k.Reason, k.Err)
	}
	if got := ids(k, NeedsNewKernel); !slices.Equal(got, []string{"RLSA-2026:49870"}) || len(k.Advisories) != 1 {
		t.Errorf("new kernel %v, all %v", got, k.Advisories)
	}
	a := k.Advisories[0]
	if a.Severity != "Low/Sec." || len(a.CVEs) == 0 || !a.Kernel || a.Flavour != FlavourRHCK {
		t.Errorf("%+v", a)
	}
	if k.Running != (Running{rocky9Running, FlavourRHCK, EVR{0, "5.14.0", "687.10.1.el9_8.0.1"}, "x86_64"}) {
		t.Errorf("running %+v", k.Running)
	}
	if runs := sys.Runs(); !slices.EqualFunc(runs, kernelRuns(installedArgs), slices.Equal) {
		t.Errorf("runs %v", runs)
	}
	for _, c := range sys.Calls() {
		if c.Op != "run" || c.Argv[0] != "dnf" {
			continue
		}
		if c.Argv[1] != "-C" || !slices.Contains(c.Argv, noWait) || c.Quiet != maxOutput {
			t.Errorf("%v: no -C, waits for the lock, or not quiet under %d", c, maxOutput)
		}
	}
}

// rocky9-test-113 as recorded with 741.34.1 installed: running 687.10.1,
// rpm lists kernel-core 741.34.1, and --installed lists RLSA-2026:111239's
// kernel-core 741.33.1: FixedAfterReboot, with its CVEs. --updates names
// it too, for kernel-tools-libs, which is not a kernel.
func TestKernelsRecorded(t *testing.T) {
	plain, withCVE := installedRecorded(t)
	sys, r := afterHost(t, rocky9Running, rpmAfter, out(plain), out(withCVE))
	k := ReadKernels(context.Background(), sys, r)
	if k.State != KernelChecked || k.Err != nil {
		t.Fatalf("state %d, reason %d: %v", k.State, k.Reason, k.Err)
	}
	if got := ids(k, FixedAfterReboot); !slices.Equal(got, []string{"RLSA-2026:111239"}) || len(k.Advisories) != 1 {
		t.Fatalf("fixed after reboot %v, all %v", got, k.Advisories)
	}
	a := k.Advisories[0]
	if len(a.CVEs) != 13 || a.CVEs[0] != "CVE-2026-64366" || a.Severity != "Important/Sec." || a.Flavour != FlavourRHCK {
		t.Errorf("%+v", a)
	}
	if len(a.Packages) != 1 || a.Packages[0] != (NEVRA{"kernel-core", 0, "5.14.0", "741.33.1.el9_9", "x86_64"}) {
		t.Errorf("packages %v", a.Packages)
	}
	if runs := sys.Runs(); !slices.EqualFunc(runs, kernelRuns(installedArgs, installedCVEArgs), slices.Equal) {
		t.Errorf("runs %v", runs)
	}
}

// dnf's --installed list also holds advisories of other types, a bugfix
// on a kernel package among them (rocky9-test-113, 2026-12-14): they are
// left out, and the kernel's state is still established.
func TestKernelsInstalledBugfixLine(t *testing.T) {
	plain, withCVE := installedRecorded(t)
	plain += "RLBA-2024:3983   bugfix         kernel-tools-libs-5.14.0-427.20.1.el9_4.x86_64\n"
	sys, r := afterHost(t, rocky9Running, rpmAfter, out(plain), out(withCVE))
	k := ReadKernels(context.Background(), sys, r)
	if k.State != KernelChecked || k.Err != nil {
		t.Fatalf("state %d, reason %d: %v", k.State, k.Reason, k.Err)
	}
	if got := ids(k, FixedAfterReboot); !slices.Equal(got, []string{"RLSA-2026:111239"}) {
		t.Fatalf("fixed after reboot %v, all %v", got, k.Advisories)
	}
}

// The newer kernel running: every fix --installed lists is the running
// kernel's; nothing more is read.
func TestKernelsRunningNewest(t *testing.T) {
	plain, withCVE := installedRecorded(t)
	sys, r := afterHost(t, "5.14.0-741.34.1.el9_9.x86_64", rpmAfter, out(plain), out(withCVE))
	k := ReadKernels(context.Background(), sys, r)
	if k.State != KernelChecked || len(k.Advisories) != 0 {
		t.Errorf("state %d: %v, %v", k.State, k.Err, k.Advisories)
	}
	if runs := sys.Runs(); !slices.EqualFunc(runs, kernelRuns(installedArgs), slices.Equal) {
		t.Errorf("runs %v", runs)
	}
}

// An advisory --updates lists and --installed lists too (a part of it
// installed; rocky9-list's own kernel-core line) needs a new kernel, and
// is listed once.
func TestKernelsBothForms(t *testing.T) {
	both := "RLSA-2026:49870  Low/Sec.       kernel-core-5.14.0-687.34.1.el9_8.x86_64\n"
	sys, r := rockyKernelHost(t, rocky9Running, out(rpmBefore), out(both), out(""))
	k := ReadKernels(context.Background(), sys, r)
	if k.State != KernelChecked || len(k.Advisories) != 1 || k.Advisories[0].Fix != NeedsNewKernel {
		t.Errorf("state %d: %v, %v", k.State, k.Err, k.Advisories)
	}
}

// oracleKernelHost is oracle9-test-117's recorded lists and cache, plain
// and withCVE added to them, with UEK running and the kernel reads
// answering as kernelHost.
func oracleKernelHost(t *testing.T, addPlain, addCVE, rpm, plain, withCVE string) (*hostfake.System, Result) {
	t.Helper()
	sys := fakeHost(t, oracleCache, testdata(t, "oracle9-repolist"), testdata(t, "oracle9-list")+addPlain, testdata(t, "oracle9-list-cve")+addCVE)
	r := Read(context.Background(), sys, detect.DistroOracle)
	if r.State != Listed {
		t.Fatalf("state %d: %v", r.State, r.Err)
	}
	kernelHost(sys, oracle9Running, out(rpm), out(plain), out(withCVE))
	return sys, r
}

// The installed UEK kernels on oracle9-test-117 (rpm-kernels, written in
// rpmArgs' form), and a newer one.
const (
	rpmUEK      = "kernel-uek-core 0 6.12.0 204.92.4.2.el9uek x86_64\n"
	rpmUEKNewer = rpmUEK + "kernel-uek-core 0 6.12.0 205.1.1.el9uek x86_64\n"
)

// Oracle Linux with UEK running (oracle9-test-117): UEK's advisory in
// --updates needs a new kernel; of the --installed form, only UEK's
// packages are compared. RHCK's kernel-core 6.12.0-211 would be newer
// than the running UEK 6.12.0-204 were the flavours mixed. No Oracle
// --installed kernel line is recorded: these are in the recorded lists'
// form.
func TestKernelsOracleUEK(t *testing.T) {
	plain := `ELSA-2026-40001  Important/Sec. kernel-core-6.12.0-211.16.1.el9_8.x86_64
ELSA-2026-40002  Important/Sec. kernel-uek-core-6.12.0-204.92.4.2.el9uek.x86_64
ELSA-2026-40002  Important/Sec. kernel-uek-modules-core-6.12.0-204.92.4.2.el9uek.x86_64
ELSA-2026-40003  Important/Sec. kernel-uek-core-6.12.0-205.1.1.el9uek.x86_64
ELSA-2026-40004  Important/Sec. kernel-uek-core-6.12.0-205.1.1.el9uek.aarch64
`
	withCVE := `CVE-2026-4001    Important/Sec. kernel-core-6.12.0-211.16.1.el9_8.x86_64
CVE-2026-4002    Important/Sec. kernel-uek-core-6.12.0-204.92.4.2.el9uek.x86_64
CVE-2026-4002    Important/Sec. kernel-uek-modules-core-6.12.0-204.92.4.2.el9uek.x86_64
CVE-2026-4003    Important/Sec. kernel-uek-core-6.12.0-205.1.1.el9uek.x86_64
`
	sys, r := oracleKernelHost(t, "", "", rpmUEKNewer, plain, withCVE)
	k := ReadKernels(context.Background(), sys, r)
	if k.State != KernelChecked || k.Running.Flavour != FlavourUEK {
		t.Fatalf("state %d, reason %d: %v; running %+v", k.State, k.Reason, k.Err, k.Running)
	}
	if got := ids(k, NeedsNewKernel); !slices.Equal(got, []string{"ELSA-2026-500399"}) {
		t.Errorf("new kernel %v", got)
	}
	if got := ids(k, FixedAfterReboot); !slices.Equal(got, []string{"ELSA-2026-40003"}) {
		t.Errorf("fixed after reboot %v", got)
	}
	for _, a := range k.Advisories {
		if a.ID == "ELSA-2026-40003" && (!slices.Equal(a.CVEs, []string{"CVE-2026-4003"}) || a.Flavour != FlavourUEK) {
			t.Errorf("%+v", a)
		}
	}
	if runs := sys.Runs(); len(runs) != 3 || !slices.Equal(runs[0], append([]string{"rpm"}, rpmArgs(FlavourUEK)...)) {
		t.Errorf("runs %v", runs)
	}
}

// UEK running, and --updates lists an RHCK advisory beside UEK's: UEK's
// needs a new kernel, RHCK's is OtherFlavour, returned. The RHCK lines are
// in the recorded lists' form (oracle9-test-117 has no RHCK installed).
func TestKernelsOtherFlavour(t *testing.T) {
	addPlain := "ELSA-2026-40010   Important/Sec. kernel-core-5.14.0-687.17.1.0.1.el9_8.x86_64\n"
	addCVE := "CVE-2026-4010     Important/Sec. kernel-core-5.14.0-687.17.1.0.1.el9_8.x86_64\n"
	check := func(t *testing.T, k Kernels, other KernelFix) {
		t.Helper()
		if got := ids(k, NeedsNewKernel); !slices.Contains(got, "ELSA-2026-500399") {
			t.Errorf("new kernel %v", got)
		}
		for _, a := range k.Advisories {
			switch a.ID {
			case "ELSA-2026-40010":
				if a.Fix != other || a.Flavour != FlavourRHCK {
					t.Errorf("RHCK's: %+v", a)
				}
			case "ELSA-2026-500399":
				if a.Flavour != FlavourUEK {
					t.Errorf("UEK's: %+v", a)
				}
			}
		}
		if len(k.Advisories) != 2 {
			t.Errorf("advisories %v", k.Advisories)
		}
	}
	t.Run("checked", func(t *testing.T) {
		sys, r := oracleKernelHost(t, addPlain, addCVE, rpmUEK, "", "")
		k := ReadKernels(context.Background(), sys, r)
		if k.State != KernelChecked {
			t.Fatalf("state %d, reason %d: %v", k.State, k.Reason, k.Err)
		}
		check(t, k, OtherFlavour)
	})
	t.Run("installed refused: kept", func(t *testing.T) {
		sys, r := oracleKernelHost(t, addPlain, addCVE, rpmUEK, "x\n", "")
		k := ReadKernels(context.Background(), sys, r)
		if k.State != KernelUnknown || k.Reason != KernelInstalled {
			t.Fatalf("state %d, reason %d: %v", k.State, k.Reason, k.Err)
		}
		check(t, k, OtherFlavour)
	})
	t.Run("running unknown: every one needs a new kernel", func(t *testing.T) {
		sys, r := oracleKernelHost(t, addPlain, addCVE, rpmUEK, "", "")
		if err := sys.Remove(context.Background(), detect.KernelRelease); err != nil {
			t.Fatal(err)
		}
		k := ReadKernels(context.Background(), sys, r)
		if k.State != KernelUnknown || k.Reason != KernelRunning {
			t.Fatalf("state %d, reason %d: %v", k.State, k.Reason, k.Err)
		}
		check(t, k, NeedsNewKernel)
	})
}

// RHCK running on Oracle Linux: UEK's installed advisories are not its.
func TestKernelsOracleRHCK(t *testing.T) {
	const release = "5.14.0-687.17.1.0.1.el9_8.x86_64"
	uek := "ELSA-2026-40003  Important/Sec. kernel-uek-core-6.12.0-205.1.1.el9uek.x86_64\n"
	sys, r := rockyKernelHost(t, release, out("kernel-core 0 5.14.0 687.17.1.0.1.el9_8 x86_64\n"), out(uek), out(""))
	k := ReadKernels(context.Background(), sys, r)
	if k.State != KernelChecked || k.Running.Flavour != FlavourRHCK || len(ids(k, FixedAfterReboot)) != 0 {
		t.Errorf("state %d: %v; %+v; %v", k.State, k.Err, k.Running, k.Advisories)
	}
}

func TestParseRunning(t *testing.T) {
	// Every dnf host's uname -r (testdata/README).
	for s, f := range map[string]Flavour{
		rocky9Running:                       FlavourRHCK,
		"6.12.0-211.16.1.el10_2.0.1.x86_64": FlavourRHCK,
		"5.14.0-687.61.1.el9_8.x86_64":      FlavourRHCK,
		"6.12.0-211.74.1.el10_2.x86_64":     FlavourRHCK,
		"5.14.0-741.20.1.el9_9.x86_64":      FlavourRHCK,
		"6.12.0-264.14.1.el10_3.x86_64":     FlavourRHCK,
		oracle9Running:                      FlavourUEK,
		"6.12.0-202.76.4.4.el10uek.x86_64":  FlavourUEK,
	} {
		if run, err := parseRunning(s); err != nil || run.Flavour != f || run.Release != s || run.Arch != "x86_64" {
			t.Errorf("parseRunning(%q) = %+v, %v", s, run, err)
		}
	}
	for _, s := range []string{
		"", "5.14.0-687.el9.x86_64+debug", "6.12.0-55.el10.aarch64+64k", "6.12.0-55.el10.x86_64+rt",
		"5.14.0-284.11.1.rt14.296.el9_2.x86_64", "6.12.48+deb13-amd64", "6.12.0-202.76.4.4.el10uek",
		"5.14.0.x86_64", "5.14.0-687.el9.i686", "5.14.0-687-1.el9.x86_64", "5.14.0-687.el9.x86_64 ",
		"6.12.0-202.76.4.4.el10uekr.x86_64", "a.b.c-1.el9.x86_64",
	} {
		if _, err := parseRunning(s); !errors.Is(err, errUnmapped) || !errors.Is(err, detect.ErrUnrecognised) {
			t.Errorf("parseRunning(%q): %v", s, err)
		}
	}
}

// A running kernel of an unknown shape is Unknown, never fixed: --updates's
// advisories stay, and nothing is run.
func TestKernelsUnknownRunning(t *testing.T) {
	plain, withCVE := installedRecorded(t)
	for name, release := range map[string]string{
		"debug flavour": "5.14.0-687.10.1.el9_8.0.1.x86_64+debug",
		"empty":         "",
		"two lines":     rocky9Running + "\n" + rocky9Running,
	} {
		t.Run(name, func(t *testing.T) {
			sys, r := rockyKernelHost(t, release, out(rpmAfter), out(plain), out(withCVE))
			k := ReadKernels(context.Background(), sys, r)
			if k.State != KernelUnknown || k.Reason != KernelRunning || !errors.Is(k.Err, detect.ErrUnrecognised) {
				t.Errorf("state %d, reason %d: %v", k.State, k.Reason, k.Err)
			}
			if got := ids(k, NeedsNewKernel); !slices.Equal(got, []string{"RLSA-2026:49870"}) || len(k.Advisories) != 1 {
				t.Errorf("advisories %v", k.Advisories)
			}
			if k.Running != (Running{}) || len(sys.Runs()) != 0 {
				t.Errorf("running %+v, runs %v", k.Running, sys.Runs())
			}
		})
	}
	t.Run("not readable", func(t *testing.T) {
		sys, r := rockyKernelHost(t, rocky9Running, out(rpmAfter), out(plain), out(withCVE))
		if err := sys.Remove(context.Background(), detect.KernelRelease); err != nil {
			t.Fatal(err)
		}
		if k := ReadKernels(context.Background(), sys, r); k.State != KernelUnknown || k.Reason != KernelRunning || len(sys.Runs()) != 0 {
			t.Errorf("state %d, reason %d: %v", k.State, k.Reason, k.Err)
		}
	})
}

func TestKernelsNotListed(t *testing.T) {
	for _, s := range []State{Unknown, NoLists, NotCovered, NoRepos} {
		sys := hostfake.New(host.Options{})
		k := ReadKernels(context.Background(), sys, Result{State: s, Advisories: []Advisory{{ID: "X", Kernel: true}}})
		if k.State != KernelUnknown || k.Reason != KernelNotListed || len(k.Advisories) != 0 || len(sys.Calls()) != 0 {
			t.Errorf("state %d: %+v, calls %v", s, k, sys.Calls())
		}
	}
}

// A Listed Result with no cache stamps is not Read's: refused, nothing
// read.
func TestKernelsNotRead(t *testing.T) {
	sys := hostfake.New(host.Options{})
	sys.AddFile(detect.KernelRelease, []byte(rocky9Running+"\n"), 0o444, 0, 0)
	k := ReadKernels(context.Background(), sys, Result{State: Listed, Advisories: []Advisory{{ID: "X", Kernel: true}}})
	if k.State != KernelUnknown || k.Reason != KernelNotRead || !errors.Is(k.Err, ErrNotRead) || len(k.Advisories) != 0 || len(sys.Calls()) != 0 {
		t.Errorf("%+v, calls %v", k, sys.Calls())
	}
}

// rpm's list that does not establish the installed kernels leaves them
// Unknown with --updates's advisories only, and --installed unread.
func TestKernelsPackagesRefused(t *testing.T) {
	plain, withCVE := installedRecorded(t)
	for name, tc := range map[string]struct {
		release string
		rpm     hostfake.Response
		want    error
	}{
		"not installed": {rpm: hostfake.Response{Stdout: "package kernel-core is not installed\n", ExitCode: 1}},
		"running not listed": {rpm: out("kernel-core 0 5.14.0 741.34.1.el9_9 x86_64\n"),
			want: ErrNotInstalled},
		"two base versions": {rpm: out(rpmBefore + "kernel-core 0 6.12.0 55.9.1.el10_0 x86_64\n"), want: ErrStreams},
		"UEK streams": {release: oracle9Running, rpm: out("kernel-uek-core 0 5.15.0 316.1.1.el9uek x86_64\n" + rpmUEK),
			want: ErrStreams},
		"stderr":        {rpm: hostfake.Response{Stdout: rpmAfter, Stderr: "warning\n"}, want: detect.ErrUnrecognised},
		"install time":  {rpm: out("kernel-core 0 5.14.0 687.10.1.el9_8.0.1 x86_64 1779738777\n"), want: detect.ErrUnrecognised},
		"other package": {rpm: out("kernel 0 5.14.0 687.10.1.el9_8.0.1 x86_64\n"), want: detect.ErrUnrecognised},
		"epoch":         {rpm: out("kernel-core 1 5.14.0 687.10.1.el9_8.0.1 x86_64\n"), want: detect.ErrUnrecognised},
		"empty":         {rpm: out(""), want: detect.ErrUnrecognised},
		"no newline":    {rpm: out(strings.TrimSuffix(rpmAfter, "\n")), want: detect.ErrUnrecognised},
		"too large":     {rpm: out(strings.Repeat(rpmBefore, maxRPMOutput/len(rpmBefore)+1)), want: ErrTooLarge},
	} {
		t.Run(name, func(t *testing.T) {
			sys, r := rockyKernelHost(t, cmp.Or(tc.release, rocky9Running), tc.rpm, out(plain), out(withCVE))
			k := ReadKernels(context.Background(), sys, r)
			if k.State != KernelUnknown || k.Reason != KernelPackages || k.Err == nil {
				t.Fatalf("state %d, reason %d: %v", k.State, k.Reason, k.Err)
			}
			if tc.want != nil && !errors.Is(k.Err, tc.want) {
				t.Errorf("err %v, want %v", k.Err, tc.want)
			}
			if len(k.Advisories) != 1 || k.Advisories[0].ID != "RLSA-2026:49870" {
				t.Errorf("advisories %v", k.Advisories)
			}
			if runs := sys.Runs(); len(runs) != 1 || runs[0][0] != "rpm" {
				t.Errorf("runs %v", runs)
			}
		})
	}
	// Another arch's kernel is left out: the running arch's are read.
	sys, r := rockyKernelHost(t, rocky9Running, out(rpmAfter+"kernel-core 0 6.12.0 55.9.1.el10_0 aarch64\n"), out(plain), out(withCVE))
	if k := ReadKernels(context.Background(), sys, r); k.State != KernelChecked {
		t.Errorf("another arch: state %d, reason %d: %v", k.State, k.Reason, k.Err)
	}
}

// Whatever stops the --installed read, or makes it disagree with rpm's,
// leaves the kernels Unknown with --updates's advisories only.
func TestKernelsInstalledRefused(t *testing.T) {
	ctx := context.Background()
	plain, withCVE := installedRecorded(t)
	toolsOnly := testdata(t, "rocky9-kern-installed")
	for name, tc := range map[string]struct {
		rpm            string
		plain, withCVE hostfake.Response
		change         bool
		want           error
	}{
		"exit 1": {plain: hostfake.Response{Stderr: "Error: something\n", ExitCode: 1}},
		"no cache": {plain: hostfake.Response{Stderr: "Error: Cache-only enabled but no cache for 'baseos'\n", ExitCode: 1},
			want: errNoCache},
		"stderr":         {plain: hostfake.Response{Stdout: plain, Stderr: "warning\n"}, want: detect.ErrUnrecognised},
		"bad line":       {plain: out("RLSA-2026:1 Important/Sec.\n"), want: detect.ErrUnrecognised},
		"unknown label":  {plain: out("RLXA-2026:1 mystery kernel-core-5.14.0-687.26.1.el9_8.x86_64\n"), want: detect.ErrUnrecognised},
		"over the cap":   {plain: out(strings.Repeat(plain, maxOutput/len(plain)+1)), want: host.ErrOutputLimit},
		"cve list fails": {plain: out(plain), withCVE: hostfake.Response{ExitCode: 200}},
		"cve list over the cap": {plain: out(plain), withCVE: out(strings.Repeat(withCVE, maxOutput/len(withCVE)+1)),
			want: host.ErrOutputLimit},
		"lists disagree": {plain: out(plain),
			withCVE: out(withCVE + "CVE-2026-9999 Important/Sec. kernel-core-5.14.0-741.99.1.el9_9.x86_64\n"), want: ErrInconsistent},
		"epoch": {plain: out("RLSA-2026:1 Important/Sec. kernel-core-1:5.14.0-687.26.1.el9_8.x86_64\n"), want: detect.ErrUnrecognised},
		"release not compared": {plain: out("RLSA-2026:1 Important/Sec. kernel-core-5.14.0-" + strings.Repeat("1", 129) + ".el9_8.x86_64\n"),
			want: detect.ErrUnrecognised},
		"cache changed": {plain: out(plain), withCVE: out(withCVE), change: true, want: ErrChanged},
		// The fix 741.33.1 is listed and rpm has no kernel at or above it.
		"fix not installed": {rpm: rpmBefore, plain: out(plain), want: ErrInconsistent},
		"installed below the fix": {rpm: rpmBefore + "kernel-core 0 5.14.0 741.32.1.el9_9 x86_64\n", plain: out(plain),
			want: ErrInconsistent},
		// 741.34.1 installed, and --installed has no kernel line.
		"newer installed, no line": {plain: out(toolsOnly), want: ErrUnlisted},
		"newer installed, another flavour's line": {plain: out(toolsOnly +
			"ELSA-2026-40003  Important/Sec. kernel-uek-core-6.12.0-205.1.1.el9uek.x86_64\n"), want: ErrUnlisted},
	} {
		t.Run(name, func(t *testing.T) {
			sys, r := rockyKernelHost(t, rocky9Running, out(cmp.Or(tc.rpm, rpmAfter)), tc.plain, tc.withCVE)
			if tc.change {
				c := rockyCache[0]
				sys.SetModTime(cachedir+"/"+c.dir+"/repodata/"+c.primary, time.Now())
			}
			k := ReadKernels(ctx, sys, r)
			if k.State != KernelUnknown || k.Reason != KernelInstalled || k.Err == nil {
				t.Fatalf("state %d, reason %d: %v", k.State, k.Reason, k.Err)
			}
			if tc.want != nil && !errors.Is(k.Err, tc.want) {
				t.Errorf("err %v, want %v", k.Err, tc.want)
			}
			if got := ids(k, NeedsNewKernel); !slices.Equal(got, []string{"RLSA-2026:49870"}) || len(k.Advisories) != 1 {
				t.Errorf("advisories %v", k.Advisories)
			}
		})
	}
}

// notQuiet is a System that is not a host.QuietRunner.
type notQuiet struct{ host.System }

// An --installed read that cannot run quietly, or does not end in time, is
// Unknown with that reason.
func TestKernelsInstalledBounded(t *testing.T) {
	plain, withCVE := installedRecorded(t)
	t.Run("not quiet", func(t *testing.T) {
		sys, r := rockyKernelHost(t, rocky9Running, out(rpmAfter), out(plain), out(withCVE))
		k := ReadKernels(context.Background(), notQuiet{sys}, r)
		if k.State != KernelUnknown || k.Reason != KernelInstalled || !errors.Is(k.Err, host.ErrNotQuiet) {
			t.Errorf("state %d, reason %d: %v", k.State, k.Reason, k.Err)
		}
	})
	t.Run("past the limit", func(t *testing.T) {
		shortLimit(t)
		sys := fakeHost(t, rockyCache, testdata(t, "rocky9-repolist"), testdata(t, "rocky9-list"), testdata(t, "rocky9-list-cve"))
		sys.Handler = slowHandler
		r := Read(context.Background(), sys, detect.DistroRocky)
		if r.State != Listed {
			t.Fatalf("state %d: %v", r.State, r.Err)
		}
		sys.AddFile(detect.KernelRelease, []byte(rocky9Running+"\n"), 0o444, 0, 0)
		sys.Respond(out(rpmAfter), "rpm", rpmArgs(FlavourRHCK)...)
		k := ReadKernels(context.Background(), sys, r)
		if k.State != KernelUnknown || k.Reason != KernelInstalled || !errors.Is(k.Err, context.DeadlineExceeded) {
			t.Errorf("state %d, reason %d: %v", k.State, k.Reason, k.Err)
		}
	})
}

// shortLimit shortens the lists' time bounds for the test.
func shortLimit(t *testing.T) {
	limit, grace := listLimit, listGrace
	listLimit, listGrace = 10*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { listLimit, listGrace = limit, grace })
}

// slowHandler answers an unscripted command after the shortened bounds.
func slowHandler([]string, []byte) hostfake.Response {
	time.Sleep(300 * time.Millisecond)
	return hostfake.Response{}
}

// The --installed --with-cve form as recorded (the last lines of its
// output on rocky9-test-113 and oracle9-test-117; no kernel line was among
// them) is in the shape splitList reads, and names no kernel; round
// three's kernel-core excerpt is in that shape too.
func TestInstalledRecorded(t *testing.T) {
	for name, kernel := range map[string]int{"rocky9-installed-cve": 0, "oracle9-installed-cve": 0, "rocky9-kern-installed-cve": 16} {
		lines, err := splitList([]byte(testdata(t, name)))
		if err != nil || len(lines) == 0 {
			t.Fatalf("%s: %d lines, %v", name, len(lines), err)
		}
		if k := kernelLines(lines); len(k) != kernel {
			t.Errorf("%s: kernel lines %v", name, k)
		}
	}
}
