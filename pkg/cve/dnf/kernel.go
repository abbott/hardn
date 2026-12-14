package dnf

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
)

// Kernels (design §4, "Kernels", dnf). dnf installs a kernel beside the
// running one, so a kernel advisory is never fixed by an update in place:
//   - one --updates lists needs a new kernel package, then a reboot
//     (NeedsNewKernel), when its kernel packages are the running kernel's
//     flavour; one whose packages are all of the other flavour is
//     OtherFlavour, returned, not dropped;
//   - one whose fixing kernel is installed, so --updates no longer lists
//     it, is fixed only once that kernel runs: dnf's --installed form lists
//     it, and the running kernel is compared with its fixing NEVRA
//     (FixedAfterReboot). A running kernel as new as the fix, or newer,
//     has it: nothing is listed.
//
// FixedAfterReboot takes positive evidence of what is installed: rpm's
// list of the installed core packages of the running kernel's flavour
// (readInstalled). An advisory is FixedAfterReboot only when one of them
// is at or above its fixing EVR and above the running kernel; --installed
// listing a fix no installed kernel holds is ErrInconsistent.
//
// The running kernel is /proc/sys/kernel/osrelease, uname -r's release, as
// pkg/engine/header and pkg/host/detect read it. It is compared only with
// the packages of its own flavour and arch: Oracle Linux installs Red
// Hat's kernel (RHCK) and its own (UEK) side by side, and an advisory of
// the flavour not running does not apply to the running kernel. A release
// of a form not mapped to a flavour (a "+debug", "+rt" or "+64k" kernel,
// RHEL 9's rt releases) is Unknown, never fixed; so is a running kernel
// rpm does not list among its flavour's installed core packages.
//
// On rocky9-test-113 (testdata/README, round three), with kernel
// 5.14.0-741.34.1.el9_9 installed beside the running 687.10.1.el9_8.0.1,
// --updates listed no kernel or kernel-core line, and the --installed form
// listed kernel-core advisories up to 741.33.1: FixedAfterReboot.

// Flavour is which kernel packages are the running kernel's.
type Flavour uint8

// The flavours.
const (
	// FlavourUnknown: not mapped; never compared.
	FlavourUnknown Flavour = iota
	// FlavourRHCK: Red Hat's kernel (kernel, kernel-core, ...), the kernel
	// of every family, Oracle's RHCK included; releases ".el9_8",
	// ".el9_8.0.1", ".el10_2".
	FlavourRHCK
	// FlavourUEK: Oracle's Unbreakable Enterprise Kernel (kernel-uek,
	// kernel-uek-core, ...); releases ending ".el9uek", ".el10uek".
	FlavourUEK
)

// flavourNames are each flavour's packages that are the kernel itself or
// its modules: what a running kernel of the flavour was installed from.
// Seen on the hosts (rpm -qa 'kernel*', testdata/README): kernel,
// kernel-core, kernel-modules, kernel-modules-core, kernel-uek-core,
// kernel-uek-modules-core; the -extra and kernel-uek names are RHEL's and
// UEK 7's packaging, not seen. Any other kernel package (kernel-debug-*,
// kernel-rt-*, kernel-64k-*, kernel-uki-virt, kernel-uek-container) is of
// another flavour and not compared.
var flavourNames = map[Flavour][]string{
	FlavourRHCK: {"kernel", "kernel-core", "kernel-modules", "kernel-modules-core", "kernel-modules-extra"},
	FlavourUEK:  {"kernel-uek", "kernel-uek-core", "kernel-uek-modules", "kernel-uek-modules-core", "kernel-uek-modules-extra"},
}

// corePackage is each flavour's package that holds the kernel image, one
// per installed kernel: kernel-core and kernel-uek-core on every recorded
// host (testdata/README). A host whose running flavour has none installed
// (UEK 6's kernel-uek alone, not recorded) is Unknown.
var corePackage = map[Flavour]string{
	FlavourRHCK: "kernel-core",
	FlavourUEK:  "kernel-uek-core",
}

// flavourOf is the flavour name is a package of, FlavourUnknown for none.
func flavourOf(name string) Flavour {
	for _, f := range []Flavour{FlavourRHCK, FlavourUEK} {
		if slices.Contains(flavourNames[f], name) {
			return f
		}
	}
	return FlavourUnknown
}

// advisoryFlavour is the flavour of a's kernel packages: FlavourUnknown
// when one is of no mapped flavour (kernel-debug-core) or they are of two.
func advisoryFlavour(a Advisory) Flavour {
	f := FlavourUnknown
	for _, p := range a.Packages {
		if !IsKernel(p.Name) {
			continue
		}
		pf := flavourOf(p.Name)
		if pf == FlavourUnknown || (f != FlavourUnknown && pf != f) {
			return FlavourUnknown
		}
		f = pf
	}
	return f
}

// Running is the running kernel.
type Running struct {
	Release string // as read: 5.14.0-687.10.1.el9_8.0.1.x86_64
	Flavour Flavour
	EVR     EVR // epoch 0: uname -r has none, and EL kernels have none
	Arch    string
}

// KernelFix is what a kernel advisory needs.
type KernelFix uint8

// The fixes.
const (
	// NeedsNewKernel: --updates lists the advisory, and its kernel
	// packages are the running kernel's flavour, or of no flavour mapped
	// (advisoryFlavour), or the running kernel is not known: a new kernel
	// package fixes it, then a reboot.
	NeedsNewKernel KernelFix = iota + 1
	// FixedAfterReboot: the fixing kernel is installed and newer than the
	// running one: a reboot fixes it.
	FixedAfterReboot
	// OtherFlavour: --updates lists the advisory, and its kernel packages
	// are all of a mapped flavour that is not the running kernel's (RHCK's
	// on a host running UEK): a new kernel of that flavour, which the
	// running kernel is not.
	OtherFlavour
)

// KernelAdvisory is one kernel advisory and what it needs.
type KernelAdvisory struct {
	Advisory
	Fix     KernelFix
	Flavour Flavour // its kernel packages' (advisoryFlavour)
}

// KernelState is whether ReadKernels established the kernel advisories.
// The zero value is Unknown: a Kernels nobody filled in never reads as
// checked.
type KernelState uint8

// The states.
const (
	KernelUnknown KernelState = iota // Kernels.Reason says why
	KernelChecked                    // Advisories is every kernel advisory
)

// KernelReason is why Kernels is KernelUnknown.
type KernelReason uint8

// The reasons.
const (
	KernelReasonNone KernelReason = iota
	// KernelNotListed: the Result is not Listed; nothing was read.
	KernelNotListed
	// KernelRunning: the running kernel was not read, or its release is
	// not mapped to a flavour (Running is zero). Advisories holds
	// --updates's, each NeedsNewKernel.
	KernelRunning
	// KernelInstalled: dnf's --installed list was not read, not in a form
	// the reader knows, disagreed with itself or with rpm's installed
	// kernels (ErrInconsistent), listed no line of the running flavour
	// while a newer kernel of it is installed (ErrUnlisted), or the cache
	// changed during the reads; or a fixing package was not compared.
	// Advisories holds --updates's only.
	KernelInstalled
	// KernelNotRead: the Result is Listed and carries no cache stamps, so
	// it is not one Read returned (ErrNotRead); nothing was read.
	KernelNotRead
	// KernelPackages: rpm's list of the installed core packages of the
	// running flavour was not read or not in a form the reader knows, does
	// not hold the running kernel (ErrNotInstalled), or spans two base
	// versions (ErrStreams). Advisories holds --updates's only.
	KernelPackages
)

// Errors behind an Unknown Kernels, testable with errors.Is.
var (
	// ErrNotRead: ReadKernels was given a Listed Result with no cache
	// stamps.
	ErrNotRead = errors.New("dnf: the Result is not Read's")
	// ErrNotInstalled: rpm does not list the running kernel among its
	// flavour's installed core packages.
	ErrNotInstalled = errors.New("dnf: the running kernel is not an installed package")
	// ErrStreams: the installed core packages of the running flavour are of
	// two base versions (UEK's 5.15 and 6.12 streams).
	ErrStreams = errors.New("dnf: installed kernels of two base versions")
	// ErrUnlisted: a kernel of the running flavour newer than the running
	// one is installed, and the --installed list holds no line of the
	// flavour.
	ErrUnlisted = errors.New("dnf: a newer installed kernel and no --installed line of its flavour")
)

// Kernels is what ReadKernels established. When Unknown, Advisories still
// holds what --updates listed: those need a new kernel whatever the rest
// shows.
type Kernels struct {
	State      KernelState
	Reason     KernelReason
	Err        error // the detail of Reason, for the log
	Running    Running
	Advisories []KernelAdvisory // --updates's (NeedsNewKernel, OtherFlavour) in r's order, then FixedAfterReboot's in dnf's
}

// The --installed form, after "dnf": advisories whose packages are
// installed, at the advisory's version or newer. "kernel*" does not narrow
// the list when --security is given: on every recorded host it listed
// vim-minimal, xz and the rest (rocky9-test-113: 907 lines with it, 709
// without; testdata/README), so the lines are filtered with IsKernel
// here. On a dnf where it narrows to packages named kernel*, every
// IsKernel package is still listed.
var (
	installedArgs    = []string{"-C", noWait, "-q", "updateinfo", "list", "--installed", "--security", "kernel*"}
	installedCVEArgs = []string{"-C", noWait, "-q", "updateinfo", "list", "--installed", "--security", "--with-cve", "kernel*"}
)

// ReadKernels reads the kernel advisories of a host whose dnf Read gave r:
// r's kernel advisories (NeedsNewKernel, OtherFlavour), then those fixed
// by an installed kernel that is not running (FixedAfterReboot). It
// changes nothing.
//
// The caller passes the Result Read returned, unchanged, and calls
// ReadKernels right after Read: the cache stamps r carries are checked
// again after the --installed reads, to refuse a cache refreshed since
// Read. A Listed r with no stamps is not Read's: KernelNotRead.
//
// The reads, in order: the running kernel's release; rpm's list of the
// installed core packages of its flavour (readInstalled); the --installed
// list; its --with-cve form only when an advisory is FixedAfterReboot,
// for its CVEs; the cache stamps.
//
// One --installed line the reader refuses (a form it does not know, an
// epoch, a release CompareEVR does not compare) makes the whole kernel
// state Unknown, not that advisory alone: a line not understood may be
// the one that would show a kernel fix missing.
func ReadKernels(ctx context.Context, sys host.System, r Result) Kernels {
	if r.State != Listed {
		return Kernels{Reason: KernelNotListed}
	}
	if len(r.stamps) == 0 {
		return Kernels{Reason: KernelNotRead, Err: ErrNotRead}
	}
	k := Kernels{}
	for _, a := range r.Advisories {
		if a.Kernel {
			k.Advisories = append(k.Advisories, KernelAdvisory{a, NeedsNewKernel, advisoryFlavour(a)})
		}
	}
	running, err := readRunning(ctx, sys)
	if err != nil {
		k.Reason, k.Err = KernelRunning, err
		return k
	}
	k.Running = running
	for i, a := range k.Advisories {
		if a.Flavour != FlavourUnknown && a.Flavour != running.Flavour {
			k.Advisories[i].Fix = OtherFlavour
		}
	}
	updates := len(k.Advisories)
	fail := func(reason KernelReason, err error) Kernels {
		k.Advisories = k.Advisories[:updates]
		k.Reason, k.Err = reason, err
		return k
	}

	installed, err := readInstalled(ctx, sys, running)
	if err != nil {
		return fail(KernelPackages, err)
	}
	plain, err := readList(ctx, sys, installedArgs)
	if err != nil {
		return fail(KernelInstalled, err)
	}
	// dnf's --installed list holds advisories of other types beside the
	// security ones (rocky9-test-113: "RLBA-2024:3983 bugfix" on a kernel
	// package, 2026-12-14): they fix no CVE this reads, so they are left
	// out before the join, which takes security lines alone.
	plain = slices.DeleteFunc(kernelLines(plain), func(l line) bool { return slices.Contains(otherTypes, l.label) })
	if err := checkListed(plain, installed, running); err != nil {
		return fail(KernelInstalled, err)
	}
	advs, _, err := join(plain, nil)
	if err != nil {
		return fail(KernelInstalled, fmt.Errorf("dnf: --installed: %w", err))
	}
	var fixed []string
	for _, a := range advs {
		if slices.ContainsFunc(k.Advisories, func(n KernelAdvisory) bool { return n.ID == a.ID }) {
			continue // --updates lists it too: a new kernel is needed
		}
		after, err := fixedAfterReboot(a, running, installed)
		if err != nil {
			return fail(KernelInstalled, fmt.Errorf("dnf: --installed: %s: %w", a.ID, err))
		}
		if after {
			fixed = append(fixed, a.ID)
		}
	}
	if len(fixed) > 0 {
		withCVE, err := readList(ctx, sys, installedCVEArgs)
		if err != nil {
			return fail(KernelInstalled, err)
		}
		if advs, _, err = join(plain, kernelLines(withCVE)); err != nil {
			return fail(KernelInstalled, fmt.Errorf("dnf: --installed: %w", err))
		}
		for _, a := range advs {
			if slices.Contains(fixed, a.ID) {
				k.Advisories = append(k.Advisories, KernelAdvisory{a, FixedAfterReboot, advisoryFlavour(a)})
			}
		}
	}
	if err := checkStamps(ctx, sys, r.stamps); err != nil {
		return fail(KernelInstalled, err)
	}
	k.State = KernelChecked
	return k
}

// kernelLines are the lines of l naming a kernel package (IsKernel).
func kernelLines(l []line) []line {
	return slices.DeleteFunc(l, func(l line) bool { return !IsKernel(l.pkg.Name) })
}

// checkListed refuses an --installed list, its kernel lines plain, that
// holds no line of the running kernel's flavour and arch while installed
// holds a kernel newer than the running one: ErrUnlisted. dnf lists the
// installed kernels' fixes, so the newer kernel's would be missing.
func checkListed(plain []line, installed []EVR, run Running) error {
	names := flavourNames[run.Flavour]
	if slices.ContainsFunc(plain, func(l line) bool { return slices.Contains(names, l.pkg.Name) && l.pkg.Arch == run.Arch }) {
		return nil
	}
	for _, e := range installed {
		c, err := CompareEVR(e, run.EVR)
		if err != nil {
			return fmt.Errorf("dnf: rpm: %s-%s against %s: %w", e.Version, e.Release, run.Release, err)
		}
		if c > 0 {
			return fmt.Errorf("dnf: rpm: %s-%s installed: %w", e.Version, e.Release, ErrUnlisted)
		}
	}
	return nil
}

// fixedAfterReboot reports whether a, an advisory --installed lists, fixes
// the running kernel only after a reboot. Its fixing EVR is the newest of
// its packages of the running kernel's flavour and arch; one at or below
// the running kernel is the running kernel's already (false). Above it, a
// kernel of installed, rpm's, must be at or above the fixing EVR (true),
// or --installed and rpm disagree (ErrInconsistent). A package with an
// epoch, which the running kernel's release cannot show, is refused; so is
// a release CompareEVR does not compare.
func fixedAfterReboot(a Advisory, run Running, installed []EVR) (bool, error) {
	names := flavourNames[run.Flavour]
	var fix *NEVRA
	for _, p := range a.Packages {
		if !slices.Contains(names, p.Name) || p.Arch != run.Arch {
			continue
		}
		if p.Epoch != 0 {
			return false, fmt.Errorf("%s has an epoch: %w", p, detect.ErrUnrecognised)
		}
		c, err := CompareEVR(p.EVR(), run.EVR)
		if err != nil {
			return false, fmt.Errorf("%s against %s: %w", p, run.Release, err)
		}
		if c <= 0 {
			continue
		}
		if fix != nil {
			if c, err = CompareEVR(p.EVR(), fix.EVR()); err != nil {
				return false, fmt.Errorf("%s against %s: %w", p, fix, err)
			}
		}
		if fix == nil || c > 0 {
			fix = &p
		}
	}
	if fix == nil {
		return false, nil
	}
	for _, e := range installed {
		c, err := CompareEVR(e, fix.EVR())
		if err != nil {
			return false, fmt.Errorf("installed %s-%s against %s: %w", e.Version, e.Release, fix, err)
		}
		if c >= 0 {
			return true, nil
		}
	}
	return false, fmt.Errorf("%s listed and no installed %s at or above it: %w", fix, corePackage[run.Flavour], ErrInconsistent)
}

// The rpm read of the installed core packages of the running flavour:
// read-only, its time bounded (host.RunBounded), its output small (one
// line a kernel; dnf keeps three by default, installonly_limit).
const (
	rpmLimit     = 30 * time.Second
	rpmGrace     = 5 * time.Second
	maxRPMOutput = 16 << 10
	// rpmQF is the query format, one installed package a line; %{EPOCHNUM}
	// is 0 for a package with no epoch.
	rpmQF = `%{NAME} %{EPOCHNUM} %{VERSION} %{RELEASE} %{ARCH}\n`
)

// rpmArgs are rpm's arguments for flavour f's core package.
func rpmArgs(f Flavour) []string { return []string{"-q", "--qf", rpmQF, corePackage[f]} }

// rpmArchRE is an rpm arch.
var rpmArchRE = regexp.MustCompile(`^[a-z0-9_]{1,16}$`)

// readInstalled reads the installed core packages of run's flavour (rpm
// -q, rpmArgs) and returns the EVRs of those of run's arch, the running
// kernel's among them. rpm must exit 0 with nothing on stderr; a package
// not installed is rpm's exit 1. A line not in rpmQF's form, a package
// with an epoch, a running kernel not listed (ErrNotInstalled), or base
// versions that differ (ErrStreams) is refused.
func readInstalled(ctx context.Context, sys host.System, run Running) ([]EVR, error) {
	args := rpmArgs(run.Flavour)
	cmd := "rpm " + strings.Join(args, " ")
	res, err := host.RunBounded(ctx, sys, rpmLimit, rpmGrace, "rpm", args...)
	switch {
	case err != nil:
		return nil, fmt.Errorf("dnf: %s: %w", cmd, err)
	case len(res.Stderr) > 0:
		return nil, fmt.Errorf("dnf: %s: printed %q on stderr: %w", cmd, clip(strings.TrimSpace(string(res.Stderr))), detect.ErrUnrecognised)
	case len(res.Stdout) > maxRPMOutput:
		return nil, fmt.Errorf("dnf: %s: %d bytes, over %d: %w", cmd, len(res.Stdout), maxRPMOutput, ErrTooLarge)
	case len(res.Stdout) == 0 || res.Stdout[len(res.Stdout)-1] != '\n':
		return nil, fmt.Errorf("dnf: %s: no line, or no newline at the end: %w", cmd, detect.ErrUnrecognised)
	}
	var evrs []EVR
	running := false
	for _, l := range strings.Split(strings.TrimSuffix(string(res.Stdout), "\n"), "\n") {
		f := strings.Split(l, " ")
		if len(f) != 5 || f[0] != corePackage[run.Flavour] || !evrEpochRE.MatchString(f[1]) ||
			!kernelVersionRE.MatchString(f[2]) || !verRE.MatchString(f[3]) || !rpmArchRE.MatchString(f[4]) {
			return nil, fmt.Errorf("dnf: %s: line %q: %w", cmd, clip(l), detect.ErrUnrecognised)
		}
		if f[4] != run.Arch {
			continue
		}
		if f[1] != "0" {
			return nil, fmt.Errorf("dnf: %s: %s has epoch %s: %w", cmd, f[0], f[1], detect.ErrUnrecognised)
		}
		if len(evrs) > 0 && evrs[0].Version != f[2] {
			return nil, fmt.Errorf("dnf: %s: %s and %s: %w", cmd, evrs[0].Version, f[2], ErrStreams)
		}
		e := EVR{Version: f[2], Release: f[3]}
		running = running || e == run.EVR
		evrs = append(evrs, e)
	}
	if !running {
		return nil, fmt.Errorf("dnf: %s: %s: %w", cmd, run.Release, ErrNotInstalled)
	}
	return evrs, nil
}

// maxRelease bounds the running kernel's release the reader takes.
const maxRelease = 256

// readRunning reads the running kernel's release (parseRunning).
func readRunning(ctx context.Context, sys host.System) (Running, error) {
	data, err := sys.ReadFile(ctx, detect.KernelRelease)
	if err != nil {
		return Running{}, fmt.Errorf("dnf: kernel: %w", err)
	}
	if len(data) > maxRelease {
		return Running{}, fmt.Errorf("dnf: kernel: %s: %d bytes, over %d: %w", detect.KernelRelease, len(data), maxRelease, ErrTooLarge)
	}
	run, err := parseRunning(strings.TrimSuffix(string(data), "\n"))
	if err != nil {
		return Running{}, fmt.Errorf("dnf: kernel: %s: %w", detect.KernelRelease, err)
	}
	return run, nil
}

// The running kernel's release, as every recorded host printed it (uname
// -r, testdata/README): <version>-<release>.<arch>.
var (
	kernelVersionRE = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}$`)
	// rhckRE: 687.10.1.el9_8.0.1 (Rocky), 687.61.1.el9_8 (Alma),
	// 741.20.1.el9_9 (RHEL), 211.16.1.el10_2.0.1; Oracle's RHCK adds
	// ".0.1" before ".el" (not recorded).
	rhckRE = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*\.el[0-9]+(_[0-9]+)?(\.[0-9]+)*$`)
	// uekRE: 204.92.4.2.el9uek (Oracle 9), 202.76.4.4.el10uek (Oracle 10).
	uekRE = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*\.el[0-9]+uek$`)
	// kernelArches: x86_64 recorded; aarch64, ppc64le and s390x are EL's
	// other arches, whose release has the same form.
	kernelArches = []string{"x86_64", "aarch64", "ppc64le", "s390x"}
)

// errUnmapped: a running kernel release of a form not mapped to a flavour.
var errUnmapped = errors.New("running kernel of a form not mapped to a flavour")

// parseRunning maps s, the running kernel's release, to its flavour, EVR
// and arch. Any other form is refused with errUnmapped and
// detect.ErrUnrecognised.
func parseRunning(s string) (Running, error) {
	bad := func() (Running, error) {
		return Running{}, fmt.Errorf("%q: %w: %w", clip(s), errUnmapped, detect.ErrUnrecognised)
	}
	dot := strings.LastIndexByte(s, '.')
	if dot < 0 || !slices.Contains(kernelArches, s[dot+1:]) {
		return bad()
	}
	v, rel, ok := strings.Cut(s[:dot], "-")
	if !ok || !kernelVersionRE.MatchString(v) {
		return bad()
	}
	run := Running{Release: s, EVR: EVR{Version: v, Release: rel}, Arch: s[dot+1:]}
	switch {
	case uekRE.MatchString(rel):
		run.Flavour = FlavourUEK
	case rhckRE.MatchString(rel):
		run.Flavour = FlavourRHCK
	default:
		return bad()
	}
	return run, nil
}
