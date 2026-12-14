package apt

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/abbott/hardn/pkg/cve/deb"
	"github.com/abbott/hardn/pkg/cve/ubuntu"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
)

// Kernels on Debian and Ubuntu (design-cve.md §4, "Kernels", unit U8). A
// fixed kernel is a new package the metapackage pulls in
// (linux-image-<abi>-<flavour>), never a candidate of the running one's,
// so the running kernel is compared with two others:
//
//   - the running kernel: /proc/sys/kernel/osrelease, uname -r's release,
//     whose package is linux-image-<release> (Debian's unsigned form
//     linux-image-<release>-unsigned, Ubuntu's linux-image-unsigned-
//     <release>: the names dpkg lists as "un" beside the signed images on
//     deb13-vm, ubuntu26-vm and ubu2204-test-123, c2 kernel-pkgs);
//   - the newest installed image of the running kernel's flavour, above the
//     running one: the kernel the host boots next (FixedAfterReboot). An
//     installed image of the flavour from another kernel source (Ubuntu's
//     linux-hwe-6.8 beside linux) makes the whole result Unknown: the
//     next boot may run it, and its versions are not the running kernel's;
//   - the kernel the installed metapackages of the flavour bring: their
//     candidate's Depends on linux-image-<abi>-<flavour> (apt-cache show,
//     the Depends recorded in the status files: Debian's "(= version)",
//     Ubuntu's bare name), at that image's candidate (NeedsNewKernel).
//
// The version compared is the kernel source's: Debian's feed has entries
// for source "linux" only, and the signed image's source
// linux-signed-<arch> numbers itself "U+R" for linux's "U-R" (deb13-vm:
// image 6.12.121-1 from linux-signed-amd64 6.12.121+1; every image and
// metapackage in its status file fits). Ubuntu's signed image records
// source linux-signed at the binary's own version (5.15.0-208.218 on
// ubu2204-test-123, 7.0.0-48.48 on ubuntu26-vm), which its data's kernel
// "linux" numbers its fixes in. An image whose versions do not fit is
// Unknown, never fixed.
//
// What is not established is Unknown with a typed KernelWhy: the whole
// result (State KernelUnknown) where the running kernel, its flavour or
// the metapackage's kernel is not, and one CVE (Unknown) where its data
// or a version is not compared. None of the recorded hosts had a kernel
// update waiting: NeedsNewKernel is tested on made-up data only.

// KernelState is whether a kernel check established its CVEs. The zero
// value is Unknown: a Kernels nobody filled in never reads as checked.
type KernelState uint8

// The states.
const (
	KernelUnknown KernelState = iota // Kernels.Why says why
	KernelChecked                    // CVEs is every CVE of the kernel source
)

// KernelWhy is why a Kernels is KernelUnknown, or one CVE or tool package
// is Unknown.
type KernelWhy uint8

// The reasons.
const (
	KernelWhyNone KernelWhy = iota
	// KernelWhyNoData: no feed, or no Ubuntu data.
	KernelWhyNoData
	// KernelWhyInventory: the inventory has no native architecture.
	KernelWhyInventory
	// KernelWhyRelease: the running kernel's release was not read, is over
	// maxRelease, or is of a form not mapped to an ABI and a flavour.
	KernelWhyRelease
	// KernelWhyRunning: no fully installed image package of the running
	// release, or two (signed and unsigned).
	KernelWhyRunning
	// KernelWhyVersion: an image's version, source and source version do
	// not fit the vendor's mapping, its version not its release's ABI, or
	// a version deb does not compare.
	KernelWhyVersion
	// KernelWhyOrigin: the running image, an installed image of the
	// flavour, a metapackage's candidate or the image it brings is not
	// the vendor's (Vendor.CheckOrigin, Vendor.VersionOrigin).
	KernelWhyOrigin
	// KernelWhyNoMeta: no installed metapackage brings a kernel of the
	// running flavour: the newest kernel apt would install is not known.
	KernelWhyNoMeta
	// KernelWhyPolicy: apt-cache policy failed, was not parsed, or printed
	// no block for a package asked.
	KernelWhyPolicy
	// KernelWhyDisagree: apt's installed version is not dpkg's.
	KernelWhyDisagree
	// KernelWhyShow: apt-cache show failed, was not parsed, or printed no
	// paragraph, or disagreeing ones, for a version asked.
	KernelWhyShow
	// KernelWhyDepends: a metapackage's candidate depends on no image, on
	// two, on one among alternatives, or with a relation other than "=".
	KernelWhyDepends
	// KernelWhyNoCandidate: a metapackage, or the image it brings, has no
	// candidate, or the image's is not the version the Depends pins.
	KernelWhyNoCandidate
	// KernelWhySource: Ubuntu: the running image's source maps to no
	// kernel of the data; another installed image of the flavour, the
	// metapackage's image or a tool package maps to none, or to another
	// kernel than the running one's; or another installed image's release
	// matches no uname pattern of the running one's kernel. Debian: an
	// image's source is neither "linux" nor "linux-signed-*".
	KernelWhySource
	// KernelWhyFlavour: Ubuntu: the release matches no uname pattern of
	// its kernel, or one of them is not a pattern Go compiles.
	KernelWhyFlavour
	// KernelWhyData: the data's kernel, or one CVE of it, is Unknown
	// (UnknownKernel.Data says why on Ubuntu), or a fixed version is not
	// compared.
	KernelWhyData
	// KernelWhyKey: Debian: a feed line for "linux" with "F" and a blank
	// key flag.
	KernelWhyKey
	// KernelWhyNotInFeed: Debian: the kernel the metapackage brings is
	// above the running one and every fix the feed names for the CVE, and
	// still vulnerable by the test: its fix is not known either way.
	KernelWhyNotInFeed
	// KernelWhyName: a tool package's name is not one passed to apt-cache.
	KernelWhyName
)

// KernelFix is what one CVE of the kernel source needs on this host.
type KernelFix uint8

// The fixes. The zero value is none.
const (
	// KernelNotListed: the running kernel is not affected, or it is and
	// neither an installed kernel nor the metapackage's has the fix
	// (KernelCVE.Affected tells them apart).
	KernelNotListed KernelFix = iota + 1
	// NeedsNewKernel: the running kernel is affected, the kernel the
	// metapackage brings is not: a new kernel package, then a reboot.
	NeedsNewKernel
	// FixedAfterReboot: the running kernel is affected, the newest
	// installed kernel of its flavour, above it, is not.
	FixedAfterReboot
	// UpdateFixes: Ubuntu's tool packages only: the installed tool's
	// source version is below the fix, its candidate's is not.
	UpdateFixes
)

// KernelBuild is one kernel image package.
type KernelBuild struct {
	// Package is the name as AptName gives it; Release the kernel release
	// its name carries ("6.12.121+deb13-cloud-amd64").
	Package, Release string
	// Version is the binary version; Source and SourceVersion dpkg's, or
	// apt-cache show's for an image not installed.
	Version, Source, SourceVersion string
	// Kernel is the kernel source's version, the one compared: Version
	// where the mapping holds.
	Kernel string
}

// KernelCVE is one CVE (or other id, Kind) of the kernel source.
type KernelCVE struct {
	ID string
	// Kind, Urgency and Remote are the Debian feed's; Priority Ubuntu's.
	Kind     Kind
	Urgency  Urgency
	Remote   Remote
	Priority string
	Fix      KernelFix
	// Affected: the running kernel (a tool package's installed version,
	// for Tools) is below the fix.
	Affected bool
	// FixedBy and FixedIn are the package and version that fix it: the
	// metapackage's kernel (NeedsNewKernel), the installed one
	// (FixedAfterReboot), the tool's candidate (UpdateFixes).
	FixedBy, FixedIn string
	// Fixed is Ubuntu's fixed version, the data's note; "" on Debian,
	// whose feed names the fixed versions only as a list.
	Fixed string
}

// UnknownKernel is one CVE or package not established. CVE is set where
// one CVE is the cause; Data is Ubuntu's reason for KernelWhyData.
type UnknownKernel struct {
	Package, CVE, Version string
	Why                   KernelWhy
	Data                  ubuntu.Why
}

// KernelTool is one of Ubuntu's kernel tool packages (ubuntu.KernelTool:
// bpftool, linux-perf, linux-tools-*), checked against its kernel source's
// CVEs by its source version: bpftool's binary version "7.7.0+7.0.0-48.48"
// is not the kernel's, its source "linux (7.0.0-48.48)" is.
type KernelTool struct {
	// Package is the name as AptName gives it; Source its data kernel.
	Package, Source            string
	Installed, InstalledSource string
	Candidate, CandidateSource string
	// CVEs are the ones whose fix is above InstalledSource, each
	// UpdateFixes or KernelNotListed; the others are left out.
	CVEs []KernelCVE
}

// Kernels is DebianKernels' or UbuntuKernels' answer.
type Kernels struct {
	State KernelState
	Why   KernelWhy
	// Err is the detail of Why, for the log, joined on Ubuntu with a
	// failed read of the tool packages (UbuntuKernels), which Why does not
	// carry: those packages are in Unknown.
	Err error
	// Release is the running kernel's, ABI and Flavour its parts
	// ("6.12.121+deb13", "cloud-amd64").
	Release, ABI, Flavour string
	// Source is the kernel source whose CVEs are read: "linux" on Debian,
	// the data's kernel on Ubuntu.
	Source  string
	Running KernelBuild
	// Next is the newest installed image of the flavour above Running,
	// the one the host boots next; zero for none.
	Next KernelBuild
	// Meta are the installed metapackages of the flavour; Candidate the
	// newest kernel they bring, which may be installed already.
	Meta      []string
	Candidate KernelBuild
	// CVEs are every CVE of Source with a fix, each with its KernelFix,
	// sorted by ID.
	CVEs    []KernelCVE
	Tools   []KernelTool
	Unknown []UnknownKernel
}

// Covered reports whether the kernel's CVEs were established: Checked,
// and nothing Unknown.
func (k Kernels) Covered() bool { return k.State == KernelChecked && len(k.Unknown) == 0 }

// maxRelease bounds the running kernel's release the reader takes.
const maxRelease = 256

// readRelease reads the running kernel's release.
func readRelease(ctx context.Context, sys host.System) (string, error) {
	data, err := sys.ReadFile(ctx, detect.KernelRelease)
	if err != nil {
		return "", fmt.Errorf("apt: kernel: %w", err)
	}
	if len(data) > maxRelease {
		return "", fmt.Errorf("apt: kernel: %s: %d bytes, over %d", detect.KernelRelease, len(data), maxRelease)
	}
	return strings.TrimSuffix(string(data), "\n"), nil
}

// kernelRules are what a vendor's kernels look like.
type kernelRules struct {
	vendor Vendor
	// release splits a release into its ABI and flavour.
	release *regexp.Regexp
	// fits reports whether version is the ABI's.
	fits func(abi, version string) bool
	// images are the image package names of a release, signed first.
	images func(release string) []string
	// imageRelease is the release an image package name carries.
	imageRelease func(name string) (string, bool)
	// meta reports whether p is a metapackage that depends on an image.
	meta func(p deb.Package) bool
	// kernel is the kernel source's version of an image package.
	kernel func(source, version, sourceVersion string) (string, KernelWhy)
	// source is the kernel source whose CVEs apply to an image of source
	// and release; Why is set where none is established.
	source func(source, release string) (string, KernelWhy, error)
}

// Debian's kernel releases, as deb13-vm's: "6.12.116+deb13-cloud-amd64",
// "6.12.115+deb13.1-cloud-amd64" (c2 kernel-pkgs). Debian 12's form
// ("6.1.0-18-amd64") was not recorded and is not mapped: Unknown.
var debianRelease = regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+\+deb[0-9]+(?:\.[0-9]+)?)-([a-z0-9]+(?:-[a-z0-9]+)*)$`)

// Ubuntu's: "7.0.0-48-generic", "5.15.0-203-generic".
var ubuntuRelease = regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+-[0-9]+)-([a-z0-9]+(?:-[a-z0-9]+)*)$`)

// metaName is an unversioned image name: "linux-image-" and a letter.
func metaName(name string) bool {
	rest, ok := strings.CutPrefix(name, "linux-image-")
	return ok && rest != "" && rest[0] >= 'a' && rest[0] <= 'z'
}

var debianRules = kernelRules{
	vendor:  Debian,
	release: debianRelease,
	fits: func(abi, version string) bool {
		up, _, _ := strings.Cut(abi, "+")
		i := strings.LastIndexByte(version, '-')
		return i > 0 && version[:i] == up
	},
	images: func(r string) []string { return []string{"linux-image-" + r, "linux-image-" + r + "-unsigned"} },
	imageRelease: func(name string) (string, bool) {
		r, ok := strings.CutPrefix(name, "linux-image-")
		r = strings.TrimSuffix(r, "-unsigned")
		return r, ok && debianRelease.MatchString(r)
	},
	meta: func(p deb.Package) bool {
		return metaName(p.Name) && !strings.HasSuffix(p.Name, "-dbg") && DebianKernel(p.Source)
	},
	kernel: debianKernelVersion,
	source: func(string, string) (string, KernelWhy, error) { return "linux", KernelWhyNone, nil },
}

// debianKernelVersion is linux's version of an image: its own, built from
// "linux" at that version, or from linux-signed-<arch> at "U+R" for a
// binary "U-R".
func debianKernelVersion(source, version, sourceVersion string) (string, KernelWhy) {
	switch {
	case source == "linux":
		if sourceVersion == version {
			return version, KernelWhyNone
		}
	case strings.HasPrefix(source, "linux-signed-"):
		if i := strings.LastIndexByte(version, '-'); i > 0 && sourceVersion == version[:i]+"+"+version[i+1:] {
			return version, KernelWhyNone
		}
	default:
		return "", KernelWhySource
	}
	return "", KernelWhyVersion
}

func ubuntuRules(d *ubuntu.Data) kernelRules {
	return kernelRules{
		vendor:  Ubuntu,
		release: ubuntuRelease,
		fits:    func(abi, version string) bool { return strings.HasPrefix(version, abi+".") },
		images:  func(r string) []string { return []string{"linux-image-" + r, "linux-image-unsigned-" + r} },
		imageRelease: func(name string) (string, bool) {
			r, ok := strings.CutPrefix(name, "linux-image-unsigned-")
			if !ok {
				r, ok = strings.CutPrefix(name, "linux-image-")
			}
			return r, ok && ubuntuRelease.MatchString(r)
		},
		meta: func(p deb.Package) bool {
			return metaName(p.Name) && !strings.HasPrefix(p.Name, "linux-image-unsigned-") &&
				(p.Source == "linux-meta" || strings.HasPrefix(p.Source, "linux-meta-"))
		},
		kernel: func(source, version, sourceVersion string) (string, KernelWhy) {
			if _, ok := d.KernelSource(source); !ok {
				return "", KernelWhySource
			}
			if sourceVersion != version {
				return "", KernelWhyVersion
			}
			return version, KernelWhyNone
		},
		source: func(source, release string) (string, KernelWhy, error) {
			name, ok := d.KernelSource(source)
			if !ok {
				return "", KernelWhySource, fmt.Errorf("apt: kernel: source %q is no kernel of the data", source)
			}
			if err := matchKernel(d, name, release); err != nil {
				return "", KernelWhyFlavour, err
			}
			return name, KernelWhyNone, nil
		},
	}
}

// vendorVersion reports whether version of pol's package is the vendor's:
// the installed one by CheckOrigin, any other offered by the vendor's
// indexes alone.
func vendorVersion(v Vendor, files deb.PackageFiles, pol deb.Policy, version string) bool {
	if version != "" && version == pol.Installed {
		return v.CheckOrigin(files, pol).Vendor
	}
	o, _ := v.VersionOrigin(files, pol, version)
	return o == OriginVendor
}

// fail ends k as Unknown, with no CVEs.
func (k *Kernels) fail(why KernelWhy, err error) Kernels {
	k.State, k.Why, k.Err = KernelUnknown, why, err
	k.CVEs = nil
	return *k
}

// readKernel establishes the running kernel, the next one and the
// metapackages' candidate; Why is set where one is not.
func readKernel(ctx context.Context, sys host.System, inv Inventory, files deb.PackageFiles, ru kernelRules) Kernels {
	var k Kernels
	if inv.Native == "" {
		return k.fail(KernelWhyInventory, errors.New("apt: kernel: no native architecture"))
	}
	rel, err := readRelease(ctx, sys)
	if err != nil {
		return k.fail(KernelWhyRelease, err)
	}
	k.Release = rel
	m := ru.release.FindStringSubmatch(rel)
	if m == nil {
		return k.fail(KernelWhyRelease, fmt.Errorf("apt: kernel: release %q not mapped", rel))
	}
	k.ABI, k.Flavour = m[1], m[2]

	build := func(p deb.Package, rel string) (KernelBuild, KernelWhy) {
		b := KernelBuild{Package: inv.AptName(p), Release: rel, Version: p.Version, Source: p.Source, SourceVersion: p.SourceVersion}
		abi := ru.release.FindStringSubmatch(rel)[1]
		kv, why := ru.kernel(p.Source, p.Version, p.SourceVersion)
		if why == KernelWhyNone && !ru.fits(abi, p.Version) {
			why = KernelWhyVersion
		}
		if why == KernelWhyNone {
			b.Kernel = kv
		}
		return b, why
	}
	full := func(p deb.Package) bool { return p.State == deb.Installed && !p.ReinstReq }

	var running []deb.Package
	var others []deb.Package
	var metas []deb.Package
	for _, p := range inv.OnDisk {
		switch {
		case slices.Contains(ru.images(rel), p.Name):
			running = append(running, p)
		case ru.meta(p) && full(p):
			metas = append(metas, p)
		default:
			if r, ok := ru.imageRelease(p.Name); ok && full(p) && ru.release.FindStringSubmatch(r)[2] == k.Flavour {
				others = append(others, p)
			}
		}
	}
	if len(running) != 1 || !full(running[0]) {
		return k.fail(KernelWhyRunning, fmt.Errorf("apt: kernel: %d image packages of %q", len(running), rel))
	}
	var why KernelWhy
	if k.Running, why = build(running[0], rel); why != KernelWhyNone {
		return k.fail(why, fmt.Errorf("apt: kernel: %s %s from %s %s", running[0].Name, running[0].Version, running[0].Source, running[0].SourceVersion))
	}
	if k.Source, why, err = ru.source(k.Running.Source, rel); err != nil {
		return k.fail(why, err)
	}
	// Every other installed image of the flavour must be of the running
	// kernel's line: an image of another kernel (Ubuntu's linux-hwe-6.8
	// beside linux) may be the one the next boot runs, and its versions
	// are not linux's, so the next kernel is not known.
	for _, p := range others {
		r, _ := ru.imageRelease(p.Name)
		src, _, serr := ru.source(p.Source, r)
		if serr == nil && src != k.Source {
			serr = fmt.Errorf("apt: kernel: %s is %s's", p.Name, src)
		}
		if serr != nil {
			return k.fail(KernelWhySource, fmt.Errorf("apt: kernel: %s from %s, not of %s, the running kernel: the next boot's kernel is not known: %w", p.Name, p.Source, k.Source, serr))
		}
	}
	if len(metas) == 0 {
		return k.fail(KernelWhyNoMeta, errors.New("apt: kernel: no metapackage installed"))
	}

	names := []string{k.Running.Package}
	for _, p := range append(slices.Clone(others), metas...) {
		if n := inv.AptName(p); !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	pols, missing, err := ReadPolicy(ctx, sys, names)
	if err == nil && len(missing) > 0 {
		err = fmt.Errorf("apt: kernel: apt-cache policy printed no block for %q", missing)
	}
	if err != nil {
		return k.fail(KernelWhyPolicy, err)
	}
	installedOK := func(p deb.Package) (KernelWhy, error) {
		pol := pols[inv.AptName(p)]
		switch {
		case pol.Installed != p.Version:
			return KernelWhyDisagree, fmt.Errorf("apt: kernel: %s: apt has %q installed, dpkg %q", p.Name, pol.Installed, p.Version)
		case !vendorVersion(ru.vendor, files, pol, p.Version):
			return KernelWhyOrigin, fmt.Errorf("apt: kernel: %s %s is not the vendor's", p.Name, p.Version)
		}
		return KernelWhyNone, nil
	}
	if why, err := installedOK(running[0]); err != nil {
		return k.fail(why, err)
	}

	// The next kernel: the newest installed image of the flavour above the
	// running one.
	for _, p := range others {
		r, _ := ru.imageRelease(p.Name)
		b, why := build(p, r)
		if why != KernelWhyNone {
			return k.fail(why, fmt.Errorf("apt: kernel: %s %s from %s %s", p.Name, p.Version, p.Source, p.SourceVersion))
		}
		if why, err := installedOK(p); err != nil {
			return k.fail(why, err)
		}
		above, err := deb.Compare(b.Kernel, k.Running.Kernel)
		if err != nil {
			return k.fail(KernelWhyVersion, fmt.Errorf("apt: kernel: %w", err))
		}
		if above <= 0 {
			continue
		}
		if k.Next.Package != "" {
			if c, err := deb.Compare(b.Kernel, k.Next.Kernel); err != nil {
				return k.fail(KernelWhyVersion, fmt.Errorf("apt: kernel: %w", err))
			} else if c <= 0 {
				continue
			}
		}
		k.Next = b
	}

	// The metapackages' candidates and the images their Depends name.
	var wants []Want
	for _, p := range metas {
		pol := pols[inv.AptName(p)]
		switch {
		case pol.Installed != p.Version:
			return k.fail(KernelWhyDisagree, fmt.Errorf("apt: kernel: %s: apt has %q installed, dpkg %q", p.Name, pol.Installed, p.Version))
		case pol.Candidate == "":
			return k.fail(KernelWhyNoCandidate, fmt.Errorf("apt: kernel: %s has no candidate", p.Name))
		case !vendorVersion(ru.vendor, files, pol, pol.Candidate):
			return k.fail(KernelWhyOrigin, fmt.Errorf("apt: kernel: %s %s is not the vendor's", p.Name, pol.Candidate))
		}
		wants = append(wants, Want{Name: inv.AptName(p), Version: pol.Candidate})
	}
	deps, missingShow, err := readDepends(ctx, sys, wants)
	if err == nil && len(missingShow) > 0 {
		err = fmt.Errorf("apt: kernel: apt-cache show printed no paragraph for %v", missingShow)
	}
	if err != nil {
		return k.fail(KernelWhyShow, err)
	}
	type brought struct{ name, pin string }
	var images []brought
	for _, w := range wants {
		name, pin, err := imageDepends(deps[w], ru)
		if err != nil {
			return k.fail(KernelWhyDepends, fmt.Errorf("apt: kernel: %s=%s: %w", w.Name, w.Version, err))
		}
		r, _ := ru.imageRelease(name)
		if ru.release.FindStringSubmatch(r)[2] != k.Flavour {
			continue // another flavour's metapackage
		}
		k.Meta = append(k.Meta, w.Name)
		if !slices.Contains(images, brought{name, pin}) {
			images = append(images, brought{name, pin})
		}
	}
	if len(images) == 0 {
		return k.fail(KernelWhyNoMeta, fmt.Errorf("apt: kernel: no metapackage of flavour %q", k.Flavour))
	}

	// The images' candidates, their origin and their source versions.
	var ask []string
	for _, b := range images {
		if _, ok := pols[b.name]; !ok && !slices.Contains(ask, b.name) {
			ask = append(ask, b.name)
		}
	}
	more, missing, err := ReadPolicy(ctx, sys, ask)
	if err == nil && len(missing) > 0 {
		err = fmt.Errorf("apt: kernel: apt-cache policy printed no block for %q", missing)
	}
	if err != nil {
		return k.fail(KernelWhyPolicy, err)
	}
	for n, p := range more {
		pols[n] = p
	}
	onDisk := map[string]deb.Package{}
	for _, p := range inv.OnDisk {
		onDisk[inv.AptName(p)] = p
	}
	var cands []KernelBuild
	var showWants []Want
	for _, b := range images {
		pol := pols[b.name]
		switch {
		case pol.Candidate == "" || b.pin != "" && pol.Candidate != b.pin:
			return k.fail(KernelWhyNoCandidate, fmt.Errorf("apt: kernel: %s: candidate %q, depended on at %q", b.name, pol.Candidate, b.pin))
		case !vendorVersion(ru.vendor, files, pol, pol.Candidate):
			return k.fail(KernelWhyOrigin, fmt.Errorf("apt: kernel: %s %s is not the vendor's", b.name, pol.Candidate))
		}
		r, _ := ru.imageRelease(b.name)
		c := KernelBuild{Package: b.name, Release: r, Version: pol.Candidate}
		if p, ok := onDisk[b.name]; ok && p.Version == pol.Candidate {
			c.Source, c.SourceVersion = p.Source, p.SourceVersion
		} else {
			showWants = append(showWants, Want{Name: b.name, Version: pol.Candidate})
		}
		cands = append(cands, c)
	}
	shows, missingShow, err := ReadShow(ctx, sys, showWants)
	if err == nil && len(missingShow) > 0 {
		err = fmt.Errorf("apt: kernel: apt-cache show printed no paragraph for %v", missingShow)
	}
	if err != nil {
		return k.fail(KernelWhyShow, err)
	}
	for i, c := range cands {
		if c.Source == "" {
			s := shows[Want{Name: c.Package, Version: c.Version}]
			c.Source, c.SourceVersion = s.Source, s.SourceVersion
		}
		var why KernelWhy
		c.Kernel, why = ru.kernel(c.Source, c.Version, c.SourceVersion)
		if why == KernelWhyNone && !ru.fits(ru.release.FindStringSubmatch(c.Release)[1], c.Version) {
			why = KernelWhyVersion
		}
		if why != KernelWhyNone {
			return k.fail(why, fmt.Errorf("apt: kernel: %s %s from %s %s", c.Package, c.Version, c.Source, c.SourceVersion))
		}
		if src, why, err := ru.source(c.Source, c.Release); err != nil {
			return k.fail(why, err)
		} else if src != k.Source {
			return k.fail(KernelWhySource, fmt.Errorf("apt: kernel: %s is %s's, the running kernel %s's", c.Package, src, k.Source))
		}
		if i == 0 {
			k.Candidate = c
			continue
		}
		n, err := deb.Compare(c.Kernel, k.Candidate.Kernel)
		if err != nil {
			return k.fail(KernelWhyVersion, fmt.Errorf("apt: kernel: %w", err))
		}
		if n > 0 {
			k.Candidate = c
		}
	}
	return k
}

// readDepends runs "apt-cache show name=version" for wants and returns
// each one's Depends, folded onto one line, "" where it has none. A want
// with no paragraph of its own, or with two whose Depends differ, is in
// missing. The output must be in the form deb.ParseShow reads.
func readDepends(ctx context.Context, sys host.System, wants []Want) (map[Want]string, []Want, error) {
	if len(wants) == 0 {
		return map[Want]string{}, nil, nil
	}
	args := []string{"show"}
	for _, w := range wants {
		if !aptName.MatchString(w.Name) || !aptVersion.MatchString(w.Version) {
			return nil, nil, fmt.Errorf("%w: %q", ErrArg, w.arg())
		}
		args = append(args, w.arg())
	}
	out, err := run(ctx, sys, true, args...)
	if err != nil {
		return nil, nil, err
	}
	if _, err := deb.ParseShow(out); err != nil {
		return nil, nil, fmt.Errorf("apt: %w", err)
	}
	paras := controlFields(out)
	got := map[Want]string{}
	var missing []Want
	for _, w := range wants {
		name, arch, _ := strings.Cut(w.Name, ":")
		found, agree := false, true
		var dep string
		for _, p := range paras {
			if p["package"] != name || p["version"] != w.Version || arch != "" && p["architecture"] != arch {
				continue
			}
			if found && p["depends"] != dep {
				agree = false
			}
			found, dep = true, p["depends"]
		}
		if !found || !agree {
			missing = append(missing, w)
			continue
		}
		got[w] = dep
	}
	return got, missing, nil
}

// controlFields splits output deb.ParseShow has read into paragraphs of
// fields, names lowercased, values trimmed, continuation lines folded on.
func controlFields(out []byte) []map[string]string {
	var paras []map[string]string
	var cur map[string]string
	var last string
	for _, l := range strings.Split(string(out), "\n") {
		switch {
		case l == "":
			cur = nil
		case l[0] == ' ' || l[0] == '\t':
			cur[last] += " " + strings.TrimSpace(l)
		default:
			name, value, _ := strings.Cut(l, ":")
			if cur == nil {
				cur = map[string]string{}
				paras = append(paras, cur)
			}
			last = strings.ToLower(name)
			cur[last] = strings.TrimSpace(value)
		}
	}
	return paras
}

// relation is one Depends item: a name, an optional ":arch", an optional
// "(op version)".
var relation = regexp.MustCompile(`^([a-z0-9][a-z0-9+.-]+)(?::[a-z0-9-]+)?(?:\s*\(\s*(<<|<=|=|>=|>>)\s*([A-Za-z0-9.+~:-]+)\s*\))?$`)

// imageDepends is the one image package depends names, and the version it
// pins ("" for none): Debian's "linux-image-6.12.121+deb13-cloud-amd64
// (= 6.12.121-1)", Ubuntu's "linux-image-5.15.0-208-generic" (the
// metapackages' Depends in the recorded status files). No image, two, one
// among alternatives, or a relation other than "=" is an error.
func imageDepends(depends string, ru kernelRules) (name, pin string, err error) {
	for _, item := range strings.Split(depends, ",") {
		alts := strings.Split(item, "|")
		for _, alt := range alts {
			alt = strings.TrimSpace(alt)
			n := alt
			if i := strings.IndexAny(alt, " (:"); i >= 0 {
				n = alt[:i]
			}
			if _, ok := ru.imageRelease(n); !ok {
				continue
			}
			m := relation.FindStringSubmatch(alt)
			switch {
			case len(alts) > 1:
				return "", "", fmt.Errorf("%q: an image among alternatives", item)
			case m == nil || m[2] != "" && m[2] != "=":
				return "", "", fmt.Errorf("%q: not a relation read here", alt)
			case name != "":
				return "", "", fmt.Errorf("two images, %s and %s", name, n)
			}
			name, pin = n, m[3]
		}
	}
	if name == "" {
		return "", "", fmt.Errorf("no image in %q", depends)
	}
	return name, pin, nil
}

// DebianKernels is the kernel check on a Debian host against feed, the
// debsecan feed for its suite, with inv and files as Check reads them
// (ReadInventory, ReadPackageFiles). It runs apt-cache policy and show,
// quiet and bounded, at most twice each, and changes nothing.
//
// Its CVEs are the feed's lines for source "linux" with "F", by the test
// Check uses (Entry.Vulnerable) on linux's version of each kernel. A line
// for "linux" with "F" and a blank key makes the whole result Unknown. A
// CVE the running kernel has, whose metapackage's kernel is above the
// running one and every fix the feed names and still vulnerable, is
// Unknown (KernelWhyNotInFeed).
func DebianKernels(ctx context.Context, sys host.System, inv Inventory, files deb.PackageFiles, feed *Feed) Kernels {
	if feed == nil {
		var k Kernels
		return k.fail(KernelWhyNoData, errors.New("apt: kernel: no debsecan feed"))
	}
	var entries []Entry
	for _, e := range feed.Package("linux") {
		switch {
		case !e.Fixed:
		case e.Keyed == KeySource:
			entries = append(entries, e)
		case e.Keyed == KeyBlank:
			var k Kernels
			return k.fail(KernelWhyKey, fmt.Errorf("apt: kernel: feed line %d: a blank key", e.Line))
		}
	}
	k := readKernel(ctx, sys, inv, files, debianRules)
	if k.Why != KernelWhyNone {
		return k
	}
	parse := func(s string) (deb.Version, bool) {
		v, err := deb.ParseVersion(s)
		return v, err == nil
	}
	run, ok1 := parse(k.Running.Kernel)
	cand, ok2 := parse(k.Candidate.Kernel)
	next, ok3 := parse(k.Next.Kernel)
	if !ok1 || !ok2 || !ok3 && k.Next.Package != "" {
		return k.fail(KernelWhyVersion, errors.New("apt: kernel: a version deb does not parse"))
	}
	candAbove := deb.CompareVersions(cand, run) > 0
	for _, e := range entries {
		vu := feed.Vulns[e.Vuln]
		c := KernelCVE{ID: vu.ID, Kind: vu.Kind, Urgency: e.Urgency, Remote: e.Remote, Fix: KernelNotListed}
		unknown := func(version string, why KernelWhy) {
			k.Unknown = append(k.Unknown, UnknownKernel{Package: k.Running.Package, CVE: vu.ID, Version: version, Why: why})
		}
		vuln, bad, err := vulnerable(e, run)
		if err != nil {
			unknown(bad, KernelWhyData)
			continue
		}
		c.Affected = vuln
		if vuln && k.Next.Package != "" {
			if nv, _, err := vulnerable(e, next); err == nil && !nv {
				c.Fix, c.FixedBy, c.FixedIn = FixedAfterReboot, k.Next.Package, k.Next.Version
			}
		}
		if vuln && c.Fix == KernelNotListed && candAbove {
			cv, _, _ := vulnerable(e, cand) // the feed's versions parsed above
			switch {
			case !cv:
				c.Fix, c.FixedBy, c.FixedIn = NeedsNewKernel, k.Candidate.Package, k.Candidate.Version
			case beyondFeed(e, cand, versions{source: k.Running.Kernel, binary: k.Running.Kernel}):
				unknown(k.Candidate.Version, KernelWhyNotInFeed)
				continue
			}
		}
		k.CVEs = append(k.CVEs, c)
	}
	sort.SliceStable(k.CVEs, func(i, j int) bool { return k.CVEs[i].ID < k.CVEs[j].ID })
	k.State = KernelChecked
	return k
}

// UbuntuKernels is the kernel check on an Ubuntu host against d, its
// series' data, with inv and files as UbuntuCandidates takes them, and
// kernels ubuntu.Check's Result.Kernels, whose tool packages it checks. It
// runs apt-cache policy and show, quiet and bounded, and changes nothing:
// at most three policy runs and three show runs, two of each for the
// kernels (the metapackages' Depends, then the images they bring where not
// read already), then one of each for the tool packages.
//
// The running kernel's CVEs are those of the data's kernel its image's
// source maps to (Data.KernelSource: linux-signed to linux), one of whose
// uname patterns must match the release whole (matchKernel): a flavour
// the kernel does not list is Unknown. Every other installed image of the
// flavour, and the kernel the metapackage brings, must map to the same
// kernel, their releases match it too. Fixed versions are compared with
// deb.Compare.
//
// Tool packages (ubuntu.KernelTool) take their own source's data kernel,
// compared by source version: affected below the fix, UpdateFixes where
// their candidate's source version reaches it. A tool package whose name
// carries a kernel ABI other than the running kernel's (toolABI:
// linux-tools-7.0.0-43-generic while 7.0.0-48 runs) is left out, as the
// images of kernels not running are: it is never updated past its ABI, so
// it would read as a fix the repositories do not carry. Unversioned tools
// (bpftool, linux-perf, linux-tools-common), a name toolABI does not
// parse, and every tool where the running kernel's ABI is not established
// are compared. Module packages are images (ubuntu.KernelImage), never
// compared but the running one's. A failed read of the tools makes each
// tool package it leaves unread Unknown, with KernelWhyPolicy or
// KernelWhyShow, and the error joined to Err; the running kernel's result
// stands.
func UbuntuKernels(ctx context.Context, sys host.System, inv Inventory, files deb.PackageFiles, d *ubuntu.Data, kernels []ubuntu.KernelPackage) Kernels {
	if d == nil {
		var k Kernels
		return k.fail(KernelWhyNoData, errors.New("apt: kernel: no Ubuntu data"))
	}
	k := ubuntuRunning(ctx, sys, inv, files, d)
	tools, unknown, terr := ubuntuTools(ctx, sys, inv, files, d, runningTools(kernels, k.ABI))
	k.Tools, k.Unknown, k.Err = tools, append(k.Unknown, unknown...), errors.Join(k.Err, terr)
	return k
}

// toolVersioned is a tool package's ABI and flavour after "-tools-":
// "7.0.0-43", "7.0.0-43-generic".
var toolVersioned = regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+-[0-9]+)(?:-[a-z0-9]+(?:-[a-z0-9]+)*)?$`)

// toolABI is the kernel ABI a tool package's name carries: "7.0.0-43" of
// linux-tools-7.0.0-43 and linux-cloud-tools-7.0.0-43-generic, "6.8.0-50"
// of linux-hwe-6.8-tools-6.8.0-50. False for a name with none
// (linux-tools-common, linux-tools-generic, bpftool) or one not of that
// form, strictly.
func toolABI(name string) (string, bool) {
	if !strings.HasPrefix(name, "linux-") {
		return "", false
	}
	i := strings.LastIndex(name, "-tools-")
	if i < 0 {
		return "", false
	}
	m := toolVersioned.FindStringSubmatch(name[i+len("-tools-"):])
	if m == nil {
		return "", false
	}
	return m[1], true
}

// runningTools is kernels less the tool packages of another ABI than abi,
// the running kernel's; kernels whole where abi is "", not established.
func runningTools(kernels []ubuntu.KernelPackage, abi string) []ubuntu.KernelPackage {
	if abi == "" {
		return kernels
	}
	var out []ubuntu.KernelPackage
	for _, kp := range kernels {
		if a, ok := toolABI(kp.Name); kp.Class == ubuntu.KernelTool && ok && a != abi {
			continue
		}
		out = append(out, kp)
	}
	return out
}

// ubuntuRunning is UbuntuKernels' result for the running kernel, the next
// one and the metapackages'.
func ubuntuRunning(ctx context.Context, sys host.System, inv Inventory, files deb.PackageFiles, d *ubuntu.Data) Kernels {
	k := readKernel(ctx, sys, inv, files, ubuntuRules(d))
	if k.Why != KernelWhyNone {
		return k
	}
	name := k.Source
	kern := dataKernel(d, name)
	if kern.Why != ubuntu.WhyNone {
		k.Unknown = append(k.Unknown, UnknownKernel{Package: k.Running.Package, Why: KernelWhyData, Data: kern.Why})
		return k.fail(KernelWhyData, fmt.Errorf("apt: kernel: %s Unknown in the data", name))
	}
	for _, kc := range kern.CVEs {
		c := KernelCVE{ID: kc.ID, Kind: KindCVE, Priority: kc.Priority, Fix: KernelNotListed, Fixed: kc.Fixed}
		unknown := func(version string, data ubuntu.Why) {
			k.Unknown = append(k.Unknown, UnknownKernel{Package: k.Running.Package, CVE: kc.ID, Version: version, Why: KernelWhyData, Data: data})
		}
		if kc.Why != ubuntu.WhyNone {
			unknown("", kc.Why)
			continue
		}
		at := func(b KernelBuild) (bool, bool) {
			n, err := deb.Compare(b.Kernel, kc.Fixed)
			return n >= 0, err == nil
		}
		fixed, ok := at(k.Running)
		if !ok {
			unknown(kc.Fixed, ubuntu.WhyNone)
			continue
		}
		c.Affected = !fixed
		if c.Affected && k.Next.Package != "" {
			if f, ok := at(k.Next); ok && f {
				c.Fix, c.FixedBy, c.FixedIn = FixedAfterReboot, k.Next.Package, k.Next.Version
			}
		}
		if c.Affected && c.Fix == KernelNotListed {
			above, err := deb.Compare(k.Candidate.Kernel, k.Running.Kernel)
			if f, ok := at(k.Candidate); err == nil && ok && above > 0 && f {
				c.Fix, c.FixedBy, c.FixedIn = NeedsNewKernel, k.Candidate.Package, k.Candidate.Version
			}
		}
		k.CVEs = append(k.CVEs, c)
	}
	k.State = KernelChecked
	return k
}

// dataKernel is d's kernel name; KernelSource returned it.
func dataKernel(d *ubuntu.Data, name string) *ubuntu.Kernel {
	for i := range d.Kernels {
		if d.Kernels[i].Name == name {
			return &d.Kernels[i]
		}
	}
	return &ubuntu.Kernel{Name: name, Why: ubuntu.WhyRef}
}

// matchKernel checks that release matches, whole, a uname pattern of the
// data's kernel name: a flavour the kernel lists. Other kernels' patterns
// are not read: linux-riscv's match "-generic" releases too (jammy's and
// resolute's data, 2026-12-11), so the uname alone does not name the
// kernel; dpkg's source of the running image does. A pattern of name's
// that Go does not compile is an error.
func matchKernel(d *ubuntu.Data, name, release string) error {
	for _, pat := range dataKernel(d, name).Running {
		re, err := regexp.Compile(`^(?:` + pat + `)$`)
		if err != nil {
			return fmt.Errorf("apt: kernel: %s's uname pattern %q: %w", name, pat, err)
		}
		if re.MatchString(release) {
			return nil
		}
	}
	return fmt.Errorf("apt: kernel: release %q matches no uname pattern of %s", release, name)
}

// ubuntuTools checks the tool packages of kernels against their data
// kernels: one apt-cache policy for them all, one apt-cache show for the
// candidates of those below a fix. A package not established is in the
// Unknown returned: on a failed read, each one the read leaves unread
// (KernelWhyPolicy, KernelWhyShow), and the error is returned too.
func ubuntuTools(ctx context.Context, sys host.System, inv Inventory, files deb.PackageFiles, d *ubuntu.Data, kernels []ubuntu.KernelPackage) ([]KernelTool, []UnknownKernel, error) {
	type tool struct {
		p    deb.Package
		name string
		kern *ubuntu.Kernel
		pol  deb.Policy
		hit  []ubuntu.KernelCVE
	}
	var unknown []UnknownKernel
	note := func(p deb.Package, version string, why KernelWhy, data ubuntu.Why) {
		unknown = append(unknown, UnknownKernel{Package: inv.AptName(p), Version: version, Why: why, Data: data})
	}
	var ts []*tool
	var names []string
	for _, kp := range kernels {
		if kp.Class != ubuntu.KernelTool {
			continue
		}
		p := kp.Package
		src, ok := d.KernelSource(p.Source)
		switch {
		case !ok:
			note(p, "", KernelWhySource, ubuntu.WhyNone)
			continue
		case !aptName.MatchString(inv.AptName(p)):
			note(p, "", KernelWhyName, ubuntu.WhyNone)
			continue
		}
		kern := dataKernel(d, src)
		if kern.Why != ubuntu.WhyNone {
			note(p, "", KernelWhyData, kern.Why)
			continue
		}
		t := &tool{p: p, name: inv.AptName(p), kern: kern}
		ts = append(ts, t)
		if !slices.Contains(names, t.name) {
			names = append(names, t.name)
		}
	}
	pols, _, err := ReadPolicy(ctx, sys, names)
	if err != nil {
		for _, t := range ts {
			note(t.p, "", KernelWhyPolicy, ubuntu.WhyNone)
		}
		return nil, unknown, err
	}
	var out []KernelTool
	var wants []Want
	var asked []*tool
	for _, t := range ts {
		pol, ok := pols[t.name]
		switch {
		case !ok:
			note(t.p, "", KernelWhyPolicy, ubuntu.WhyNone)
			continue
		case pol.Installed != t.p.Version:
			note(t.p, pol.Installed, KernelWhyDisagree, ubuntu.WhyNone)
			continue
		case !Ubuntu.CheckOrigin(files, pol).Vendor:
			note(t.p, t.p.Version, KernelWhyOrigin, ubuntu.WhyNone)
			continue
		}
		t.pol = pol
		bad := false
		for _, kc := range t.kern.CVEs {
			if kc.Why != ubuntu.WhyNone {
				unknown = append(unknown, UnknownKernel{Package: t.name, CVE: kc.ID, Why: KernelWhyData, Data: kc.Why})
				bad = true
				continue
			}
			n, err := deb.Compare(t.p.SourceVersion, kc.Fixed)
			if err != nil {
				unknown = append(unknown, UnknownKernel{Package: t.name, CVE: kc.ID, Version: t.p.SourceVersion, Why: KernelWhyData})
				bad = true
				continue
			}
			if n < 0 {
				t.hit = append(t.hit, kc)
			}
		}
		if bad {
			continue
		}
		if len(t.hit) > 0 && pol.Candidate != "" && pol.Candidate != pol.Installed {
			wants = append(wants, Want{Name: t.name, Version: pol.Candidate})
			asked = append(asked, t)
		}
		if len(t.hit) == 0 || !slices.Contains(asked, t) {
			candSource := ""
			if pol.Candidate == pol.Installed {
				candSource = t.p.SourceVersion
			}
			out = append(out, toolResult(t.p, t.name, t.kern.Name, pol.Candidate, candSource, t.hit))
		}
	}
	shows, _, err := ReadShow(ctx, sys, wants)
	if err != nil {
		for i, t := range asked {
			note(t.p, wants[i].Version, KernelWhyShow, ubuntu.WhyNone)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Package < out[j].Package })
		return out, unknown, err
	}
	for i, t := range asked {
		s, ok := shows[wants[i]]
		switch {
		case !ok:
			note(t.p, wants[i].Version, KernelWhyShow, ubuntu.WhyNone)
			continue
		case s.Source != t.p.Source:
			note(t.p, wants[i].Version, KernelWhySource, ubuntu.WhyNone)
			continue
		}
		if _, err := deb.Compare(s.SourceVersion, t.p.SourceVersion); err != nil {
			note(t.p, s.SourceVersion, KernelWhyVersion, ubuntu.WhyNone)
			continue
		}
		out = append(out, toolResult(t.p, t.name, t.kern.Name, wants[i].Version, s.SourceVersion, t.hit))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Package < out[j].Package })
	return out, unknown, nil
}

// toolResult is one tool's CVEs: hit, each UpdateFixes where candSource,
// the candidate's source version, reaches its fix.
func toolResult(p deb.Package, name, kernel, cand, candSource string, hit []ubuntu.KernelCVE) KernelTool {
	t := KernelTool{Package: name, Source: kernel, Installed: p.Version, InstalledSource: p.SourceVersion, Candidate: cand, CandidateSource: candSource}
	for _, kc := range hit {
		c := KernelCVE{ID: kc.ID, Kind: KindCVE, Priority: kc.Priority, Fix: KernelNotListed, Affected: true, Fixed: kc.Fixed}
		if candSource != "" {
			if n, err := deb.Compare(candSource, kc.Fixed); err == nil && n >= 0 {
				c.Fix, c.FixedBy, c.FixedIn = UpdateFixes, name, cand
			}
		}
		t.CVEs = append(t.CVEs, c)
	}
	return t
}
