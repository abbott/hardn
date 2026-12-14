// Package apt is the applicable-CVEs check on Debian
// (_internal/docs/engineering/engine/design-cve.md §4, unit U6): the
// debsecan feed's parser, the reads of apt's candidates and origins, the
// package lists' age, and Debian's rule. The pieces Ubuntu reuses are
// exported apart from the rule: ReadInventory, ReadPolicy, ReadShow,
// ReadPackageFiles, Vendor.CheckOrigin and ReadLists, with Ubuntu's
// Vendor, and UbuntuCandidates, which fills pkg/cve/ubuntu's rule's
// candidates.
//
// It only reads: dpkg's status file, /var/lib/apt/lists, and apt-cache
// policy and show, which read apt's cache as it is. It never runs apt
// update and writes nothing. It returns typed values and no wording.
//
// A hidden CVE is the failure it is built against: what it does not read
// is Unknown with a typed reason, a package from another origin is
// NotFromVendor, a package on disk and not fully installed is Incomplete,
// and each of these keeps Result.Covered false. Kernel images are left to
// the kernel unit (U8): they are named in Result.Kernels, never listed as
// fixed here.
package apt

import (
	"slices"
	"strings"

	"github.com/abbott/hardn/pkg/cve/deb"
)

// Vendor is the distribution a host's packages are checked against: the
// origins whose versions its data describes, and its kernel sources.
type Vendor struct {
	// Origins are the Release files' o= values that are the vendor's:
	// {"Debian"}. A version offered by an index of any other origin is not
	// the vendor's.
	Origins []string
	// Kin are origins whose packages are the vendor's own builds that its
	// data does not describe: {"Debian Backports"}. A version from one is
	// not the vendor's; but one offering a package does not stop an
	// installed build that only dpkg's status file offers from counting as
	// the vendor's (CheckOrigin), since that build is the vendor's either
	// way.
	Kin []string
	// Kernel reports whether a source package builds the vendor's kernel,
	// whose images the kernel unit checks; nil where Check is not the
	// vendor's rule (Ubuntu).
	Kernel func(source string) bool
}

// Ubuntu is Ubuntu's vendor, for ReadLists and UbuntuCandidates; its CVE
// rule is pkg/cve/ubuntu's, not Check. Its origin is "Ubuntu": the
// release, -updates, -security and -backports of ubu2204-test-123 and
// ubuntu26-vm all read o=Ubuntu (package files, 2026-12-13). Ubuntu Pro's
// ESM origins, o=UbuntuESM and UbuntuESMApps (update-notifier
// apt_check.py:88-110; no recorded host has them), are kin: Canonical's
// builds, which pkg/cve/ubuntu reads as ESM. Its kernels are
// pkg/cve/ubuntu's (Data.KernelSource), so Kernel is nil.
var Ubuntu = Vendor{Origins: []string{"Ubuntu"}, Kin: []string{"UbuntuESM", "UbuntuESMApps"}}

// Debian is Debian's vendor. Its origins are "Debian" alone: the main
// archive, its point-release updates and the security archive
// (deb13-vm's package files, 2026-12-13). "Debian Backports" is kin, not
// one of them: the debsecan feed for a suite tracks the suite's versions
// and unstable's, not backports', so a package installed or offered as
// its candidate from backports is NotFromVendor, its OriginCheck.Name
// "Debian Backports". Backports enabled and offering a newer version, as
// deb13-vm's cloud image has it for openssh, does not make a superseded
// security build NotFromVendor.
var Debian = Vendor{Origins: []string{"Debian"}, Kin: []string{"Debian Backports"}, Kernel: DebianKernel}

// DebianKernel reports whether source is one of Debian's kernel sources:
// "linux", and the signed images' "linux-signed-<arch>" (deb13-vm:
// linux-image-*-cloud-amd64 and its metapackage come from
// linux-signed-amd64).
func DebianKernel(source string) bool {
	return source == "linux" || strings.HasPrefix(source, "linux-signed-")
}

// vendors reports whether origin is one of v's.
func (v Vendor) vendors(origin string) bool { return slices.Contains(v.Origins, origin) }

// KernelClass is what a kernel source's binary package is.
type KernelClass uint8

// The classes. The zero value is none.
const (
	// KernelImage: linux-image-* (the images, signed and not, and their
	// metapackages) and linux-modules-*: Check names them in
	// Result.Kernels for the kernel unit.
	KernelImage KernelClass = iota + 1
	// KernelHeaders: linux-headers-* and linux-libc-dev, which are not
	// kernels and are not matched (design-cve.md §4): Check skips them.
	KernelHeaders
	// KernelOther: any other binary of a kernel source (bpftool,
	// linux-perf, linux-kbuild-*, hyperv-daemons, usbip, libcpupower*):
	// Check checks them as any other package.
	KernelOther
)

// ClassOf is the class of a kernel source's binary package name.
func ClassOf(name string) KernelClass {
	switch {
	case strings.HasPrefix(name, "linux-headers-"), name == "linux-libc-dev":
		return KernelHeaders
	case strings.HasPrefix(name, "linux-image-"), strings.HasPrefix(name, "linux-modules-"):
		return KernelImage
	}
	return KernelOther
}

// Origin is where one version of a package comes from, by the indexes
// apt-cache policy lists under it.
type Origin uint8

// The origins. The zero value is none.
const (
	// OriginVendor: every index offering the version is of one of the
	// vendor's origins.
	OriginVendor Origin = iota + 1
	// OriginStatusOnly: only dpkg's status file offers it: an installed
	// build no index carries, as one a later build superseded.
	OriginStatusOnly
	// OriginOther: an index of another origin offers it; CheckOrigin's
	// Name is that origin's o= ("" where its Release has none).
	OriginOther
	// OriginUnknown: an index offers it whose release is not known: no
	// package file matches it, or its line is of another form.
	OriginUnknown
	// OriginAbsent: the version is not in the version table.
	OriginAbsent
)

// VersionOrigin is the origin of version in pol's version table, read
// against files (ReadPackageFiles), and, for OriginOther, the o= of the
// first other-origin index. An index of another origin outranks one not
// known, which outranks the vendor's: a version offered by the vendor and
// by another origin is OriginOther.
func (v Vendor) VersionOrigin(files deb.PackageFiles, pol deb.Policy, version string) (Origin, string) {
	for _, pv := range pol.Versions {
		if pv.Version != version {
			continue
		}
		vendor, unknown, status := false, false, false
		for _, s := range pv.Sources {
			switch s.Kind {
			case deb.FromStatus:
				status = true
			case deb.FromIndex:
				rel, ok := files.Release(s)
				switch {
				case !ok:
					unknown = true
				case v.vendors(rel.Origin):
					vendor = true
				default:
					return OriginOther, rel.Origin
				}
			default:
				unknown = true
			}
		}
		switch {
		case unknown:
			return OriginUnknown, ""
		case vendor:
			return OriginVendor, ""
		case status:
			return OriginStatusOnly, ""
		}
		return OriginUnknown, ""
	}
	return OriginAbsent, ""
}

// OriginCheck is CheckOrigin's answer for one package.
type OriginCheck struct {
	// Installed and Candidate are the origins of pol's Installed and
	// Candidate versions.
	Installed, Candidate Origin
	// Name is the o= of the other origin found, where one is OriginOther.
	Name string
	// Vendor reports whether both versions count as the vendor's: each
	// OriginVendor, or the installed one OriginStatusOnly while no version
	// of the package is offered by an origin neither the vendor's nor kin,
	// or by an index not known.
	Vendor bool
}

// CheckOrigin is the origin check of one package (design-cve.md §4): its
// installed version and its candidate must both come from v's origins,
// else the package is not checked against v's data. An installed version
// only dpkg's status file offers, a build a later one superseded, counts
// as the vendor's when no origin but the vendor's and its kin offers the
// package at all: then it can only have come from the vendor
// [unverified: that a superseded security build is in no apt index]. A
// package with no installed or no candidate version is not the vendor's.
func (v Vendor) CheckOrigin(files deb.PackageFiles, pol deb.Policy) OriginCheck {
	var c OriginCheck
	if pol.Installed == "" || pol.Candidate == "" {
		c.Installed, c.Candidate = OriginAbsent, OriginAbsent
		return c
	}
	c.Installed, c.Name = v.VersionOrigin(files, pol, pol.Installed)
	var name string
	c.Candidate, name = v.VersionOrigin(files, pol, pol.Candidate)
	if c.Name == "" {
		c.Name = name
	}
	installedOK := c.Installed == OriginVendor
	if c.Installed == OriginStatusOnly {
		installedOK = true
		for _, pv := range pol.Versions {
			switch o, n := v.VersionOrigin(files, pol, pv.Version); o {
			case OriginOther:
				if slices.Contains(v.Kin, n) {
					continue
				}
				installedOK = false
				if c.Name == "" {
					c.Name = n
				}
			case OriginUnknown:
				installedOK = false
			}
		}
	}
	candidateOK := c.Candidate == OriginVendor ||
		pol.Candidate == pol.Installed && installedOK
	c.Vendor = installedOK && candidateOK
	return c
}
