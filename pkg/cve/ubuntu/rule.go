package ubuntu

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/abbott/hardn/pkg/cve/deb"
)

// Key names one installed package: its binary name and architecture, as
// dpkg's status file has them (deb.Package Name and Arch). A Multi-Arch
// library installed for two architectures is two keys.
type Key struct{ Name, Arch string }

// Origin is whose repository a version comes from. The zero value is not
// known: the rule reads it as Unknown, never as Ubuntu's.
type Origin uint8

const (
	OriginUnknown Origin = iota
	// OriginUbuntu: at least one of the version's sources is an index whose
	// release is o=Ubuntu (the release, -updates, -security, -backports).
	// An installed version no index offers any more (a build superseded in
	// -security) counts as Ubuntu's when no other origin offers the package
	// (design-cve.md §4, "apt, Debian").
	OriginUbuntu
	// OriginESM: only ESM indexes offer it, o=UbuntuESM or UbuntuESMApps
	// (update-notifier apt_check.py:88-110): Ubuntu Pro's.
	OriginESM
	// OriginOther: neither: a third party's, a PPA's, a local one's.
	OriginOther
)

// Candidate is what apt would do with one installed package, as the apt
// reader finds it ("apt-cache policy" and its package files).
type Candidate struct {
	// Version is the candidate, apt's "Candidate:"; "" for "(none)".
	Version string
	// Origin is the candidate's origin; Installed the installed version's.
	Origin, Installed Origin
	// Held is set where apt keeps the package back on a hold: "apt-mark
	// hold" (deb.Package.Hold counts too).
	Held bool
	// Phased is set where the candidate is phased ("(phased N%)"): apt may
	// keep it back on this host until its phase reaches it.
	Phased bool
}

// Binary is one installed package of a group: its installed version and
// its candidate, which is the version shown.
type Binary struct {
	Name, Arch           string
	Installed, Candidate string
	Held, Phased         bool
}

// Listed is one CVE of a group: Fixed is the version that fixes it, the
// highest of its binaries' (they may differ, as cfitsio's).
type Listed struct {
	ID, Priority, Fixed string
}

// Group is one source package: the installed binaries the CVEs apply to,
// and the CVEs, sorted by year then number.
type Group struct {
	Source   string
	Binaries []Binary
	CVEs     []Listed
	// WouldApply is set on Result.NotFromVendor's groups only, whose CVEs
	// are empty: the number of CVEs, each once, whose fix is above an
	// installed version of the group's binaries, that the check would
	// have weighed had the versions been Ubuntu's.
	WouldApply int
}

// KernelClass is what a kernel source's installed package is.
type KernelClass uint8

const (
	// KernelImage: the kernel itself: an image, its modules, or a
	// metapackage that installs them (linux-image-*, linux-modules-*,
	// linux-virtual); every package of a kernel source but its tools.
	KernelImage KernelClass = iota + 1
	// KernelTool: a tool built from the kernel's tree (bpftool,
	// linux-perf, linux-tools-*, linux-cloud-tools-*, linux-<flavour>-
	// tools-*).
	KernelTool
)

var kernelClassNames = [...]string{KernelImage: "image", KernelTool: "tool"}

// String is c's identifier, for logs and tests.
func (c KernelClass) String() string {
	if c != 0 && int(c) < len(kernelClassNames) {
		return kernelClassNames[c]
	}
	return "KernelClass(" + strconv.Itoa(int(c)) + ")"
}

// KernelPackage is one installed package of a kernel source, classed.
type KernelPackage struct {
	deb.Package
	Class KernelClass
}

// kernelTool is the name of a tool package of a kernel source.
var kernelTool = regexp.MustCompile(`^(bpftool|linux-perf|linux-(.+-)?tools(-.+)?)$`)

func kernelClass(name string) KernelClass {
	if kernelTool.MatchString(name) {
		return KernelTool
	}
	return KernelImage
}

// kernelNames are the name prefixes of a kernel's image and module
// packages, whatever their source: linux-image-* (linux-image-unsigned-*
// too), linux-modules-* (linux-modules-extra-*, linux-modules-nvidia-*
// too), linux-restricted-modules*.
var kernelNames = []string{"linux-image-", "linux-modules-", "linux-restricted-modules"}

// kernelSources are the source prefixes of a kernel's signed images and its
// metapackages: linux-signed* and linux-meta* (linux-meta-hwe-22.04).
var kernelSources = []string{"linux-signed", "linux-meta"}

// kernelLike reports whether p is read as a kernel package: its name is an
// image's or a module's (kernelNames), its source a kernel's signed images'
// or metapackages' (kernelSources), or its source one of the data's
// kernels. One the data's kernels do not cover (KernelSource) is Unknown,
// WhyKernel: Ubuntu's data states a kernel's CVEs only through its kernel
// definition, so nothing shows it clean. A source that merely starts with
// "linux-" (linux-atm, linux-base, linux-firmware, linux-main-signed's
// linux-main-modules-*) is an ordinary package source: matched against the
// data as any other, and silent where the data has nothing on it.
func kernelLike(d *Data, p deb.Package) bool {
	if _, ok := d.kernels[p.Source]; ok {
		return true
	}
	for _, prefix := range kernelSources {
		if strings.HasPrefix(p.Source, prefix) {
			return true
		}
	}
	for _, prefix := range kernelNames {
		if strings.HasPrefix(p.Name, prefix) {
			return true
		}
	}
	return false
}

// Unknown is one installed package whose CVEs are not established. CVE is
// set where one CVE is the cause; Version is the version not compared
// (WhyInstalled, WhyCandidate, WhyDisagree); Data is the data's reason for
// WhyData.
type Unknown struct {
	Package, Arch, Source string
	CVE, Version          string
	Why, Data             Why
}

// Result is Check's answer.
type Result struct {
	// Groups is the list: CVEs an update from Ubuntu's own repositories
	// fixes, by source package.
	Groups []Group
	// ProFix are CVEs whose fixing candidate is only an ESM origin's:
	// Ubuntu Pro's, not listed.
	ProFix []Group
	// NotFromVendor are affected packages whose installed version or
	// candidate is not from Ubuntu's origins: not checked, so no CVEs;
	// each group's WouldApply counts them.
	NotFromVendor []Group
	// Kernels are the installed packages of the data's kernel sources
	// (linux, linux-signed, linux-meta and their flavours, KernelSource),
	// each classed: the kernel image and module packages (KernelImage) and
	// the kernel sources' tool packages (KernelTool: bpftool, linux-perf,
	// linux-tools-*), which are not matched against any package source
	// either, because Ubuntu's data states kernel CVEs only through the
	// kernel definitions. Not matched here (a later unit does). Header
	// packages (linux-headers-*) and linux-libc-dev are left out by
	// design (design-cve.md §4, "Kernels"): neither in Kernels nor
	// Unknown.
	Kernels []KernelPackage
	// Unknown are the packages not established.
	Unknown []Unknown
	// NotCarried are the source and CVE pairs where an installed binary
	// is below the fix and its candidate is too: the fix is not in the
	// host's repositories (or not yet in its package lists). Not listed.
	// A pair listed for one binary and not carried for another is here
	// too. Sorted by source, then CVE id, each pair once.
	NotCarried []Carried
}

// Carried names one fix the host's repositories do not carry: the source
// package and the CVE.
type Carried struct{ Source, CVE string }

// CVEs is every CVE id Groups lists, once each, sorted.
func (r Result) CVEs() []string {
	seen := map[string]bool{}
	var out []string
	for _, g := range r.Groups {
		for _, c := range g.CVEs {
			if !seen[c.ID] {
				seen[c.ID] = true
				out = append(out, c.ID)
			}
		}
	}
	sortCVEs(out, func(s string) string { return s })
	return out
}

// hit is one CVE an installed binary is below the fix of.
type hit struct {
	src   *Source
	cve   *CVE
	fixed string // the highest fix naming the binary
}

// matched is one installed package's reading against the data.
type matched struct {
	pkg     deb.Package
	hits    []hit
	unknown []Unknown
	kernel  bool
	skip    bool // a header package of a kernel source
}

// isHeader is a kernel source's header package, never matched
// (design-cve.md §4, "Kernels").
func isHeader(name string) bool {
	return name == "linux-libc-dev" || name == "linux-headers" || len(name) > 14 && name[:14] == "linux-headers-"
}

// match reads one installed package against d.
func match(d *Data, p deb.Package) matched {
	m := matched{pkg: p}
	unknown := func(cve, version string, why, data Why) {
		m.unknown = append(m.unknown, Unknown{Package: p.Name, Arch: p.Arch, Source: p.Source, CVE: cve, Version: version, Why: why, Data: data})
	}
	_, isKernel := d.KernelSource(p.Source)
	if isKernel || kernelLike(d, p) {
		switch {
		case isHeader(p.Name):
			m.skip = true
		case isKernel:
			m.kernel = true
		default:
			unknown("", "", WhyKernel, WhyNone)
		}
		return m
	}
	// The sources whose tests name the binary, and the one dpkg says it is
	// from, whose Unknown CVEs may concern it though no test names it.
	var srcs []int
	srcs = append(srcs, d.byBinary[p.Name]...)
	if i, ok := d.bySource[p.Source]; ok && !contains(srcs, i) {
		srcs = append(srcs, i)
	}
	sort.Ints(srcs)
	for _, i := range srcs {
		s := &d.Sources[i]
		if s.Why != WhyNone {
			unknown("", "", WhyData, s.Why)
		}
		for j := range s.CVEs {
			c := &s.CVEs[j]
			if c.Why != WhyNone {
				unknown(c.ID, "", WhyData, c.Why)
				continue
			}
			fixed := ""
			for _, f := range c.Fixes {
				if !hasString(f.Binaries, p.Name) {
					continue
				}
				// Parsed when read: Compare refuses neither.
				if fixed == "" {
					fixed = f.Version
				} else if n, _ := deb.Compare(f.Version, fixed); n > 0 {
					fixed = f.Version
				}
			}
			if fixed == "" {
				continue
			}
			n, err := deb.Compare(p.Version, fixed)
			if err != nil {
				unknown("", p.Version, WhyInstalled, WhyNone)
				m.hits = nil
				return m
			}
			if n < 0 {
				m.hits = append(m.hits, hit{src: s, cve: c, fixed: fixed})
			}
		}
	}
	return m
}

// Affected is the installed packages (inv, a deb.Status's OnDisk) with at
// least one CVE whose fix is above the installed version, kernels and
// header packages left out, sorted: the set the apt reader asks candidates
// for (design-cve.md §4, "Order of reads").
func Affected(d *Data, inv []deb.Package) []Key {
	seen := map[Key]bool{}
	var out []Key
	for _, p := range inv {
		if m := match(d, p); len(m.hits) > 0 {
			k := Key{p.Name, p.Arch}
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Arch < out[j].Arch
	})
	return out
}

// Check is the rule (design-cve.md §4): a CVE is listed when an installed
// binary's version is below its fixed version and the binary's candidate
// is not, the candidate from Ubuntu's origins. inv is the installed
// packages, a deb.Status's OnDisk; cands the candidates of Affected's
// packages at least. A pure function: it reads no host.
//
//   - A candidate only from ESM origins that reaches the fix: ProFix, not
//     listed.
//   - A candidate below the fix, or none: the fix is not in the host's
//     repositories; named in NotCarried, not listed.
//   - An installed version or a candidate not from Ubuntu's origins:
//     NotFromVendor, no CVEs listed, their number in WouldApply.
//   - Kernel sources: Kernels, classed, not matched; header packages and
//     linux-libc-dev left out. A package read as a kernel's (kernelLike)
//     that no kernel of the data covers: Unknown, WhyKernel.
//   - What is not established (the data's Unknown, a version not compared,
//     a missing candidate or origin): Unknown.
//
// Held and phased packages are listed, with Held and Phased set.
func Check(d *Data, inv []deb.Package, cands map[Key]Candidate) Result {
	var r Result
	groups := map[string]*Group{}
	pro := map[string]*Group{}
	other := map[string]*Group{}
	otherCVEs := map[string]map[string]bool{} // other's CVE ids, by source
	notCarried := map[[2]string]bool{}

	for _, p := range inv {
		m := match(d, p)
		r.Unknown = append(r.Unknown, m.unknown...)
		if m.skip {
			continue
		}
		if m.kernel {
			r.Kernels = append(r.Kernels, KernelPackage{Package: p, Class: kernelClass(p.Name)})
			continue
		}
		if len(m.hits) == 0 {
			continue
		}
		unknown := func(version string, why Why) {
			r.Unknown = append(r.Unknown, Unknown{Package: p.Name, Arch: p.Arch, Source: p.Source, Version: version, Why: why})
		}
		c, ok := cands[Key{p.Name, p.Arch}]
		if !ok {
			unknown("", WhyNoCandidate)
			continue
		}
		b := Binary{Name: p.Name, Arch: p.Arch, Installed: p.Version, Candidate: c.Version, Held: p.Hold || c.Held, Phased: c.Phased}
		notFromVendor := func() {
			addBinary(other, p.Source, b)
			ids := otherCVEs[p.Source]
			if ids == nil {
				ids = map[string]bool{}
				otherCVEs[p.Source] = ids
			}
			for _, h := range m.hits {
				ids[h.cve.ID] = true
			}
		}
		switch c.Installed {
		case OriginUnknown:
			unknown(p.Version, WhyOrigin)
			continue
		case OriginOther:
			notFromVendor()
			continue
		}
		if c.Version == "" {
			for _, h := range m.hits {
				notCarried[[2]string{h.src.Name, h.cve.ID}] = true
			}
			continue
		}
		switch c.Origin {
		case OriginUnknown:
			unknown(c.Version, WhyOrigin)
			continue
		case OriginOther:
			notFromVendor()
			continue
		}
		if n, err := deb.Compare(c.Version, p.Version); err != nil {
			unknown(c.Version, WhyCandidate)
			continue
		} else if n < 0 {
			unknown(c.Version, WhyDisagree)
			continue
		}
		for _, h := range m.hits {
			n, _ := deb.Compare(c.Version, h.fixed) // both parsed above
			switch {
			case n < 0:
				notCarried[[2]string{h.src.Name, h.cve.ID}] = true
			case c.Origin == OriginESM:
				addHit(pro, h, b)
			default:
				addHit(groups, h, b)
			}
		}
	}
	for src, g := range other {
		g.WouldApply = len(otherCVEs[src])
	}
	r.Groups = sortGroups(groups)
	r.ProFix = sortGroups(pro)
	r.NotFromVendor = sortGroups(other)
	for k := range notCarried {
		r.NotCarried = append(r.NotCarried, Carried{Source: k[0], CVE: k[1]})
	}
	sortCVEs(r.NotCarried, func(c Carried) string { return c.CVE })
	sort.SliceStable(r.NotCarried, func(i, j int) bool { return r.NotCarried[i].Source < r.NotCarried[j].Source })
	return r
}

func addBinary(gs map[string]*Group, src string, b Binary) *Group {
	g := gs[src]
	if g == nil {
		g = &Group{Source: src}
		gs[src] = g
	}
	for _, x := range g.Binaries {
		if x.Name == b.Name && x.Arch == b.Arch {
			return g
		}
	}
	g.Binaries = append(g.Binaries, b)
	return g
}

func addHit(gs map[string]*Group, h hit, b Binary) {
	g := addBinary(gs, h.src.Name, b)
	for i := range g.CVEs {
		if g.CVEs[i].ID == h.cve.ID {
			if n, _ := deb.Compare(h.fixed, g.CVEs[i].Fixed); n > 0 {
				g.CVEs[i].Fixed = h.fixed
			}
			return
		}
	}
	g.CVEs = append(g.CVEs, Listed{ID: h.cve.ID, Priority: h.cve.Priority, Fixed: h.fixed})
}

func sortGroups(gs map[string]*Group) []Group {
	var out []Group
	for _, g := range gs {
		sort.Slice(g.Binaries, func(i, j int) bool {
			a, b := g.Binaries[i], g.Binaries[j]
			if a.Name != b.Name {
				return a.Name < b.Name
			}
			return a.Arch < b.Arch
		})
		sortCVEs(g.CVEs, func(l Listed) string { return l.ID })
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	return out
}

func contains(xs []int, x int) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func hasString(xs []string, x string) bool {
	i := sort.SearchStrings(xs, x)
	return i < len(xs) && xs[i] == x
}
