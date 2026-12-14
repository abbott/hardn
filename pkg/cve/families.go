package cve

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/abbott/hardn/pkg/cve/apk"
	"github.com/abbott/hardn/pkg/cve/apt"
	"github.com/abbott/hardn/pkg/cve/deb"
	"github.com/abbott/hardn/pkg/cve/dnf"
	"github.com/abbott/hardn/pkg/cve/ubuntu"
	"github.com/abbott/hardn/pkg/host/alpine"
)

// The mapping of each family's answer into a Result's groups and
// NotChecked entries. Every Unknown, NotFromVendor, ProFix and Incomplete
// value a family package returns becomes a NotChecked entry: a reason
// value this file does not name maps to Other, never to nothing. dnf's
// OtherFlavour is a group (addDnf).

// list accumulates one Result's groups and entries.
type list struct {
	groups map[groupKey]*Group
	order  []groupKey
	notes  []NotChecked
}

// groupKey tells groups apart: one title's kernel fix needing a reboot is
// not its update's.
type groupKey struct {
	title  string
	reboot Reboot
}

// version is one package's installed version and its update.
type version struct{ installed, update string }

// add merges one group's packages, ids and versions into l. compare orders
// versions of the family; one it refuses keeps the version seen first.
func (l *list) add(title string, reboot Reboot, held bool, packages []string, vs []version, ids []string, compare func(a, b string) (int, error)) {
	if l.groups == nil {
		l.groups = map[groupKey]*Group{}
	}
	k := groupKey{title, reboot}
	g := l.groups[k]
	if g == nil {
		g = &Group{Title: title, Reboot: reboot}
		l.groups[k] = g
		l.order = append(l.order, k)
	}
	g.Held = g.Held || held
	g.Packages = append(g.Packages, packages...)
	for _, id := range ids {
		if cveID.MatchString(id) {
			g.CVEs = append(g.CVEs, id)
		} else {
			g.Other = append(g.Other, id)
		}
	}
	for _, v := range vs {
		if v.installed != "" && (g.Installed == "" || less(compare, v.installed, g.Installed)) {
			g.Installed = v.installed
		}
		if v.update != "" && (g.Update == "" || less(compare, g.Update, v.update)) {
			g.Update = v.update
		}
	}
}

// less reports a below b by compare; false where compare refuses either.
func less(compare func(a, b string) (int, error), a, b string) bool {
	if compare == nil {
		return false
	}
	c, err := compare(a, b)
	return err == nil && c < 0
}

// note adds one NotChecked entry.
func (l *list) note(name string, why Reason, cve string) {
	if name == "" {
		name = "unnamed"
	}
	l.notes = append(l.notes, NotChecked{Name: name, Reason: why, CVE: cve})
}

// into fills r's Groups and NotChecked, each sorted and deduplicated, every
// text made printable and bounded (clean), so that Save takes what a
// family returned however odd a name in it, and every entry's name with
// no URL userinfo (noUserinfo): a repository's credentials are not saved.
func (l *list) into(r *Result) {
	for _, k := range l.order {
		g := l.groups[k]
		g.Title, g.Installed, g.Update = cleanField(g.Title), cleanField(g.Installed), cleanField(g.Update)
		g.Packages = sortedSet(cleanAll(g.Packages), strings.Compare)
		g.CVEs = sortedSet(g.CVEs, compareCVE)
		g.Other = sortedSet(cleanAll(g.Other), strings.Compare)
		r.Groups = append(r.Groups, *g)
	}
	slices.SortFunc(r.Groups, func(a, b Group) int {
		return cmp.Or(strings.Compare(a.Title, b.Title), cmp.Compare(rebootOrder[a.Reboot], rebootOrder[b.Reboot]))
	})
	notes := slices.Clone(l.notes)
	for i := range notes {
		notes[i].Name, notes[i].CVE = cleanField(noUserinfo(notes[i].Name)), cleanField(notes[i].CVE)
	}
	slices.SortFunc(notes, func(a, b NotChecked) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(string(a.Reason), string(b.Reason)), compareCVE(a.CVE, b.CVE))
	})
	r.NotChecked = slices.Compact(notes)
}

// cleanField is s printable and at most maxField bytes; "unnamed" for a
// name with nothing left, never "".
func cleanField(s string) string {
	if s == "" {
		return ""
	}
	return cmp.Or(strings.TrimSpace(clean(s, maxField)), "unnamed")
}

func cleanAll(ss []string) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		out = append(out, cmp.Or(cleanField(s), "unnamed"))
	}
	return out
}

// rebootOrder orders one title's groups: the update alone first.
var rebootOrder = map[Reboot]int{RebootNone: 0, RebootAfterUpdate: 1, RebootNeeded: 2}

// sortedSet is s sorted by compare, each value once; nil for none.
func sortedSet(s []string, compare func(a, b string) int) []string {
	if len(s) == 0 {
		return nil
	}
	out := slices.Clone(s)
	slices.SortFunc(out, compare)
	return slices.Compact(out)
}

// cveID is a CVE id.
var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// compareCVE orders CVE ids by year, then number; any other id after them,
// by its text.
func compareCVE(a, b string) int {
	ya, na, oka := cveParts(a)
	yb, nb, okb := cveParts(b)
	switch {
	case oka && okb:
		return cmp.Or(cmp.Compare(ya, yb), cmp.Compare(na, nb))
	case oka:
		return -1
	case okb:
		return 1
	}
	return strings.Compare(a, b)
}

func cveParts(id string) (year, number int, ok bool) {
	if !cveID.MatchString(id) {
		return 0, 0, false
	}
	y, _ := strconv.Atoi(id[4:8])
	n, err := strconv.Atoi(id[9:])
	return y, n, err == nil
}

// debCompare orders Debian and Ubuntu versions.
func debCompare(a, b string) (int, error) { return deb.Compare(a, b) }

// --- apt, Debian ---

// aptWhy maps apt.Check's Unknown reasons.
var aptWhy = map[apt.Why]Reason{
	apt.WhyVersion:       VersionNotRead,
	apt.WhyData:          Other,
	apt.WhyName:          Other,
	apt.WhyNoPolicy:      VersionNotRead,
	apt.WhyDisagree:      Other,
	apt.WhyNoCandidate:   VersionNotRead,
	apt.WhyNoShow:        VersionNotRead,
	apt.WhyCandidate:     VersionNotRead,
	apt.WhySourceChanged: Other,
	apt.WhyNotInFeed:     NotInData,
	apt.WhyKey:           Other,
	apt.WhySignedSource:  VersionNotRead,
}

// reasonOf is m's reason for why, Other where m does not name it.
func reasonOf[K comparable](m map[K]Reason, why K) Reason {
	if r, ok := m[why]; ok {
		return r
	}
	return Other
}

// addApt adds a checked apt.Check result: its groups, and every package
// it did not establish.
func (l *list) addApt(r apt.Result) {
	for _, g := range r.Groups {
		var names []string
		var vs []version
		for _, b := range g.Binaries {
			names = append(names, b.Name)
			vs = append(vs, version{b.Installed, b.Candidate})
		}
		var ids []string
		for _, a := range g.CVEs {
			ids = append(ids, a.ID)
		}
		for _, a := range g.Other {
			ids = append(ids, a.ID)
		}
		l.add(g.Source, RebootNone, g.Held, names, vs, ids, debCompare)
	}
	for _, u := range r.Unknown {
		l.note(u.Package, reasonOf(aptWhy, u.Why), "")
	}
	for _, n := range r.NotFromVendor {
		l.note(n.Package, NotFromVendor, "")
	}
	for _, p := range r.Incomplete {
		l.note(p.Package, Incomplete, "")
	}
	l.addLists(r.Lists)
}

// addLists adds the vendor's suites whose state or expiry is not known.
func (l *list) addLists(ls apt.Lists) {
	for _, name := range ls.Missing {
		l.note(name, Other, "")
	}
	for _, name := range ls.Unread {
		l.note(name, Other, "")
	}
}

// aptKernelWhy maps the kernel unit's reasons, of the whole result and of
// one CVE.
var aptKernelWhy = map[apt.KernelWhy]Reason{
	apt.KernelWhyNoData:      Other,
	apt.KernelWhyInventory:   Other,
	apt.KernelWhyRelease:     KernelNotRecognised,
	apt.KernelWhyRunning:     KernelNotRecognised,
	apt.KernelWhyVersion:     VersionNotRead,
	apt.KernelWhyOrigin:      NotFromVendor,
	apt.KernelWhyNoMeta:      KernelNotRecognised,
	apt.KernelWhyPolicy:      VersionNotRead,
	apt.KernelWhyDisagree:    Other,
	apt.KernelWhyShow:        VersionNotRead,
	apt.KernelWhyDepends:     KernelNotRecognised,
	apt.KernelWhyNoCandidate: VersionNotRead,
	apt.KernelWhySource:      KernelNotRecognised,
	apt.KernelWhyFlavour:     KernelNotRecognised,
	apt.KernelWhyData:        Other,
	apt.KernelWhyKey:         Other,
	apt.KernelWhyNotInFeed:   NotInData,
	apt.KernelWhyName:        Other,
}

// kernelName is what a kernel's NotChecked entry names: the running
// image's package where it is known.
func kernelName(k apt.Kernels) string {
	return cmp.Or(k.Running.Package, "kernel")
}

// addAptKernels adds DebianKernels' or UbuntuKernels' answer: a CVE needing
// a new kernel is a group whose reboot is RebootAfterUpdate, one fixed by
// the installed kernel RebootNeeded; Ubuntu's tool packages an update
// fixes are groups of their own; what is not established, the whole
// kernel or one CVE, is NotChecked.
func (l *list) addAptKernels(k apt.Kernels) {
	for _, u := range k.Unknown {
		l.note(cmp.Or(u.Package, kernelName(k)), reasonOf(aptKernelWhy, u.Why), u.CVE)
	}
	if k.State != apt.KernelChecked {
		l.note(kernelName(k), reasonOf(aptKernelWhy, k.Why), "")
		return
	}
	title := cmp.Or(k.Source, "linux")
	for _, c := range k.CVEs {
		var reboot Reboot
		switch c.Fix {
		case apt.NeedsNewKernel:
			reboot = RebootAfterUpdate
		case apt.FixedAfterReboot:
			reboot = RebootNeeded
		default:
			continue
		}
		l.add(title, reboot, false, []string{k.Running.Package}, []version{{k.Running.Version, c.FixedIn}}, []string{c.ID}, debCompare)
	}
	for _, tool := range k.Tools {
		var ids []string
		for _, c := range tool.CVEs {
			if c.Fix == apt.UpdateFixes {
				ids = append(ids, c.ID)
			}
		}
		if len(ids) > 0 {
			l.add(cmp.Or(tool.Source, title), RebootNone, false, []string{tool.Package}, []version{{tool.Installed, tool.Candidate}}, ids, debCompare)
		}
	}
}

// --- Ubuntu ---

// ubuntuWhy maps ubuntu.Check's Unknown reasons.
var ubuntuWhy = map[ubuntu.Why]Reason{
	ubuntu.WhyData:        Other,
	ubuntu.WhyInstalled:   VersionNotRead,
	ubuntu.WhyNoCandidate: VersionNotRead,
	ubuntu.WhyOrigin:      Other,
	ubuntu.WhyCandidate:   VersionNotRead,
	ubuntu.WhyDisagree:    Other,
	ubuntu.WhyKernel:      KernelNotRecognised,
}

// addUbuntu adds ubuntu.Check's answer: its groups; its ProFix and
// NotFromVendor groups' packages and its Unknown ones as NotChecked; and
// each source package with a fix the host's repositories do not carry
// (NotCarried), once, NotCarried: the host is affected, and no update it
// can install reaches the vendor's fix.
func (l *list) addUbuntu(r ubuntu.Result) {
	for _, g := range r.Groups {
		var names []string
		var vs []version
		held := false
		for _, b := range g.Binaries {
			names = append(names, b.Name)
			vs = append(vs, version{b.Installed, b.Candidate})
			held = held || b.Held
		}
		var ids []string
		for _, c := range g.CVEs {
			ids = append(ids, c.ID)
		}
		l.add(g.Source, RebootNone, held, names, vs, ids, debCompare)
	}
	for _, g := range r.ProFix {
		for _, b := range g.Binaries {
			l.note(b.Name, ProFix, "")
		}
	}
	for _, g := range r.NotFromVendor {
		for _, b := range g.Binaries {
			l.note(b.Name, NotFromVendor, "")
		}
	}
	for _, u := range r.Unknown {
		l.note(u.Package, reasonOf(ubuntuWhy, u.Why), u.CVE)
	}
	for _, c := range r.NotCarried {
		l.note(c.Source, NotCarried, "")
	}
}

// addUbuntuNotCarried adds UbuntuKernels' fixes the host's repositories do
// not carry, as addUbuntu does a package's: a CVE the running kernel, or a
// tool package, is affected by and that neither an installed kernel, the
// metapackages' kernel nor the tool's candidate fixes (KernelNotListed,
// Affected) is its kernel source, once, NotCarried. Debian's kernel answer
// is not read so: its feed's fixes are not the host's repositories'.
func (l *list) addUbuntuNotCarried(k apt.Kernels) {
	if k.State != apt.KernelChecked {
		return
	}
	title := cmp.Or(k.Source, "linux")
	notCarried := func(c apt.KernelCVE) bool { return c.Affected && c.Fix == apt.KernelNotListed }
	if slices.ContainsFunc(k.CVEs, notCarried) {
		l.note(title, NotCarried, "")
	}
	for _, tool := range k.Tools {
		if slices.ContainsFunc(tool.CVEs, notCarried) {
			l.note(cmp.Or(tool.Source, title), NotCarried, "")
		}
	}
}

// addIncomplete adds the packages on disk and not fully installed, which
// ubuntu.Check reads as any other.
func (l *list) addIncomplete(inv apt.Inventory) {
	for _, p := range inv.Incomplete {
		l.note(inv.AptName(p), Incomplete, "")
	}
}

// --- apk ---

// apkWhy maps apk.Check's Unknown reasons.
var apkWhy = map[apk.Why]Reason{
	apk.WhyNoOrigin:  Other,
	apk.WhyInstalled: VersionNotRead,
	apk.WhyFixed:     Other,
	apk.WhyCandidate: VersionNotRead,
	apk.WhyDisagree:  Other,
	apk.WhyName:      Other,
}

// addApk adds a checked apk.Check result: its groups, its Unknown
// packages, the repositories secdb does not cover, and the network
// repositories with no cached index. With the arch unknown and a network
// repository, which repositories have a cached index is not established
// (apk.ReadLists): apk.ArchFile is noted, Other, so the list never reads
// as covering every repository.
func (l *list) addApk(r apk.Result) {
	for _, g := range r.Groups {
		var names []string
		var vs []version
		for _, b := range g.Binaries {
			names = append(names, b.Name)
			vs = append(vs, version{b.Installed, b.Candidate})
		}
		var ids []string
		for _, a := range g.Advisories {
			ids = append(ids, a.ID)
		}
		l.add(g.Origin, RebootNone, false, names, vs, ids, alpine.CompareVersion)
	}
	for _, u := range r.Unknown {
		l.note(u.Package, reasonOf(apkWhy, u.Why), "")
	}
	for _, repo := range r.Other {
		l.note(repo.URL, NotFromVendor, "")
	}
	for _, url := range r.Lists.Missing {
		l.note(url, Other, "")
	}
	if r.Lists.Arch == "" && r.Lists.Network {
		l.note(apk.ArchFile, Other, "")
	}
}

// --- dnf ---

// evrCompare orders rpm EVRs as "[epoch:]version-release".
func evrCompare(a, b string) (int, error) {
	ea, err := dnf.ParseEVR(a)
	if err != nil {
		return 0, err
	}
	eb, err := dnf.ParseEVR(b)
	if err != nil {
		return 0, err
	}
	return dnf.CompareEVR(ea, eb)
}

// evrOf is n's EVR as evrCompare reads it.
func evrOf(n dnf.NEVRA) string { return evrString(n.EVR()) }

// evrString is e as evrCompare reads it: "[epoch:]version-release", the
// epoch left out when it is 0, as dnf prints one.
func evrString(e dnf.EVR) string {
	s := e.Version + "-" + e.Release
	if e.Epoch != 0 {
		s = strconv.Itoa(e.Epoch) + ":" + s
	}
	return s
}

// dnfSource is the source package of the binary package name, as
// dnf.ReadSources read it: its name where rpm lists name with a source in
// rpm's form, the same for every installed instance; name itself where
// rpm does not answer for it, or its instances disagree.
func dnfSource(installed map[string][]dnf.Installed, name string) string {
	src := ""
	for _, p := range installed[name] {
		if p.Source == "" || src != "" && p.Source != src {
			return name
		}
		src = p.Source
	}
	return cmp.Or(src, name)
}

// addDnfAdvisory adds one advisory to the groups of its packages' source
// packages (dnfSource), with reboot: each group the advisory's packages of
// that source, their installed versions (every installed instance: the
// group's Installed is the lowest), the advisory's fixing versions (its
// Update is the highest across the advisories) and the advisory's ids, as
// Read put them with these packages.
func (l *list) addDnfAdvisory(a dnf.Advisory, reboot Reboot, installed map[string][]dnf.Installed) {
	type part struct {
		names []string
		vs    []version
	}
	parts := map[string]*part{}
	var order []string
	for _, p := range a.Packages {
		src := dnfSource(installed, p.Name)
		pt := parts[src]
		if pt == nil {
			pt = &part{}
			parts[src] = pt
			order = append(order, src)
		}
		pt.names = append(pt.names, p.Name)
		pt.vs = append(pt.vs, version{"", evrOf(p)})
		for _, in := range installed[p.Name] {
			pt.vs = append(pt.vs, version{evrString(in.EVR), ""})
		}
	}
	for _, src := range order {
		l.add(src, reboot, false, parts[src].names, parts[src].vs, a.CVEs, evrCompare)
	}
}

// addDnf adds a Listed dnf.Read result and ReadKernels' answer on it, each
// advisory to the groups of its packages' source packages (installed,
// dnf.ReadSources' answer; nil groups each package under its own name): an
// advisory naming a kernel package needs a new kernel, then a reboot,
// unless its kernel is of another flavour than the running one's, which
// the running kernel does not need: an update like any other; one fixed by
// an installed kernel not running needs a reboot; a kernel whose state is
// not established is NotChecked, KernelNotRecognised, whatever
// ReadKernels' reason.
//
// r.Ignored, the CVE ids dnf cites only in advisories it types bugfix or
// enhancement, is neither a group nor NotChecked, by decision: dnf does
// not treat those advisories as security updates, so they are not listed.
func (l *list) addDnf(r dnf.Result, k dnf.Kernels, installed map[string][]dnf.Installed) {
	fixOf := map[string]dnf.KernelFix{}
	for _, ka := range k.Advisories {
		if ka.Fix != dnf.FixedAfterReboot {
			fixOf[ka.ID] = ka.Fix
		}
	}
	for _, a := range r.Advisories {
		reboot := RebootNone
		if a.Kernel && fixOf[a.ID] != dnf.OtherFlavour {
			reboot = RebootAfterUpdate
		}
		l.addDnfAdvisory(a, reboot, installed)
	}
	for _, ka := range k.Advisories {
		if ka.Fix == dnf.FixedAfterReboot {
			l.addDnfAdvisory(ka.Advisory, RebootNeeded, installed)
		}
	}
	if k.State != dnf.KernelChecked {
		l.note("kernel", KernelNotRecognised, "")
	}
}
