package apt

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/abbott/hardn/pkg/cve/deb"
	"github.com/abbott/hardn/pkg/host"
)

// Status is whether Check established the host's list. The zero value is
// Unknown: a Result nobody filled in never reads as checked.
type Status uint8

// The statuses.
const (
	StatusUnknown Status = iota // not established; Result.Reason says why
	StatusChecked               // Groups is the list; see Result.Covered
)

// Reason is why a Result is StatusUnknown.
type Reason uint8

// The reasons.
const (
	ReasonNone         Reason = iota
	ReasonNoData              // no feed
	ReasonInventory           // dpkg's status file not read or not parsed
	ReasonPackageFiles        // apt-cache policy with no argument failed or not parsed
	ReasonLists               // ListsDir not read
	ReasonPolicy              // apt-cache policy for the affected set failed or not parsed
	ReasonShow                // apt-cache show for the candidates failed or not parsed
)

// Why is why one package is Unknown.
type Why uint8

// The whys.
const (
	WhyNone          Why = iota
	WhyVersion           // its installed version, binary or source, is not one deb compares
	WhyData              // a version of the feed's, on a line naming it, is not compared
	WhyName              // its name is not one passed to apt-cache
	WhyNoPolicy          // apt-cache policy printed no block for it
	WhyDisagree          // apt's installed version is not dpkg's, or apt's candidate is below it
	WhyNoCandidate       // apt names no candidate
	WhyNoShow            // apt-cache show printed no paragraph, or disagreeing ones, for its candidate
	WhyCandidate         // its candidate's version, binary or source, is not compared
	WhySourceChanged     // its candidate is built from another source package than the installed version
	// WhyNotInFeed: its candidate is above the installed version and
	// above every fixed version the feed names for the suite (Entry.Other)
	// and still vulnerable by the test: a later build the feed does not
	// name, whose fix is not known either way.
	WhyNotInFeed
	// WhyKey: a feed line with "F" names its source or its name with a
	// blank key flag (KeyBlank), which is not read as either.
	WhyKey
	// WhySignedSource: a binary of a linux-signed-* source other than a
	// kernel image, with "F" lines keyed by source "linux": its source
	// version is the signed package's ("6.12.121+1"), not linux's, and is
	// not compared with linux's.
	WhySignedSource
)

// Unknown is one package whose CVEs are not established. Version is the
// version concerned: the one not compared for WhyVersion, WhyData and
// WhyCandidate, the candidate for WhyNoShow, WhyDisagree,
// WhySourceChanged and WhyNotInFeed.
type Unknown struct {
	// Package is the name as AptName gives it; Source its source package.
	Package, Source, Version string
	Why                      Why
}

// NotFromVendor is one affected package whose installed version or
// candidate is not the vendor's (Vendor.CheckOrigin): its CVEs are not
// checked against the vendor's data, none is listed.
type NotFromVendor struct {
	Package, Source      string
	Installed, Candidate string
	Origin               OriginCheck
}

// Incomplete is one package on disk and not fully installed: a State
// other than deb.Installed, or ReinstReq. Its CVEs are checked as any
// other's, and it keeps Result.Covered false.
type Incomplete struct {
	Package, Version string
	State            deb.State
	ReinstReq        bool
}

// Advisory is one vulnerability of a Group.
type Advisory struct {
	ID      string
	Kind    Kind
	Urgency Urgency
	Remote  Remote
}

// Binary is one installed package of a Group's source with an update that
// fixes at least one of the Group's vulnerabilities.
type Binary struct {
	// Name is the name as AptName gives it.
	Name string
	// Installed and Candidate are the binary versions; InstalledSource and
	// CandidateSource the source versions the rule compared. Candidate is
	// the version shown.
	Installed, Candidate             string
	InstalledSource, CandidateSource string
	// Held is set where dpkg holds the package.
	Held bool
	// Phased is set where the candidate's rollout is phased (Ubuntu), and
	// PhasedPercent is its share.
	Phased        bool
	PhasedPercent int
	// State is the package's dpkg state; deb.Installed but for an
	// Incomplete one.
	State deb.State
}

// Group is one source package with vulnerabilities an available update
// fixes: its installed binaries that the update fixes, and the
// vulnerabilities, CVEs apart from the ids of other kinds, each sorted by
// ID.
type Group struct {
	Source   string
	Binaries []Binary
	CVEs     []Advisory
	// Other holds the ids of other kinds (TEMP-, DSA-, DLA-): kept apart,
	// never counted as CVEs.
	Other []Advisory
	// Held is set where any of Binaries is held; Phased where any
	// candidate is phased.
	Held, Phased bool
}

// KernelPackage is one kernel image on disk (ClassOf: KernelImage).
type KernelPackage struct {
	// Package is the name as AptName gives it.
	Package, Version, SourceVersion string
	Class                           KernelClass
	State                           deb.State
}

// KernelGroup is one kernel source's images on disk, left to the kernel
// unit: none is checked here, none listed as fixed.
type KernelGroup struct {
	Source   string
	Packages []KernelPackage
}

// Result is Check's answer.
type Result struct {
	Status Status
	Reason Reason
	// Err is the detail of Reason, for the log.
	Err           error
	Groups        []Group
	Kernels       []KernelGroup
	Unknown       []Unknown
	NotFromVendor []NotFromVendor
	Incomplete    []Incomplete
	Lists         Lists
}

// CVEs is every CVE id Groups lists, once each, sorted.
func (r Result) CVEs() []string {
	seen := map[string]bool{}
	var out []string
	for _, g := range r.Groups {
		for _, a := range g.CVEs {
			if !seen[a.ID] {
				seen[a.ID] = true
				out = append(out, a.ID)
			}
		}
	}
	sort.Strings(out)
	return out
}

// Covered reports whether every package this check is responsible for was
// established, on lists whose age is known: StatusChecked; no package
// Unknown, NotFromVendor or Incomplete; no vendor suite's InRelease
// Missing or Unread; and a time apt last refreshed its lists
// (Lists.Checked). Kernels are not this check's; how old the lists and the
// data may be is the caller's.
func (r Result) Covered() bool {
	return r.Status == StatusChecked && len(r.Unknown) == 0 && len(r.NotFromVendor) == 0 && len(r.Incomplete) == 0 &&
		len(r.Lists.Missing) == 0 && len(r.Lists.Unread) == 0 && !r.Lists.Checked.IsZero()
}

// pending is one package with "F" lines in the feed: its policy is read
// and its origin checked before any version test.
type pending struct {
	pkg     deb.Package
	name    string
	entries []Entry
}

// Check is the CVE check on a Debian host against feed, the debsecan feed
// for its suite (ParseFeed), with v the vendor (Debian; Ubuntu has its own
// rule, pkg/cve/ubuntu). It reads dpkg's status file and ListsDir, runs
// apt-cache policy with no argument, apt-cache policy once for every
// package the feed has a line with "F" for, and apt-cache show for the
// candidates that may fix one. It changes nothing.
//
// The rule (design-cve.md §4): a vulnerability is listed when a package's
// installed version is vulnerable by debsecan's test (Entry.Vulnerable),
// its line has "F", and the candidate's version is not vulnerable; the
// version shown is the candidate. A line keyed by source compares source
// versions, the installed one from dpkg's status and the candidate's from
// apt-cache show, so a binNMU's "+bN" is no fix; a line keyed by binary
// compares binary versions.
//
// Origin comes before version: every package with a line with "F", not
// only those the test reads as vulnerable, must have its installed version
// and candidate from the vendor (Vendor.CheckOrigin), else it is
// NotFromVendor, so a third party's build numbered above every fix never
// reads as fixed. A candidate above the installed version and above every
// fix the feed names, still vulnerable by the test, is Unknown
// (WhyNotInFeed).
//
// Kernels (v.Kernel): images (ClassOf KernelImage) are named in Kernels
// and not checked; header packages and linux-libc-dev are not matched
// (design-cve.md §4); every other binary of a kernel source (bpftool,
// linux-perf, linux-kbuild-*) is checked by the rule, one of a
// linux-signed-* source looked up under "linux".
func Check(ctx context.Context, sys host.System, feed *Feed, v Vendor) Result {
	var r Result
	unknown := func(why Reason, err error) Result {
		r.Status, r.Reason, r.Err = StatusUnknown, why, err
		return r
	}
	if feed == nil {
		return unknown(ReasonNoData, errors.New("apt: no debsecan feed"))
	}
	inv, err := ReadInventory(ctx, sys)
	if err != nil {
		return unknown(ReasonInventory, err)
	}
	files, err := ReadPackageFiles(ctx, sys)
	if err != nil {
		return unknown(ReasonPackageFiles, err)
	}
	if r.Lists, err = ReadLists(ctx, sys, files, v); err != nil {
		return unknown(ReasonLists, err)
	}
	for _, p := range inv.Incomplete {
		r.Incomplete = append(r.Incomplete, Incomplete{Package: inv.AptName(p), Version: p.Version, State: p.State, ReinstReq: p.ReinstReq})
	}

	noted := map[Unknown]bool{}
	note := func(u Unknown) {
		if !noted[u] {
			noted[u] = true
			r.Unknown = append(r.Unknown, u)
		}
	}
	kernels := map[string]*KernelGroup{}
	var pend []pending
	for _, p := range inv.OnDisk {
		name := inv.AptName(p)
		source := p.Source
		if v.Kernel != nil && v.Kernel(p.Source) {
			switch c := ClassOf(p.Name); c {
			case KernelImage:
				g := kernels[p.Source]
				if g == nil {
					g = &KernelGroup{Source: p.Source}
					kernels[p.Source] = g
				}
				g.Packages = append(g.Packages, KernelPackage{Package: name, Version: p.Version, SourceVersion: p.SourceVersion, Class: c, State: p.State})
				continue
			case KernelHeaders:
				continue
			}
			if strings.HasPrefix(p.Source, "linux-signed-") {
				source = "linux"
			}
		}
		entries, blank := fixedEntries(feed, source, p.Name)
		switch {
		case blank:
			note(Unknown{Package: name, Source: p.Source, Why: WhyKey})
			continue
		case len(entries) == 0:
			continue
		case source != p.Source && slices.ContainsFunc(entries, func(e Entry) bool { return e.Keyed == KeySource }):
			note(Unknown{Package: name, Source: p.Source, Version: p.SourceVersion, Why: WhySignedSource})
			continue
		case !aptName.MatchString(name):
			note(Unknown{Package: name, Source: p.Source, Why: WhyName})
			continue
		}
		pend = append(pend, pending{pkg: p, name: name, entries: entries})
	}
	for _, s := range sortedKeys(kernels) {
		r.Kernels = append(r.Kernels, *kernels[s])
	}

	names := make([]string, 0, len(pend))
	for _, a := range pend {
		if !slices.Contains(names, a.name) {
			names = append(names, a.name)
		}
	}
	pols, _, err := ReadPolicy(ctx, sys, names)
	if err != nil {
		return unknown(ReasonPolicy, err)
	}
	var wants []Want
	var fixable []pending
	for _, a := range pend {
		p := a.pkg
		pol, ok := pols[a.name]
		if !ok {
			note(Unknown{Package: a.name, Source: p.Source, Why: WhyNoPolicy})
			continue
		}
		switch {
		case pol.Installed != p.Version:
			note(Unknown{Package: a.name, Source: p.Source, Version: pol.Installed, Why: WhyDisagree})
			continue
		case pol.Candidate == "":
			note(Unknown{Package: a.name, Source: p.Source, Why: WhyNoCandidate})
			continue
		}
		if oc := v.CheckOrigin(files, pol); !oc.Vendor {
			r.NotFromVendor = append(r.NotFromVendor, NotFromVendor{Package: a.name, Source: p.Source, Installed: pol.Installed, Candidate: pol.Candidate, Origin: oc})
			continue
		}
		vs := versions{source: p.SourceVersion, binary: p.Version}
		var vuln []Entry
		for _, e := range a.entries {
			ver, err := vs.of(e)
			if err != nil {
				note(Unknown{Package: a.name, Source: p.Source, Version: vs.raw(e), Why: WhyVersion})
				continue
			}
			is, bad, err := vulnerable(e, ver)
			if err != nil {
				note(Unknown{Package: a.name, Source: p.Source, Version: bad, Why: WhyData})
				continue
			}
			if is {
				vuln = append(vuln, e)
			}
		}
		if len(vuln) == 0 || pol.Candidate == pol.Installed {
			continue // not vulnerable, or no update: the installed version stays as it is
		}
		c, err := deb.Compare(pol.Candidate, pol.Installed)
		switch {
		case err != nil:
			note(Unknown{Package: a.name, Source: p.Source, Version: pol.Candidate, Why: WhyCandidate})
			continue
		case c < 0:
			note(Unknown{Package: a.name, Source: p.Source, Version: pol.Candidate, Why: WhyDisagree})
			continue
		}
		a.entries = vuln
		wants = append(wants, Want{Name: a.name, Version: pol.Candidate})
		fixable = append(fixable, a)
	}
	shows, _, err := ReadShow(ctx, sys, wants)
	if err != nil {
		return unknown(ReasonShow, err)
	}

	groups := map[string]*Group{}
	for i, a := range fixable {
		p, w := a.pkg, wants[i]
		show, ok := shows[w]
		if !ok {
			note(Unknown{Package: a.name, Source: p.Source, Version: w.Version, Why: WhyNoShow})
			continue
		}
		if show.Source != p.Source {
			note(Unknown{Package: a.name, Source: p.Source, Version: w.Version, Why: WhySourceChanged})
			continue
		}
		installed := versions{source: p.SourceVersion, binary: p.Version}
		vs := versions{source: show.SourceVersion, binary: w.Version}
		var fixed []Entry
		for _, e := range a.entries {
			ver, err := vs.of(e)
			if err != nil {
				note(Unknown{Package: a.name, Source: p.Source, Version: vs.raw(e), Why: WhyCandidate})
				continue
			}
			vuln, bad, err := vulnerable(e, ver)
			switch {
			case err != nil:
				note(Unknown{Package: a.name, Source: p.Source, Version: bad, Why: WhyData})
			case !vuln:
				fixed = append(fixed, e)
			case beyondFeed(e, ver, installed):
				note(Unknown{Package: a.name, Source: p.Source, Version: w.Version, Why: WhyNotInFeed})
			}
		}
		if len(fixed) == 0 {
			continue
		}
		g := groups[p.Source]
		if g == nil {
			g = &Group{Source: p.Source}
			groups[p.Source] = g
		}
		cv := pols[a.name].Versions
		b := Binary{
			Name: a.name, Installed: p.Version, Candidate: w.Version,
			InstalledSource: p.SourceVersion, CandidateSource: show.SourceVersion,
			Held: p.Hold, State: p.State,
		}
		for _, pv := range cv {
			if pv.Version == w.Version {
				b.Phased, b.PhasedPercent = pv.Phased, pv.PhasedPercent
			}
		}
		g.Binaries = append(g.Binaries, b)
		g.Held = g.Held || b.Held
		g.Phased = g.Phased || b.Phased
		for _, e := range fixed {
			vu := feed.Vulns[e.Vuln]
			ad := Advisory{ID: vu.ID, Kind: vu.Kind, Urgency: e.Urgency, Remote: e.Remote}
			list := &g.Other
			if vu.Kind == KindCVE {
				list = &g.CVEs
			}
			if !hasAdvisory(*list, ad.ID) {
				*list = append(*list, ad)
			}
		}
	}
	for _, s := range sortedKeys(groups) {
		g := groups[s]
		sort.Slice(g.CVEs, func(i, j int) bool { return g.CVEs[i].ID < g.CVEs[j].ID })
		sort.Slice(g.Other, func(i, j int) bool { return g.Other[i].ID < g.Other[j].ID })
		r.Groups = append(r.Groups, *g)
	}
	r.Status = StatusChecked
	return r
}

// beyondFeed reports whether cand, a candidate's version the entry still
// reads as vulnerable, is above installed's version for the entry's key
// and above every version of the entry's Other: a later build the feed
// does not name. Every version was parsed before it is asked.
func beyondFeed(e Entry, cand deb.Version, installed versions) bool {
	iv, err := installed.of(e)
	if err != nil || deb.CompareVersions(cand, iv) <= 0 {
		return err != nil
	}
	for _, o := range e.Other {
		ov, err := deb.ParseVersion(o)
		if err != nil || deb.CompareVersions(cand, ov) <= 0 {
			return err != nil
		}
	}
	return true
}

// fixedEntries are the feed's entries with "F" that apply to a package of
// source and name: those keyed by source naming source, those keyed by
// binary naming name. blank reports a line with "F" and a blank key
// naming either.
func fixedEntries(feed *Feed, source, name string) (out []Entry, blank bool) {
	for _, e := range feed.Package(source) {
		switch {
		case !e.Fixed:
		case e.Keyed == KeySource:
			out = append(out, e)
		case e.Keyed == KeyBlank:
			blank = true
		}
	}
	for _, e := range feed.Package(name) {
		switch {
		case !e.Fixed:
		case e.Keyed == KeyBinary:
			out = append(out, e)
		case e.Keyed == KeyBlank:
			blank = true
		}
	}
	return out, blank
}

// versions are one version of a package, source and binary, which an
// entry's key chooses between.
type versions struct{ source, binary string }

func (vs versions) raw(e Entry) string {
	if e.Keyed == KeyBinary {
		return vs.binary
	}
	return vs.source
}

func (vs versions) of(e Entry) (deb.Version, error) { return deb.ParseVersion(vs.raw(e)) }

// vulnerable is Entry.Vulnerable, with the feed's version it did not
// compare.
func vulnerable(e Entry, v deb.Version) (bool, string, error) {
	vuln, err := e.Vulnerable(v)
	if err == nil {
		return vuln, "", nil
	}
	for _, s := range append([]string{e.Unstable}, e.Other...) {
		if _, perr := deb.ParseVersion(s); s != "" && perr != nil {
			return false, s, err
		}
	}
	return false, "", fmt.Errorf("apt: %w", err)
}

func hasAdvisory(as []Advisory, id string) bool {
	for _, a := range as {
		if a.ID == id {
			return true
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
