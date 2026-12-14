// Package ubuntu is the CVE check's data and rule for Ubuntu
// (_internal/docs/engineering/engine/design-cve.md §4, unit U7): Canonical's
// pkg OVAL file for the host's series, parsed into fixed versions per source
// package, and the rule that joins it with the installed packages (pkg/cve/deb)
// and the candidates apt would install, which another reader supplies.
//
// Everything is strict and bounded. What the parser or the rule does not know
// is Unknown with a typed Why, never "not affected" and never dropped: a CVE
// the check hides is the failure it is built against.
//
// The file, as served on 2026-12-11 for resolute (26.04) and jammy (22.04):
// one <definition class="vulnerability"> per source package, its title the
// source's name, its <cve> elements each CVE with Ubuntu's priority, and its
// criteria one of two forms. A package's: one criterion per CVE and group of
// binaries, "(CVE-…) <source> package in <series> was vulnerable but has been
// fixed (note: '<source version>').", whose test names the binaries (a
// constant variable) and the version below which a binary is affected (a
// dpkginfo state, "less than", debian_evr_string). A kernel's: pairs of
// "Is kernel '<source>' running?" (a uname test) and "'<source>' kernel in
// <series> was vulnerable but has been fixed (note: '<version>').", whose
// variable test compares the running kernel's ABI; each <cve>'s test_ref names
// the pair's second test. Neither file holds any other criterion form: no
// "not fixed", "needs triage" or "ignored" (those are in Canonical's other
// OVAL files); a form not known here makes its CVE, or its whole source,
// Unknown.
package ubuntu

import (
	"bytes"
	"compress/bzip2"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/abbott/hardn/pkg/cve/fetch"
)

// Why is why a source, a CVE or an installed package is Unknown. The zero
// value is none.
type Why uint8

// The reasons. The first group is the parser's, on a Source, a CVE, a Kernel
// or a KernelCVE; the second the rule's, on an Unknown.
const (
	WhyNone Why = iota
	// WhyShape: the definition's criteria are not one of the two forms.
	WhyShape
	// WhyForm: a criterion's comment is not a form known here, or names
	// another source or series than its definition.
	WhyForm
	// WhyID: a <cve> is not a CVE id, so the source's list is not known.
	WhyID
	// WhyNoCriterion: a <cve> with no criterion, or a kernel <cve> whose
	// test is in no pair.
	WhyNoCriterion
	// WhyRef: a criterion's test, or the test's object, state or variable,
	// is not in the file.
	WhyRef
	// WhyTest: a test, object, state or variable of a form not known here.
	WhyTest
	// WhyFixed: a fixed version deb.ParseVersion refuses.
	WhyFixed

	// WhyData: the package's source, or one of its CVEs, is Unknown in the
	// data (Unknown.Data says why).
	WhyData
	// WhyInstalled: the installed version is not one deb.Compare compares.
	WhyInstalled
	// WhyNoCandidate: no candidate was given for an affected package.
	WhyNoCandidate
	// WhyOrigin: the installed version's or the candidate's origin is not
	// known.
	WhyOrigin
	// WhyCandidate: the candidate is not one deb.Compare compares.
	WhyCandidate
	// WhyDisagree: the candidate is below the installed version.
	WhyDisagree
	// WhyKernel: a package read as a kernel's (kernelLike: an image's or a
	// module's name, or a source linux-signed* or linux-meta*) that maps
	// to no kernel of the data
	// (KernelSource). Ubuntu's data states a kernel's CVEs only through its
	// kernel definition, so such a package has no evidence either way.
	WhyKernel
)

var whyNames = [...]string{
	WhyNone: "none", WhyShape: "shape", WhyForm: "form", WhyID: "id",
	WhyNoCriterion: "no-criterion", WhyRef: "ref", WhyTest: "test",
	WhyFixed: "fixed", WhyData: "data", WhyInstalled: "installed",
	WhyNoCandidate: "no-candidate", WhyOrigin: "origin",
	WhyCandidate: "candidate", WhyDisagree: "disagree", WhyKernel: "kernel",
}

// String is w's identifier, for logs and tests.
func (w Why) String() string {
	if int(w) < len(whyNames) {
		return whyNames[w]
	}
	return "Why(" + strconv.Itoa(int(w)) + ")"
}

// Data is one pkg OVAL file, parsed.
type Data struct {
	// Series is the series the file is for ("resolute"), from its
	// definitions' ids.
	Series string
	// Generated is the generator's timestamp, read as UTC: the file names no
	// zone.
	Generated time.Time
	// Sources are the package sources, sorted by name.
	Sources []Source
	// Kernels are the kernel sources ("linux", "linux-aws"), sorted by
	// name. The rule lists none of their CVEs (a later unit does).
	Kernels []Kernel

	entries  int
	bySource map[string]int   // Sources by name
	byBinary map[string][]int // Sources naming a binary
	kernels  map[string]int   // Kernels by name
}

// Source is one package source's CVEs. Why is set where the definition as a
// whole is not read (its shape, a criterion form with no CVE id, a <cve>
// that is no CVE id): then CVEs may be incomplete, and every installed
// package of the source is Unknown.
type Source struct {
	Name string
	// Binaries are the binary packages the source's tests name, sorted.
	Binaries []string
	// CVEs are sorted by year, then number.
	CVEs []CVE
	Why  Why
}

// CVE is one CVE of a source. Why is set where it is not established (its
// criterion's form, a reference or a version): Fixes is then empty.
type CVE struct {
	ID string
	// Priority is Ubuntu's, as written ("low", "medium", "high",
	// "critical", "negligible"); "" where it is absent or longer than 16
	// lowercase letters. A <cve> listed twice in one definition keeps the
	// first one's priority; the second's is not compared with it.
	Priority string
	// Fixes are the CVE's criteria, at least one. A binary named by two is
	// affected below the higher version, as OVAL's OR reads them.
	Fixes []Fix
	Why   Why
}

// Fix is one criterion: the binaries its test names, and the version below
// which an installed one is affected. Note is the comment's version, the
// source's fixed version, which a binary's own version may differ from
// (cfitsio's fitsverify "4.22+cfitsio4.6.3-…"). Binaries is shared between
// the CVEs of one test: read only.
type Fix struct {
	Binaries []string
	Version  string
	Note     string
}

// Kernel is one kernel source's CVEs, as the file has them.
type Kernel struct {
	Name string
	// Running are the uname patterns, raw regular expressions, that its
	// pairs test the running kernel's release against
	// (`7\.0\.0\-\d+(\-vmware)`).
	Running []string
	CVEs    []KernelCVE
	Why     Why
}

// KernelCVE is one CVE of a kernel source: Fixed the package version of the
// fix (the comment's note, "7.0.0-38.38"), ABI the running kernel's version
// below which it is affected, as the variable state has it ("0:7.0.0-38").
// Priority is read as CVE.Priority: a <cve> listed twice keeps the first.
type KernelCVE struct {
	ID, Priority string
	Fixed, ABI   string
	Why          Why
}

// Entries is the number of <cve> elements of the file's vulnerability
// definitions, kernels' included and a CVE listed twice counted twice: the
// count the fetcher's floor reads (Count).
func (d *Data) Entries() int { return d.entries }

// Source returns the package source name, if the data has one.
func (d *Data) Source(name string) (*Source, bool) {
	i, ok := d.bySource[name]
	if !ok {
		return nil, false
	}
	return &d.Sources[i], true
}

// KernelSource maps a dpkg source name to the data's kernel source: the name
// itself, or "linux-signed[-X]" and "linux-meta[-X]" to "linux[-X]", when the
// data has that kernel. On ubuntu26-vm linux-image-7.0.0-48-generic is from
// linux-signed and linux-image-virtual from linux-meta, both mapping to
// "linux" (c2 kernel-pkgs, 2026-12-13).
func (d *Data) KernelSource(src string) (string, bool) {
	if _, ok := d.kernels[src]; ok {
		return src, true
	}
	for _, p := range []string{"linux-signed", "linux-meta"} {
		if rest, ok := strings.CutPrefix(src, p); ok && (rest == "" || rest[0] == '-') {
			if _, ok := d.kernels["linux"+rest]; ok {
				return "linux" + rest, true
			}
		}
	}
	return "", false
}

// Parse parses a pkg OVAL file as served, bzip2-compressed, for series
// ("resolute"). It decompresses through fetch.Decompressed, so a file over
// fetch.MaxDecompressed is an error wrapping fetch.ErrTooLarge, never read as
// cut short, and streams the XML: the file is never held whole. Strict: the
// XML well formed to its end, the root and its sections as the file has
// them, each section once, every vulnerability definition's id in the
// series, its title a package name, once; a generator timestamp. Each is an
// error, and nothing is returned. What is not known inside a definition is
// Unknown on its CVE or source (Why), never left out.
func Parse(data []byte, series string) (*Data, error) {
	if series == "" {
		return nil, fmt.Errorf("ubuntu: oval: no series asked")
	}
	d, err := parseCompressed(data)
	if err != nil {
		return nil, err
	}
	if d.Series != series {
		return nil, fmt.Errorf("ubuntu: oval: the file is for %q, not %q", d.Series, series)
	}
	return d, nil
}

// Count is the fetcher's count of a pkg OVAL file's entries (fetch.Floor):
// Data.Entries of the file as Parse reads it, for whichever series it is.
// It takes no series: Parse, which reads the file the check uses, refuses
// one of another series. Measured on 2026-12-13: resolute's has 90848,
// jammy's 244546.
func Count(data []byte) (int, error) {
	d, err := parseCompressed(data)
	if err != nil {
		return 0, err
	}
	return d.Entries(), nil
}

// jammySize is jammy's (22.04) pkg OVAL file decompressed, as fetched on
// 2026-12-13 (generator timestamp 2026-12-11T12:07:01): 186338715 bytes,
// the largest of the series measured (resolute's 67132915). It must stay
// under fetch.MaxDecompressed, or Parse refuses every 22.04 host's file; a
// test asserts it.
const jammySize = 186338715

func parseCompressed(data []byte) (*Data, error) {
	return parseXML(fetch.Decompressed(bzip2.NewReader(bytes.NewReader(data))))
}
