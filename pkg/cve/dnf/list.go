package dnf

import (
	"bytes"
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/abbott/hardn/pkg/host/detect"
)

// Bounds on what the reader takes from dnf. The largest list recorded is
// an --installed --with-cve read, 2.4 MB; the largest --updates one
// oracle10-test-118's --with-cve read, 1.1 MB in 13,531 lines of at most
// 90 bytes. A host far behind prints more, so the bound is far above
// them; maxOutput is also readList's cap on a run's stdout and stderr
// together, and anything over it is refused, never read in part.
const (
	maxOutput = 16 << 20
	maxLine   = 512
)

// Shapes of the three columns of dnf's updateinfo list (dnf 4.14 and 4.20,
// LC_ALL=C, as host.Real runs every command): an id, a type label, a
// package.
var (
	// idRE is an advisory id: RLSA-2026:58572, ALSA-2026:100686,
	// ELSA-2026-60226-0, RHSA-2026:99602; Oracle 9 lists ELBA ids among
	// its security advisories, so no prefix is assumed.
	idRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
	// cveRE is a CVE id. A first column that starts with "CVE" in any case
	// and is not one is refused, never taken for a reference.
	cveRE = regexp.MustCompile(`^CVE-([0-9]{4})-([0-9]{4,9})$`)
	// secRE is a security advisory's label, "<severity>/Sec.": Critical,
	// Important, Moderate, Low, and Unknown for any other (Oracle 9 has
	// four); kept as dnf prints it.
	secRE = regexp.MustCompile(`^[A-Za-z]{1,16}/Sec\.$`)
)

// otherTypes are the labels of advisories that are not security ones,
// which --with-cve lists beside them when they cite a CVE (rocky9-test-113:
// "bugfix", glibc's RLBA-2022:3917). enhancement and newpackage are dnf
// 4's other labels; no fixture shows them.
var otherTypes = []string{"bugfix", "enhancement", "newpackage"}

// line is one line of the list.
type line struct {
	num       int // from 1
	id, label string
	pkg       NEVRA
	raw       string // the package as printed, the join's key
}

// splitList reads out, an updateinfo list, as lines of three columns. Empty
// output is a list of none. A line of another shape, a package that does
// not parse, or output past the bounds is refused with
// detect.ErrUnrecognised naming the line.
func splitList(out []byte) ([]line, error) {
	if len(out) > maxOutput {
		return nil, fmt.Errorf("%d bytes, over %d: %w", len(out), maxOutput, ErrTooLarge)
	}
	if len(out) == 0 {
		return nil, nil
	}
	if !bytes.HasSuffix(out, []byte("\n")) {
		return nil, fmt.Errorf("no newline at the end: %w", detect.ErrUnrecognised)
	}
	text := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	lines := make([]line, 0, len(text))
	for i, t := range text {
		f := strings.Split(t, " ")
		f = slices.DeleteFunc(f, func(s string) bool { return s == "" })
		if len(t) > maxLine || len(f) != 3 || t[0] == ' ' || strings.ContainsAny(t, "\t\r") {
			return nil, fmt.Errorf("line %d %q is not <id> <type> <package>: %w", i+1, clip(t), detect.ErrUnrecognised)
		}
		pkg, err := ParseNEVRA(f[2])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		lines = append(lines, line{num: i + 1, id: f[0], label: f[1], pkg: pkg, raw: f[2]})
	}
	return lines, nil
}

// clip shortens s for an error.
func clip(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

// join builds the advisories from the plain list (each line an advisory,
// its label and a package it fixes) and the --with-cve list (each line a
// reference of an advisory that names the package, CVE or not).
//
// --with-cve does not say which advisory a CVE line belongs to: Oracle
// prints the CVE lines alone, and Rocky, Alma and RHEL print the
// advisory's own id among its references at no fixed place. So a CVE is
// put with an advisory when every package of the advisory lists it; that
// holds for each of the advisory's own CVEs, and is exact when one of its
// packages is named by it alone (Shared otherwise). A CVE that no
// advisory of its package takes that way is put with each of them,
// Shared, so none is left out. Every CVE put with an advisory is fixed by
// one of the advisory's packages.
//
// A package --with-cve lists and the plain list does not is one only
// advisories of another type name (vim-minimal's bugfix on
// rocky9-test-113): its CVEs are left out, and those no listed package
// has are counted in ignored. One with a security label is
// a disagreement between the two reads (ErrInconsistent).
func join(plain, withCVE []line) (advs []Advisory, ignored int, err error) {
	index := map[string]int{}   // advisory id -> advs
	named := map[string][]int{} // package -> the advisories naming it
	for _, l := range plain {
		if !idRE.MatchString(l.id) || !secRE.MatchString(l.label) {
			return nil, 0, fmt.Errorf("security list line %d: %q %q is not an advisory and a security label: %w", l.num, l.id, l.label, detect.ErrUnrecognised)
		}
		i, ok := index[l.id]
		switch {
		case !ok:
			i = len(advs)
			index[l.id] = i
			advs = append(advs, Advisory{ID: l.id, Severity: l.label})
		case advs[i].Severity != l.label:
			return nil, 0, fmt.Errorf("security list line %d: %s is %s here and %s before: %w", l.num, l.id, l.label, advs[i].Severity, detect.ErrUnrecognised)
		}
		if slices.Contains(named[l.raw], i) {
			continue // the advisory in two repositories: one entry
		}
		named[l.raw] = append(named[l.raw], i)
		advs[i].Packages = append(advs[i].Packages, l.pkg)
		advs[i].Kernel = advs[i].Kernel || IsKernel(l.pkg.Name)
	}

	cves := map[string]map[string]bool{} // package -> its CVE ids
	other := map[string]bool{}           // package -> lines of another type
	outside := map[string]bool{}         // CVE ids of packages not in the plain list
	for _, l := range withCVE {
		sec := secRE.MatchString(l.label)
		if !sec && !slices.Contains(otherTypes, l.label) {
			return nil, 0, fmt.Errorf("CVE list line %d: type %q: %w", l.num, l.label, detect.ErrUnrecognised)
		}
		isCVE := cveRE.MatchString(l.id)
		if !isCVE && strings.HasPrefix(strings.ToUpper(l.id), "CVE") {
			return nil, 0, fmt.Errorf("CVE list line %d: %q is not a CVE id: %w", l.num, l.id, detect.ErrUnrecognised)
		}
		if _, ok := named[l.raw]; !ok {
			if sec {
				return nil, 0, fmt.Errorf("CVE list line %d: %s is in a security advisory the security list does not name: %w", l.num, l.raw, ErrInconsistent)
			}
			if isCVE {
				outside[l.id] = true
			}
			continue
		}
		other[l.raw] = other[l.raw] || !sec
		if isCVE {
			if cves[l.raw] == nil {
				cves[l.raw] = map[string]bool{}
			}
			cves[l.raw][l.id] = true
		}
	}

	inter := make([]map[string]bool, len(advs)) // the CVEs every package of the advisory lists
	for i := range advs {
		a := &advs[i]
		exact := false
		for j, p := range a.Packages {
			k := p.String()
			exact = exact || (len(named[k]) == 1 && !other[k])
			if j == 0 {
				inter[i] = clone(cves[k])
				continue
			}
			for c := range inter[i] {
				if !cves[k][c] {
					delete(inter[i], c)
				}
			}
		}
		a.Shared = !exact
	}
	set := make([]map[string]bool, len(advs))
	for i := range advs {
		set[i] = clone(inter[i])
	}
	for k, ids := range cves {
		for c := range ids {
			if slices.ContainsFunc(named[k], func(i int) bool { return inter[i][c] }) {
				continue
			}
			for _, i := range named[k] {
				set[i][c] = true
				advs[i].Shared = true
			}
		}
	}
	for i := range advs {
		advs[i].CVEs = sortCVEs(keys(set[i]))
	}
	for _, ids := range cves {
		for c := range ids {
			delete(outside, c)
		}
	}
	return advs, len(outside), nil
}

// clone copies a set; an empty one for nil.
func clone(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}

// keys is the set's members.
func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// sortCVEs sorts CVE ids by year, then number, and drops repeats.
func sortCVEs(ids []string) []string {
	num := func(id string) (int, int) {
		m := cveRE.FindStringSubmatch(id)
		y, _ := strconv.Atoi(m[1])
		n, _ := strconv.Atoi(m[2])
		return y, n
	}
	slices.SortFunc(ids, func(a, b string) int {
		ay, an := num(a)
		by, bn := num(b)
		return cmp.Or(cmp.Compare(ay, by), cmp.Compare(an, bn))
	})
	return slices.Compact(ids)
}
