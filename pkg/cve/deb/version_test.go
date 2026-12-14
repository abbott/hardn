package deb_test

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/cve/deb"
)

// ordered is a corpus of Debian versions, each older than the next: "~"
// below everything, the end of the string included; epochs; binNMUs
// (+bN); backports (~bpoN); Debian security and stable updates
// (+debNuN, ~debNuN); Ubuntu's suffixes; versions read on deb13-vm,
// ubuntu26-vm and ubu2204-test-123.
var ordered = []string{
	"0.0",
	"0.0.0~ubuntu25",
	"0.0.0",
	"0.0.1",
	"1a",
	"1b",
	"1.0~~",
	"1.0~~a",
	"1.0~",
	"1.0~1",
	"1.0~a",
	"1.0~rc1",
	"1.0~rc1+dfsg",
	"1.0",
	"1.0-0.1",
	"1.0-1~bpo13+1",
	"1.0-1",
	"1.0-1+b1",
	"1.0-1+b2",
	"1.0-1+b10",
	"1.0-1.1",
	"1.0-2",
	"1.0A",
	"1.0a",
	"1.0+",
	"1.0+b1",
	"1.0+dfsg-1",
	"1.0.",
	"1.1build1",
	"1.1ubuntu0.2",
	"1.1ubuntu0.3",
	"1.9",
	"1.10",
	"2.0",
	"2.35-0ubuntu3",
	"2.35-0ubuntu3.19",
	"2.36-9+deb12u10",
	"2.36-9+deb12u13",
	"2.41-12+deb13u5",
	"2.41-12+deb13u6",
	"3.0.17-1~deb12u2",
	"3.0.17-1",
	"5.2.37-2",
	"5.2.37-2+b9",
	"5.2.37-2+b10",
	"5.15.0-204.214",
	"5.15.0-208.218",
	"5.15.0.25.27",
	"5.15.0.208.180",
	"6.12.121-1",
	"7.3.4-1~bpo13+1",
	"23.02-0ubuntu1~22.04.7",
	"26.02.2-0ubuntu1~22.04.1",
	"99999999999999999999999999999998",
	"99999999999999999999999999999999",
	"1:0.9",
	"1:1.2.3-4ubuntu5",
	"1:1.2.3-4ubuntu5.1",
	"1:8.9p1-3",
	"1:8.9p1-3ubuntu0.18",
	"1:10.0p1-7+deb13u2",
	"1:10.0p1-7+deb13u4",
	"1:10.6p2-1~bpo13+1",
	"2:0.1",
	"10:0.1",
	"2147483647:0.1",
}

// TestCompareOrder compares every pair of the corpus both ways and each
// version with itself.
func TestCompareOrder(t *testing.T) {
	for i, a := range ordered {
		for j, b := range ordered {
			want := 0
			switch {
			case i < j:
				want = -1
			case i > j:
				want = 1
			}
			if c, err := deb.Compare(a, b); c != want || err != nil {
				t.Errorf("Compare(%s, %s) = %d, %v; want %d", a, b, c, err, want)
			}
		}
	}
}

// TestCompareEqual: forms that differ in writing and not in order.
func TestCompareEqual(t *testing.T) {
	for _, tc := range [][2]string{
		{"0:1.0", "1.0"},
		{"00:1.0", "1.0"},
		{"1.0-0", "1.0"},
		{"1.0-00", "1.0"},
		{"1.010", "1.10"},
		{"1.0-01", "1.0-1"},
		{"1:1.0-01", "1:1.0-1"},
		{"1.0001", "1.1"},
		{"1.0.", "1.0.0"}, // a run of zeros reads as no number
		{"1.0", "1.00"},
	} {
		if c, err := deb.Compare(tc[0], tc[1]); c != 0 || err != nil {
			t.Errorf("Compare(%s, %s) = %d, %v; want 0", tc[0], tc[1], c, err)
		}
	}
}

// TestParseVersion: the parts as deb-version(7) splits them.
func TestParseVersion(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want deb.Version
	}{
		{"1.0", deb.Version{Upstream: "1.0"}},
		{"1:10.0p1-7+deb13u4", deb.Version{Epoch: 1, Upstream: "10.0p1", Revision: "7+deb13u4"}},
		{"1.0-1-1", deb.Version{Upstream: "1.0-1", Revision: "1"}},
		{"2.35-0ubuntu3.19", deb.Version{Upstream: "2.35", Revision: "0ubuntu3.19"}},
		{"5.15.0.208.180", deb.Version{Upstream: "5.15.0.208.180"}},
		{"1.0-1~bpo13+1", deb.Version{Upstream: "1.0", Revision: "1~bpo13+1"}},
		{"3:1.0-a", deb.Version{Epoch: 3, Upstream: "1.0", Revision: "a"}},
	} {
		got, err := deb.ParseVersion(tc.in)
		if got != tc.want || err != nil {
			t.Errorf("ParseVersion(%q) = %+v, %v; want %+v", tc.in, got, err, tc.want)
		}
	}
}

// refused are forms the comparator does not compare, with what makes each
// so. Those marked "dpkg answers" are ones dpkg compares, with a warning
// or without.
var refused = map[string]string{
	"":                         "empty",
	"1.0-":                     "the revision is empty",
	"1.0-1-":                   "the revision is empty",
	":1.0":                     "the epoch is empty",
	"a:1.0":                    "the epoch is not a number",
	"1.0:1":                    "the epoch is not a number",
	"-1:1.0":                   "the epoch is not a number",
	"2147483648:1.0":           "the epoch is too big",
	"99999999999999999999:1.0": "the epoch is too big",
	"1:":                       "the upstream version is empty",
	"-1":                       "the upstream version is empty",
	"1:-1":                     "the upstream version is empty",
	"a":                        "dpkg answers, warning: the upstream version does not start with a digit",
	"b":                        "dpkg answers, warning: the upstream version does not start with a digit",
	"~1":                       "dpkg answers, warning: the upstream version does not start with a digit",
	"1:1.0:2":                  "dpkg answers: a colon in the upstream version after an epoch",
	"1.0 ":                     "a blank",
	" 1.0":                     "a blank",
	"1.0 -1":                   "a blank",
	"1.0_1":                    "an underscore",
	"1.0@":                     "an at sign",
	"1.0-1_2":                  "an underscore in the revision",
	"1.0-1:2":                  "the epoch is not a number",
	"1.0\n":                    "a newline",
	"1.0é":                     "a byte outside ASCII",
}

// TestParseVersionRefuses: every form refused, wrapping ErrVersion, and
// Compare refusing it on either side.
func TestParseVersionRefuses(t *testing.T) {
	for v, why := range refused {
		if got, err := deb.ParseVersion(v); !errors.Is(err, deb.ErrVersion) {
			t.Errorf("ParseVersion(%q) = %+v, %v; want ErrVersion (%s)", v, got, err, why)
		}
		if _, err := deb.Compare(v, "1.0"); !errors.Is(err, deb.ErrVersion) {
			t.Errorf("Compare(%q, 1.0): %v; want ErrVersion", v, err)
		}
		if _, err := deb.Compare("1.0", v); !errors.Is(err, deb.ErrVersion) {
			t.Errorf("Compare(1.0, %q): %v; want ErrVersion", v, err)
		}
	}
}

// dpkgCompareLines is the length of testdata/dpkg-compare: one line for
// each adjacent pair of ordered, then 20 probes.
const dpkgCompareLines = 85

// TestCompareDpkg is the differential test: each line of
// testdata/dpkg-compare is "A op B exit", from "dpkg --compare-versions A op
// B" on deb13-vm (dpkg 1.22.22), ubu2204-test-123 (dpkg 1.21.1) and
// ubuntu26-vm (dpkg 1.23.7), the same on all three. Its first lines are
// "ordered[i] lt ordered[i+1]", every adjacent pair of the corpus, so that
// the corpus TestCompareOrder reads is the one dpkg ordered. Exit 0: the
// relation holds; 1: it does not; 2: dpkg refused a version, and Compare
// must refuse it too. Compare must agree with every other line: the same
// relation, or a refusal only for the forms refused marks "dpkg answers".
func TestCompareDpkg(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "dpkg-compare"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	lines := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lines++
		w := strings.Fields(sc.Text())
		if len(w) != 4 {
			t.Fatalf("line %d: %q: not \"A op B exit\"", lines, sc.Text())
		}
		a, op, b, exit := w[0], w[1], w[2], w[3]
		if i := lines - 1; i < len(ordered)-1 && (a != ordered[i] || op != "lt" || b != ordered[i+1]) {
			t.Errorf("line %d: %s %s %s; want %s lt %s, the corpus's pair", lines, a, op, b, ordered[i], ordered[i+1])
		}
		if exit != "0" && exit != "1" && exit != "2" {
			t.Fatalf("line %d: exit %q", lines, exit)
		}
		c, err := deb.Compare(a, b)
		if exit == "2" {
			if !errors.Is(err, deb.ErrVersion) {
				t.Errorf("line %d: dpkg refused %s %s %s; Compare = %d, %v", lines, a, op, b, c, err)
			}
			continue
		}
		if err != nil {
			if !strings.HasPrefix(refused[a], "dpkg answers") && !strings.HasPrefix(refused[b], "dpkg answers") {
				t.Errorf("line %d: dpkg answered %s %s %s; Compare: %v", lines, a, op, b, err)
			}
			continue
		}
		var holds bool
		switch op {
		case "lt":
			holds = c < 0
		case "le":
			holds = c <= 0
		case "eq":
			holds = c == 0
		case "ne":
			holds = c != 0
		case "ge":
			holds = c >= 0
		case "gt":
			holds = c > 0
		default:
			t.Fatalf("line %d: operator %q", lines, op)
		}
		if holds != (exit == "0") {
			t.Errorf("line %d: %s %s %s: dpkg exit %s; Compare = %d", lines, a, op, b, exit, c)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if lines != dpkgCompareLines {
		t.Fatalf("testdata/dpkg-compare: %d lines; the recording has %d", lines, dpkgCompareLines)
	}
}
