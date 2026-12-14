package dnf

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/abbott/hardn/pkg/host/detect"
)

// rpm's version order, to rpm's rules (rpmvercmp, rpmio/rpmvercmp.c;
// https://rpm.org/docs/latest/manual/dependencies.html), for the one
// comparison the reader makes itself: the running kernel with a kernel
// advisory's fixing package (Kernels). dnf compares every other version.
//
// Proved on the 44 pairs and 4 EVRs rpm's own rpm.vercmp compared on
// rocky9-test-113 (rpm 4.16.1.3), rocky10-test-110 (4.19.1.1) and
// oracle9-test-117 (4.16.1.3), identical on the three
// (testdata/rpm-vercmp, testdata/rpm-evr).

// verRE is a version or release the order takes: the characters rpm
// allows in one (ASCII letters and digits, and ".", "_", "+", "~", "^").
// Anything else is a form it does not know, refused rather than read as a
// separator.
var verRE = regexp.MustCompile(`^[A-Za-z0-9._+~^]{1,128}$`)

func isDigit(c byte) bool { return '0' <= c && c <= '9' }
func isAlpha(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }

// Vercmp compares two versions, or two releases, as rpmvercmp does: -1, 0
// or 1. Each is cut into segments of digits or of letters, every other
// character a separator and skipped; a numeric segment beats an alpha one,
// numbers compare with leading zeros dropped, letters as bytes; "~" sorts
// before everything, the end included (1.0~rc1 < 1.0); "^" after the base
// but before anything longer (1.0 < 1.0^git1 < 1.0.1); otherwise the one
// with segments left is the newer. A version not in verRE's form is
// refused with detect.ErrUnrecognised.
func Vercmp(a, b string) (int, error) {
	for _, s := range []string{a, b} {
		if !verRE.MatchString(s) {
			return 0, fmt.Errorf("version %q is not one rpm's order takes: %w", clip(s), detect.ErrUnrecognised)
		}
	}
	return vercmp(a, b), nil
}

// vercmp is rpmvercmp on two strings verRE takes.
func vercmp(a, b string) int {
	if a == b {
		return 0
	}
	sep := func(c byte) bool { return !isDigit(c) && !isAlpha(c) && c != '~' && c != '^' }
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for i < len(a) && sep(a[i]) {
			i++
		}
		for j < len(b) && sep(b[j]) {
			j++
		}
		// "~" sorts before everything, the end included.
		if i < len(a) && a[i] == '~' || j < len(b) && b[j] == '~' {
			switch {
			case i >= len(a) || a[i] != '~':
				return 1
			case j >= len(b) || b[j] != '~':
				return -1
			}
			i, j = i+1, j+1
			continue
		}
		// "^" sorts after the end (the base version), before anything else.
		if i < len(a) && a[i] == '^' || j < len(b) && b[j] == '^' {
			switch {
			case i >= len(a):
				return -1
			case j >= len(b):
				return 1
			case a[i] != '^':
				return 1
			case b[j] != '^':
				return -1
			}
			i, j = i+1, j+1
			continue
		}
		if i >= len(a) || j >= len(b) {
			break
		}
		class := isAlpha
		num := isDigit(a[i])
		if num {
			class = isDigit
		}
		ei, ej := i, j
		for ei < len(a) && class(a[ei]) {
			ei++
		}
		for ej < len(b) && class(b[ej]) {
			ej++
		}
		// One numeric, the other alpha: the numeric one is newer.
		if ej == j {
			if num {
				return 1
			}
			return -1
		}
		sa, sb := a[i:ei], b[j:ej]
		if num {
			sa, sb = strings.TrimLeft(sa, "0"), strings.TrimLeft(sb, "0")
			if len(sa) != len(sb) {
				if len(sa) > len(sb) {
					return 1
				}
				return -1
			}
		}
		if c := strings.Compare(sa, sb); c != 0 {
			return c
		}
		i, j = ei, ej
	}
	switch {
	case i >= len(a) && j >= len(b):
		return 0
	case i >= len(a):
		return -1
	}
	return 1
}

// EVR is a package's epoch, version and release. Release is "" for a
// bare version.
type EVR struct {
	Epoch   int
	Version string
	Release string
}

// EVR is n's epoch, version and release.
func (n NEVRA) EVR() EVR { return EVR{n.Epoch, n.Version, n.Release} }

// evrEpochRE is an epoch as rpm writes one: "0", or a number with no
// leading zero.
var evrEpochRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})$`)

// ParseEVR reads s as rpm writes an EVR: [<epoch>:]<version>[-<release>].
// A missing epoch is 0. A part not in rpm's form (a second ":" or "-"
// included), or an empty one, is refused with detect.ErrUnrecognised.
func ParseEVR(s string) (EVR, error) {
	bad := func() (EVR, error) {
		return EVR{}, fmt.Errorf("%q is not [<epoch>:]<version>[-<release>]: %w", clip(s), detect.ErrUnrecognised)
	}
	var e EVR
	rest := s
	if ep, v, ok := strings.Cut(s, ":"); ok {
		if !evrEpochRE.MatchString(ep) {
			return bad()
		}
		e.Epoch, _ = strconv.Atoi(ep)
		rest = v
	}
	if v, r, ok := strings.Cut(rest, "-"); ok {
		if !verRE.MatchString(r) {
			return bad()
		}
		e.Release, rest = r, v
	}
	if !verRE.MatchString(rest) {
		return bad()
	}
	e.Version = rest
	return e, nil
}

// CompareEVR compares two EVRs as rpm does (rpmverCmp): the epoch as a
// number, then the version, then the release, each by Vercmp. When the
// versions are equal and only one has a release, rpm's answer is not one
// the recordings show, so it is refused with detect.ErrUnrecognised; so is
// a version or release not in Vercmp's form, or a negative epoch.
func CompareEVR(a, b EVR) (int, error) {
	if a.Epoch < 0 || b.Epoch < 0 {
		return 0, fmt.Errorf("negative epoch: %w", detect.ErrUnrecognised)
	}
	if a.Epoch != b.Epoch {
		if a.Epoch > b.Epoch {
			return 1, nil
		}
		return -1, nil
	}
	if c, err := Vercmp(a.Version, b.Version); err != nil || c != 0 {
		return c, err
	}
	switch {
	case a.Release == "" && b.Release == "":
		return 0, nil
	case a.Release == "" || b.Release == "":
		return 0, fmt.Errorf("version %s with and without a release: %w", clip(a.Version), detect.ErrUnrecognised)
	}
	return Vercmp(a.Release, b.Release)
}
