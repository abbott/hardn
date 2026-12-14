package deb

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// ErrVersion is the error of a version the comparator does not compare;
// errors.Is finds it in what ParseVersion and Compare return. A package
// whose version is refused is Unknown to the CVE check, never "not
// affected".
var ErrVersion = errors.New("not a Debian version hardn compares")

// Version is a Debian version split as deb-version(7) splits it:
// [epoch:]upstream[-revision].
type Version struct {
	// Epoch is the number before the first ":", 0 where there is none.
	Epoch int
	// Upstream is the part between the epoch and the last "-"; never
	// empty, and starting with a digit.
	Upstream string
	// Revision is the part after the last "-", "" where there is none,
	// which compares as "0" does.
	Revision string
}

// ParseVersion splits s by deb-version(7): the epoch up to the first ":",
// the revision after the last "-". It refuses, wrapping ErrVersion, every
// form it does not know, some of which dpkg accepts with a warning only:
//   - s empty, or holding a blank or any character the parts do not allow;
//   - an epoch empty, not all digits, or above dpkg's limit (math.MaxInt32);
//   - an upstream version empty, not starting with a digit (dpkg warns), or
//     holding a character outside letters, digits and ". + ~ -" (a ":"
//     after an epoch included, which dpkg accepts);
//   - a "-" with an empty revision, or a revision holding a character
//     outside letters, digits and ". + ~".
func ParseVersion(s string) (Version, error) {
	bad := func(why string) (Version, error) {
		return Version{}, fmt.Errorf("deb: version %q: %s: %w", s, why, ErrVersion)
	}
	if s == "" {
		return bad("empty")
	}
	var v Version
	rest := s
	if e, r, ok := strings.Cut(s, ":"); ok {
		switch {
		case e == "":
			return bad("the epoch is empty")
		case strings.Trim(e, "0123456789") != "":
			return bad("the epoch is not a number")
		}
		n, err := strconv.ParseInt(e, 10, 64)
		if err != nil || n > math.MaxInt32 {
			return bad("the epoch is too big")
		}
		v.Epoch, rest = int(n), r
	}
	if i := strings.LastIndexByte(rest, '-'); i >= 0 {
		v.Upstream, v.Revision = rest[:i], rest[i+1:]
		if v.Revision == "" {
			return bad("the revision is empty")
		}
	} else {
		v.Upstream = rest
	}
	switch {
	case v.Upstream == "":
		return bad("the upstream version is empty")
	case !isDigit(v.Upstream[0]):
		return bad("the upstream version does not start with a digit")
	case !allowed(v.Upstream, ".+~-"):
		return bad("a character the upstream version does not allow")
	case !allowed(v.Revision, ".+~"):
		return bad("a character the revision does not allow")
	}
	return v, nil
}

func isDigit(c byte) bool  { return c >= '0' && c <= '9' }
func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// allowed reports whether s holds only ASCII letters, digits and the bytes
// of extra.
func allowed(s, extra string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; !isDigit(c) && !isLetter(c) && strings.IndexByte(extra, c) < 0 {
			return false
		}
	}
	return true
}

// Compare compares two Debian versions: -1 when a is older than b, 0 when
// they are the same, 1 when a is newer, as "dpkg --compare-versions" orders
// them (deb-version(7)). A version ParseVersion refuses is an error
// wrapping ErrVersion, never a guess.
func Compare(a, b string) (int, error) {
	va, err := ParseVersion(a)
	if err != nil {
		return 0, err
	}
	vb, err := ParseVersion(b)
	if err != nil {
		return 0, err
	}
	return CompareVersions(va, vb), nil
}

// CompareVersions compares two parsed versions: the epochs as numbers,
// then the upstream versions, then the revisions, each by verrevcmp.
func CompareVersions(a, b Version) int {
	switch {
	case a.Epoch < b.Epoch:
		return -1
	case a.Epoch > b.Epoch:
		return 1
	}
	if c := verrevcmp(a.Upstream, b.Upstream); c != 0 {
		return c
	}
	return verrevcmp(a.Revision, b.Revision)
}

// order is a character's weight in a non-digit run: "~" below the end of
// the string, the end (and a digit, which ends the run) 0, letters by
// their code, every other character above all letters, by its code.
func order(s string, i int) int {
	if i >= len(s) {
		return 0
	}
	switch c := s[i]; {
	case isDigit(c):
		return 0
	case isLetter(c):
		return int(c)
	case c == '~':
		return -1
	default:
		return int(c) + 256
	}
}

// verrevcmp is dpkg's comparison of two upstream versions or two
// revisions (lib/dpkg/version.c): alternately a run of non-digits,
// compared character by character by order, and a run of digits, compared
// as numbers of any length with leading zeros ignored.
func verrevcmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for i < len(a) && !isDigit(a[i]) || j < len(b) && !isDigit(b[j]) {
			if ac, bc := order(a, i), order(b, j); ac != bc {
				return sign(ac - bc)
			}
			i, j = i+1, j+1
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		first := 0
		for i < len(a) && isDigit(a[i]) && j < len(b) && isDigit(b[j]) {
			if first == 0 {
				first = int(a[i]) - int(b[j])
			}
			i, j = i+1, j+1
		}
		switch {
		case i < len(a) && isDigit(a[i]):
			return 1
		case j < len(b) && isDigit(b[j]):
			return -1
		case first != 0:
			return sign(first)
		}
	}
	return 0
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}
