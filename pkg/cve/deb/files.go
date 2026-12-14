package deb

import (
	"fmt"
	"regexp"
	"strings"
)

// The output of "apt-cache policy" with no argument, as apt 2.4.15
// (ubu2204-test-123), 3.0.4 (deb13-vm) and 3.2.1 (ubuntu26-vm) print it:
// every package file apt reads, its priority and source line, then the
// fields of its Release file, then, for an index fetched from a host, that
// host.
//
//	Package files:
//	 100 /var/lib/dpkg/status
//	     release a=now
//	 500 http://security.ubuntu.com/ubuntu jammy-security/main amd64 Packages
//	     release v=22.04,o=Ubuntu,a=jammy-security,n=jammy,l=Ubuntu,c=main,b=amd64
//	     origin security.ubuntu.com
//	Pinned packages:
//
// A Debian cloud image's indexes are "mirror+file:" lists, with no origin
// line. Ubuntu's security pocket has n= the release's codename ("jammy"),
// Debian's the pocket's ("trixie-security"); a= names the pocket on both.
var (
	filesLine   = regexp.MustCompile(`^ (-?[0-9]+) (\S.*)$`)
	filesOrigin = regexp.MustCompile(`^     origin (\S+)$`)
)

// releaseKeys are the keys of a release line, in the order apt prints
// them: v, o, a, n, l, c, b.
const releaseKeys = "voanlcb"

// Release is the release line of a package file: the fields of the Release
// file its index came from, "" where apt prints none.
type Release struct {
	// Version is v= ("13.8", "22.04").
	Version string
	// Origin is o= ("Debian", "Ubuntu", "Debian Backports").
	Origin string
	// Archive is a=, the suite ("stable-security", "jammy-security"; "now"
	// for the status file).
	Archive string
	// Codename is n= ("trixie-security", "jammy").
	Codename string
	// Label is l= ("Debian-Security", "Ubuntu").
	Label string
	// Component is c= ("main"), Arch b= ("amd64").
	Component, Arch string
}

// PackageFile is one package file of "apt-cache policy" with no argument.
type PackageFile struct {
	// Index is the file's line read as a version table's source line is:
	// its priority, its kind, and for FromIndex its URI, suite, component
	// and architecture.
	Index PolicySource
	// Release is the file's release line.
	Release Release
	// Site is the host of the origin line, "" where there is none.
	Site string
}

// PackageFiles is the package files of "apt-cache policy", in apt's order.
type PackageFiles []PackageFile

// Release returns the release of the package file a version-table source
// line names: the FromIndex file with the same URI, suite, component and
// architecture. A source of any other kind, or with no such file, has
// none: its origin is not known.
func (fs PackageFiles) Release(s PolicySource) (Release, bool) {
	if s.Kind != FromIndex {
		return Release{}, false
	}
	for _, f := range fs {
		i := f.Index
		if i.Kind == FromIndex && i.URI == s.URI && i.Suite == s.Suite && i.Component == s.Component && i.Arch == s.Arch {
			return f.Release, true
		}
	}
	return Release{}, false
}

// ParsePackageFiles parses the output of "apt-cache policy" with no
// argument, standard output alone. Strict: "Package files:", then each
// file's line followed by one release line and at most one origin line,
// then "Pinned packages:" as the last line. A release line holds
// "key=value" fields of the keys v, o, a, n, l, c and b, in that order,
// each at most once and none empty; a value holding a "," is an error.
// No FromIndex file appears twice. A pinned package after "Pinned
// packages:" is an error, as ParsePolicy refuses a "Package pin:" line: no
// host recorded has one. Any other line or order is an error naming the
// line.
func ParsePackageFiles(out []byte) (PackageFiles, error) {
	if len(out) == 0 || out[len(out)-1] != '\n' {
		return nil, fmt.Errorf("deb: apt-cache policy: empty or cut short")
	}
	lines := strings.Split(string(out[:len(out)-1]), "\n")
	if lines[0] != "Package files:" {
		return nil, fmt.Errorf("deb: apt-cache policy: line 1: not \"Package files:\"")
	}
	var fs PackageFiles
	// step: 0 before a file or after its origin, 1 after a file's line, 2
	// after its release line, 3 after "Pinned packages:".
	step := 0
	for i, l := range lines[1:] {
		n := i + 2
		bad := func(format string, a ...any) (PackageFiles, error) {
			return nil, fmt.Errorf("deb: apt-cache policy: line %d: "+format, append([]any{n}, a...)...)
		}
		switch {
		case step == 3:
			return bad("after \"Pinned packages:\"")
		case step != 1 && filesLine.MatchString(l):
			m := filesLine.FindStringSubmatch(l)
			s, err := policySourceLine(m[1], m[2])
			if err != nil {
				return bad("%v", err)
			}
			if s.Kind == FromIndex {
				if _, dup := fs.Release(s); dup {
					return bad("%s twice", s.Raw)
				}
			}
			fs = append(fs, PackageFile{Index: s})
			step = 1
		case step == 1 && strings.HasPrefix(l, "     release "):
			r, err := parseRelease(l[len("     release "):])
			if err != nil {
				return bad("%v", err)
			}
			fs[len(fs)-1].Release = r
			step = 2
		case step == 2 && filesOrigin.MatchString(l):
			fs[len(fs)-1].Site = filesOrigin.FindStringSubmatch(l)[1]
			step = 0
		case step != 1 && l == "Pinned packages:":
			step = 3
		default:
			return bad("not in apt-cache policy's form")
		}
	}
	if step != 3 {
		return nil, fmt.Errorf("deb: apt-cache policy: no \"Pinned packages:\": cut short")
	}
	return fs, nil
}

// parseRelease reads a release line's fields.
func parseRelease(v string) (Release, error) {
	var r Release
	fields := []*string{&r.Version, &r.Origin, &r.Archive, &r.Codename, &r.Label, &r.Component, &r.Arch}
	next := 0
	for _, kv := range strings.Split(v, ",") {
		k, val, ok := strings.Cut(kv, "=")
		i := strings.Index(releaseKeys, k)
		switch {
		case !ok || len(k) != 1 || i < 0:
			return r, fmt.Errorf("release %q: %q: not a field", v, kv)
		case i < next:
			return r, fmt.Errorf("release %q: %s= out of order or twice", v, k)
		case val == "":
			return r, fmt.Errorf("release %q: %s= empty", v, k)
		}
		*fields[i], next = val, i+1
	}
	return r, nil
}
