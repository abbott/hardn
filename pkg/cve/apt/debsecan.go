package apt

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"

	"github.com/abbott/hardn/pkg/cve/deb"
	"github.com/abbott/hardn/pkg/cve/fetch"
)

// The debsecan feed (https://security-tracker.debian.org/tracker/debsecan/release/1/<suite>),
// zlib-compressed. Its form, as the trixie file fetched on 2026-12-13
// shows it (2.0 MB compressed, 21.6 MB decompressed, 170,920 lines):
//
//	VERSION 1
//	<id>,<flags>,<description>                 one a vulnerability; 81,640
//	                                            (an empty line)
//	<package>,<index>,<flags>,<unstable>,<other> one a (package, vulnerability); 84,120
//	                                            (an empty line)
//	<source>,<binary> <binary> ...             one a source package; 5,157
//
// index is the zero-based line of the vulnerability in the first block.
// What that file held, every line counted:
//   - ids: 80,556 CVE- and 1,084 TEMP-; no DSA- or DLA-. Every first-block
//     flags field is empty.
//   - second-block flags, four characters: position 1 "S" (84,105) or a
//     blank (15: kfreebsd-11, libkrun, llvm-toolchain-snapshot, noise,
//     owncloud-calendar, wesnoth-1.13, none of them with "F"); never "B".
//     Position 2 a blank, "L", "M" or "H". Position 3 a blank or "?"
//     (1,454); never "R". Position 4 a blank or "F" (13,223).
//   - unstable empty on 22,365 lines, 100 of them with "F": a fix only in
//     <other>, as containerd's "1.7.24~ds1-6+deb13u2".
//   - no line without "F" names a "+deb13" version in <other>.
//   - two second-block lines name the package "-node-node-forge", which is
//     not a package name dpkg allows, and match no installed package.
//   - 2,210 third-block lines list no binary; a binary may be listed twice.
var (
	cveID   = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
	tempID  = regexp.MustCompile(`^TEMP-[0-9]{7}-[0-9A-F]{6}$`)
	dsaID   = regexp.MustCompile(`^DSA-[0-9]+(-[0-9]+)?$`)
	dlaID   = regexp.MustCompile(`^DLA-[0-9]+(-[0-9]+)?$`)
	anyID   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	feedPkg = regexp.MustCompile(`^[a-z0-9+.-]+$`)
	feedVer = regexp.MustCompile(`^[A-Za-z0-9.+~:-]+$`)
)

// feedHeader is the feed's first line; another version is not read.
const feedHeader = "VERSION 1"

// Kind is the form of a vulnerability's id. Ids of the other kinds are
// kept apart from CVEs, never counted as one.
type Kind uint8

// The kinds. The zero value is none.
const (
	KindCVE   Kind = iota + 1 // CVE-YYYY-N
	KindTEMP                  // TEMP-NNNNNNN-XXXXXX: the tracker's own id, no CVE yet
	KindDSA                   // DSA-N: a Debian security advisory
	KindDLA                   // DLA-N: a Debian LTS advisory
	KindOther                 // any other id the feed's form allows
)

func kindOf(id string) Kind {
	switch {
	case cveID.MatchString(id):
		return KindCVE
	case tempID.MatchString(id):
		return KindTEMP
	case dsaID.MatchString(id):
		return KindDSA
	case dlaID.MatchString(id):
		return KindDLA
	}
	return KindOther
}

// Vuln is one vulnerability of the feed's first block. Its description is
// not kept.
type Vuln struct {
	ID   string
	Kind Kind
}

// Keyed is what an entry's package name is: debsecan's first flag.
type Keyed uint8

// The keys. The zero value is none.
const (
	// KeySource: "S", a source package, matched with the installed
	// package's source name and version.
	KeySource Keyed = iota + 1
	// KeyBinary: "B", a binary package, matched with its name and binary
	// version. The trixie file has no "B" line.
	KeyBinary
	// KeyBlank: the blank the feed writes on 15 lines. What it keys is
	// not known here: debsecan reading it as binary is recalled, not
	// confirmed [unverified]. A line with "F" and a blank key makes every
	// installed package whose source or name it names Unknown (WhyKey),
	// never matched either way. None of the 15 has "F".
	KeyBlank
)

// Urgency is the tracker's urgency, debsecan's second flag.
type Urgency uint8

// The urgencies. The zero value is none.
const (
	UrgencyNone   Urgency = iota + 1 // a blank
	UrgencyLow                       // L
	UrgencyMedium                    // M
	UrgencyHigh                      // H
)

// Remote is whether the vulnerability is remotely exploitable, debsecan's
// third flag.
type Remote uint8

// The values. The zero value is none.
const (
	RemoteNo      Remote = iota + 1 // a blank
	RemoteYes                       // R
	RemoteUnknown                   // ?
)

// Entry is one line of the feed's second block: a package and one
// vulnerability.
type Entry struct {
	// Package is the source (KeySource) or binary (KeyBinary) package, or
	// either (KeyBlank).
	Package string
	// Vuln is the index of the vulnerability in Feed.Vulns.
	Vuln    int
	Keyed   Keyed
	Urgency Urgency
	Remote  Remote
	// Fixed is "F": the tracker knows a fixed version in the feed's suite.
	Fixed bool
	// Unstable is the version fixed in unstable, "" where none is given.
	Unstable string
	// Other are the other fixed versions, as the feed lists them; nil for
	// none.
	Other []string
	// Line is the entry's line in the decompressed file, from 1.
	Line int
}

// Vulnerable is debsecan's test of a version v of the entry's package: v is
// vulnerable unless it is at or above Unstable, where one is given, or
// equal to one of Other. A version of the feed's that ParseVersion refuses
// is an error wrapping deb.ErrVersion: the package is then Unknown, never
// "not affected". The test as written here is debsecan's as recalled
// (src/debsecan), not read against its source [unverified]; the feed's
// shape fits it.
//
// It lists more than it hides, by design: a version between two named
// fixes (openssh's "+deb13u3" where Other names "+deb13u2" and
// "+deb13u4") equals neither and is below Unstable, so it reads as
// vulnerable, though it may hold the first fix. A version above every
// named one reads as vulnerable too; Check makes a candidate in that
// place Unknown (WhyNotInFeed), never fixed and never dropped.
func (e Entry) Vulnerable(v deb.Version) (bool, error) {
	if e.Unstable != "" {
		u, err := deb.ParseVersion(e.Unstable)
		if err != nil {
			return false, err
		}
		if deb.CompareVersions(v, u) >= 0 {
			return false, nil
		}
	}
	for _, o := range e.Other {
		ov, err := deb.ParseVersion(o)
		if err != nil {
			return false, err
		}
		if deb.CompareVersions(v, ov) == 0 {
			return false, nil
		}
	}
	return true, nil
}

// Feed is a parsed debsecan feed.
type Feed struct {
	// Vulns is the first block, in the file's order.
	Vulns []Vuln
	// Entries is the second block, in the file's order.
	Entries []Entry
	// Sources is the number of lines of the third block, a source's
	// binaries, which the check does not read: dpkg's status names each
	// installed package's source.
	Sources int

	byPackage map[string][]int
}

// Package returns the entries naming name, in the file's order.
func (f *Feed) Package(name string) []Entry {
	if f == nil {
		return nil
	}
	idx := f.byPackage[name]
	out := make([]Entry, len(idx))
	for i, j := range idx {
		out[i] = f.Entries[j]
	}
	return out
}

// ParseFeed decompresses and parses the feed as served (zlib). The
// decompressed file is read through fetch.Decompressed, so one past
// fetch.MaxDecompressed is an error; so is a zlib stream that does not end
// with its checksum, or bytes after it. It is read a line at a time: the
// decompressed file is never held whole, as one string or as a slice of
// its lines; only what Feed keeps is.
func ParseFeed(data []byte) (*Feed, error) {
	br := bytes.NewReader(data)
	zr, err := zlib.NewReader(br)
	if err != nil {
		return nil, fmt.Errorf("apt: debsecan: %w", err)
	}
	f, err := parseFeed(fetch.Decompressed(zr))
	if err != nil {
		return nil, err
	}
	if err := zr.Close(); err != nil {
		return nil, fmt.Errorf("apt: debsecan: %w", err)
	}
	if br.Len() != 0 {
		return nil, fmt.Errorf("apt: debsecan: %d bytes after the zlib stream", br.Len())
	}
	return f, nil
}

// Count is the feed's entry count for the fetcher's floor (fetch.Floor):
// the lines of the second block of the file as served, ParseFeed's error
// where it does not parse.
func Count(data []byte) (int, error) {
	f, err := ParseFeed(data)
	if err != nil {
		return 0, err
	}
	return len(f.Entries), nil
}

// ErrFeed is a feed that is not in the form ParseFeedText reads.
var ErrFeed = errors.New("apt: debsecan: not a feed in the form known")

// ParseFeedText parses the decompressed feed. Strict, so that a damaged or
// cut file never reads as fewer vulnerabilities: the header is "VERSION
// 1"; exactly two empty lines part the three blocks, the first two not
// empty; the file ends with a newline and holds no carriage return. A
// first-block line is an id of letters, digits, ".", "_" and "-", an empty
// flags field and a description; no id twice. A second-block line has five
// fields: a package of lower-case letters, digits, "+", "." and "-"; an
// index into the first block; four flags, each one of the values the
// constants above name; an unstable version and space-separated other
// versions, each empty or of version characters; no package and index
// twice. A third-block line is a source and its space-separated binaries.
// Any other form is an error wrapping ErrFeed and naming the line.
func ParseFeedText(text []byte) (*Feed, error) { return parseFeed(bytes.NewReader(text)) }

// errNoNewline is a last line with no newline: the file cut short.
var errNoNewline = errors.New("no newline")

// lineReader gives a file's lines one at a time, each without its
// newline and valid until the next call, in a buffer reused between lines.
type lineReader struct {
	r   *bufio.Reader
	buf []byte
	n   int // the lines given, so the last one's number, from 1
}

// next is the next line; io.EOF at the file's end, errNoNewline where its
// last line has no newline, or the reader's error.
func (lr *lineReader) next() ([]byte, error) {
	lr.buf = lr.buf[:0]
	for {
		s, err := lr.r.ReadSlice('\n')
		switch {
		case err == nil:
			lr.n++
			if len(lr.buf) == 0 {
				return s[:len(s)-1], nil
			}
			lr.buf = append(lr.buf, s[:len(s)-1]...)
			return lr.buf, nil
		case errors.Is(err, bufio.ErrBufferFull):
			lr.buf = append(lr.buf, s...)
		case errors.Is(err, io.EOF):
			if len(s) == 0 && len(lr.buf) == 0 {
				return nil, io.EOF
			}
			return nil, errNoNewline
		default:
			return nil, err
		}
	}
}

// parseFeed is ParseFeedText over a reader, a line at a time.
func parseFeed(r io.Reader) (*Feed, error) {
	bad := func(line int, format string, a ...any) (*Feed, error) {
		return nil, fmt.Errorf("%w: line %d: %s", ErrFeed, line, fmt.Sprintf(format, a...))
	}
	lr := &lineReader{r: bufio.NewReaderSize(r, 64<<10)}
	f := &Feed{byPackage: map[string][]int{}}
	ids := map[string]bool{}
	type pair struct {
		pkg  string
		vuln int
	}
	seen := map[pair]bool{}
	blanks := 0
	for {
		l, err := lr.next()
		switch {
		case errors.Is(err, io.EOF):
			switch {
			case lr.n == 0:
				return bad(0, "empty, or the last line has no newline: cut short")
			case blanks != 2:
				return bad(0, "%d empty lines, not 2", blanks)
			}
			return f, nil
		case errors.Is(err, errNoNewline):
			return bad(lr.n+1, "empty, or the last line has no newline: cut short")
		case err != nil:
			return nil, fmt.Errorf("apt: debsecan: %w", err)
		}
		i := lr.n
		if bytes.IndexByte(l, '\r') >= 0 {
			return bad(i, "a carriage return")
		}
		if i == 1 {
			if string(l) != feedHeader {
				return bad(1, "not %q", feedHeader)
			}
			continue
		}
		if len(l) == 0 {
			blanks++
			switch {
			case blanks > 2:
				return bad(i, "%d empty lines, not 2", blanks)
			case blanks == 1 && len(f.Vulns) == 0:
				return bad(i, "no vulnerability")
			case blanks == 2 && len(f.Entries) == 0:
				return bad(i, "no package")
			}
			continue
		}
		switch blanks {
		case 0:
			id, rest, ok := bytes.Cut(l, []byte{','})
			flags, _, ok2 := bytes.Cut(rest, []byte{','})
			switch {
			case !ok || !ok2:
				return bad(i, "not \"id,flags,description\"")
			case !anyID.Match(id):
				return bad(i, "id %q: not an id", id)
			case len(flags) != 0:
				return bad(i, "%s: flags %q: not empty", id, flags)
			case ids[string(id)]:
				return bad(i, "%s twice", id)
			}
			s := string(id)
			ids[s] = true
			f.Vulns = append(f.Vulns, Vuln{ID: s, Kind: kindOf(s)})
		case 1:
			e, err := f.parseEntry(l)
			if err != nil {
				return bad(i, "%v", err)
			}
			k := pair{e.Package, e.Vuln}
			if seen[k] {
				return bad(i, "%s and %s twice", e.Package, f.Vulns[e.Vuln].ID)
			}
			seen[k] = true
			e.Line = i
			f.byPackage[e.Package] = append(f.byPackage[e.Package], len(f.Entries))
			f.Entries = append(f.Entries, e)
		default:
			src, bins, ok := bytes.Cut(l, []byte{','})
			if !ok || !feedPkg.Match(src) {
				return bad(i, "not \"source,binaries\"")
			}
			for len(bins) > 0 {
				var b []byte
				b, bins, ok = bytes.Cut(bins, []byte{' '})
				if !feedPkg.Match(b) || ok && len(bins) == 0 {
					return bad(i, "%s: binary %q: not a package name", src, b)
				}
			}
			f.Sources++
		}
	}
}

// The flags' values, by position.
var (
	keyFlags     = map[byte]Keyed{'S': KeySource, 'B': KeyBinary, ' ': KeyBlank}
	urgencyFlags = map[byte]Urgency{' ': UrgencyNone, 'L': UrgencyLow, 'M': UrgencyMedium, 'H': UrgencyHigh}
	remoteFlags  = map[byte]Remote{' ': RemoteNo, 'R': RemoteYes, '?': RemoteUnknown}
)

// parseEntry reads one second-block line. The package name is kept once
// for all its lines (byPackage's key); each version is copied out of l.
func (f *Feed) parseEntry(l []byte) (Entry, error) {
	var e Entry
	if n := bytes.Count(l, []byte{','}); n != 4 {
		return e, fmt.Errorf("%d fields, not 5", n+1)
	}
	var p [5][]byte
	rest := l
	for j := range p {
		p[j], rest, _ = bytes.Cut(rest, []byte{','})
	}
	if !feedPkg.Match(p[0]) {
		return e, fmt.Errorf("package %q: not a package name", p[0])
	}
	e.Package = f.name(p[0])
	n, err := strconv.Atoi(string(p[1]))
	if err != nil || n < 0 || n >= len(f.Vulns) || strconv.Itoa(n) != string(p[1]) {
		return e, fmt.Errorf("%s: index %q: not a vulnerability's", p[0], p[1])
	}
	e.Vuln = n
	fl := p[2]
	if len(fl) != 4 {
		return e, fmt.Errorf("%s: flags %q: not 4 characters", p[0], fl)
	}
	var ok bool
	if e.Keyed, ok = keyFlags[fl[0]]; !ok {
		return e, fmt.Errorf("%s: flags %q: key %q", p[0], fl, fl[0])
	}
	if e.Urgency, ok = urgencyFlags[fl[1]]; !ok {
		return e, fmt.Errorf("%s: flags %q: urgency %q", p[0], fl, fl[1])
	}
	if e.Remote, ok = remoteFlags[fl[2]]; !ok {
		return e, fmt.Errorf("%s: flags %q: remote %q", p[0], fl, fl[2])
	}
	switch fl[3] {
	case 'F':
		e.Fixed = true
	case ' ':
	default:
		return e, fmt.Errorf("%s: flags %q: fix %q", p[0], fl, fl[3])
	}
	if len(p[3]) != 0 && !feedVer.Match(p[3]) {
		return e, fmt.Errorf("%s: unstable version %q: not a version", p[0], p[3])
	}
	e.Unstable = string(p[3])
	for o := p[4]; len(o) > 0; {
		var v []byte
		var more bool
		v, o, more = bytes.Cut(o, []byte{' '})
		if !feedVer.Match(v) || more && len(o) == 0 {
			return e, fmt.Errorf("%s: other version %q: not a version", p[0], v)
		}
		e.Other = append(e.Other, string(v))
	}
	return e, nil
}

// name is b as a string, the one already kept where b names a package
// read before.
func (f *Feed) name(b []byte) string {
	if idx, ok := f.byPackage[string(b)]; ok && len(idx) > 0 {
		return f.Entries[idx[0]].Package
	}
	return string(b)
}
