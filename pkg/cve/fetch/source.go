package fetch

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strings"
)

// The hosts asked, and nothing else (_internal/docs/engineering/engine/design-cve.md §4,
// "Fetch and cache"). A URL off this list is refused before any request.
const (
	SecdbHost     = "secdb.alpinelinux.org"
	DebianHost    = "security-tracker.debian.org"
	CanonicalHost = "security-metadata.canonical.com"
)

// hosts is the allowlist.
var hosts = map[string]bool{SecdbHost: true, DebianHost: true, CanonicalHost: true}

// Family is whose data a Source is.
type Family uint8

// The families with a whole-release file. dnf reads the host's own
// updateinfo and fetches nothing.
const (
	Alpine Family = iota + 1 // secdb, per branch
	Debian                   // the debsecan feed, per suite, zlib
	Ubuntu                   // the pkg OVAL, per series, bzip2
)

// File is one file of a Source.
type File uint8

// The files. An Alpine source has three, fetched in this order: last-update
// first, whose epoch dates the two others; Debian and Ubuntu one each.
const (
	SecdbLastUpdate File = iota + 1 // 11 bytes: a Unix epoch, the data's generation time
	SecdbMain                       // v<branch>/main.json
	SecdbCommunity                  // v<branch>/community.json
	Debsecan                        // tracker/debsecan/release/1/<suite>
	OVAL                            // oval/com.ubuntu.<series>.pkg.oval.xml.bz2
)

// The caps, each the most of a file that is read: a larger one is refused
// (TooLarge), never cut. Decompressing is the parsers' (Decompressed).
const (
	MaxLastUpdate = 64
	MaxSecdb      = 1 << 20
	MaxCompressed = 8 << 20
)

// ErrSource is a branch, suite or series that is not one, or a File that is
// not the Source's. It wraps fs.ErrInvalid.
var ErrSource = fmt.Errorf("fetch: not a source: %w", fs.ErrInvalid)

// The patterns a release must match before it goes into a URL. An Alpine
// branch is <major>.<minor> ("3.23", not "v3.23" or "edge"); a Debian suite
// and an Ubuntu series are a codename ("trixie", "resolute").
var (
	branchRE   = regexp.MustCompile(`^[1-9][0-9]?\.[0-9]{1,3}$`)
	codenameRE = regexp.MustCompile(`^[a-z]{3,16}$`)
)

// Source is one release's data: a family and its branch, suite or series,
// which passed its pattern. The zero value is no source.
type Source struct {
	family  Family
	release string
}

// AlpineSource is secdb for branch, "3.23". edge, and anything else, is
// ErrSource.
func AlpineSource(branch string) (Source, error) {
	if !branchRE.MatchString(branch) {
		return Source{}, fmt.Errorf("%w: Alpine branch %q", ErrSource, branch)
	}
	return Source{Alpine, branch}, nil
}

// DebianSource is the debsecan feed for suite, "trixie".
func DebianSource(suite string) (Source, error) {
	if !codenameRE.MatchString(suite) {
		return Source{}, fmt.Errorf("%w: Debian suite %q", ErrSource, suite)
	}
	return Source{Debian, suite}, nil
}

// UbuntuSource is the pkg OVAL file for series, "resolute".
func UbuntuSource(series string) (Source, error) {
	if !codenameRE.MatchString(series) {
		return Source{}, fmt.Errorf("%w: Ubuntu series %q", ErrSource, series)
	}
	return Source{Ubuntu, series}, nil
}

// Family is the source's family.
func (s Source) Family() Family { return s.family }

// Release is the source's branch, suite or series.
func (s Source) Release() string { return s.release }

func (s Source) valid() bool {
	switch s.family {
	case Alpine:
		return branchRE.MatchString(s.release)
	case Debian, Ubuntu:
		return codenameRE.MatchString(s.release)
	}
	return false
}

// Files are the source's files, in the order they are fetched.
func (s Source) Files() []File {
	switch s.family {
	case Alpine:
		return []File{SecdbLastUpdate, SecdbMain, SecdbCommunity}
	case Debian:
		return []File{Debsecan}
	case Ubuntu:
		return []File{OVAL}
	}
	return nil
}

// Has reports whether f is one of the source's files.
func (s Source) Has(f File) bool {
	for _, g := range s.Files() {
		if g == f {
			return true
		}
	}
	return false
}

// URL is f's URL; "" where f is not the source's.
func (s Source) URL(f File) string {
	if !s.valid() || !s.Has(f) {
		return ""
	}
	switch f {
	case SecdbLastUpdate:
		return "https://" + SecdbHost + "/last-update"
	case SecdbMain:
		return "https://" + SecdbHost + "/v" + s.release + "/main.json"
	case SecdbCommunity:
		return "https://" + SecdbHost + "/v" + s.release + "/community.json"
	case Debsecan:
		return "https://" + DebianHost + "/tracker/debsecan/release/1/" + s.release
	case OVAL:
		return "https://" + CanonicalHost + "/oval/com.ubuntu." + s.release + ".pkg.oval.xml.bz2"
	}
	return ""
}

// Name is f's cache file's bare name in the cache directory; "" where f is
// not the source's. last-update is not per branch on the server, but its
// cache is: it dates that branch's files.
func (s Source) Name(f File) string {
	if !s.valid() || !s.Has(f) {
		return ""
	}
	switch f {
	case SecdbLastUpdate:
		return "secdb-v" + s.release + "-last-update"
	case SecdbMain:
		return "secdb-v" + s.release + "-main.json"
	case SecdbCommunity:
		return "secdb-v" + s.release + "-community.json"
	case Debsecan:
		return "debsecan-" + s.release
	case OVAL:
		return "com.ubuntu." + s.release + ".pkg.oval.xml.bz2"
	}
	return ""
}

// capOf is the most of f that is read.
func capOf(f File) int64 {
	switch f {
	case SecdbLastUpdate:
		return MaxLastUpdate
	case SecdbMain, SecdbCommunity:
		return MaxSecdb
	}
	return MaxCompressed
}

// dated reports whether f's generation time is the last-update's (secdb),
// rather than its own.
func dated(f File) bool { return f == SecdbMain || f == SecdbCommunity }

// errNotFile is a cache name and URL that are no source's file.
var errNotFile = errors.New("not a file of any source")

// fileOf is the source and file whose name and URL these are: state.json's
// entries are read back through it, so that one can only name a file a
// Source makes.
func fileOf(name, url string) (Source, File, error) {
	var srcs []Source
	switch {
	case strings.HasPrefix(name, "secdb-v"):
		branch, _, _ := strings.Cut(strings.TrimPrefix(name, "secdb-v"), "-")
		if s, err := AlpineSource(branch); err == nil {
			srcs = append(srcs, s)
		}
	case strings.HasPrefix(name, "debsecan-"):
		if s, err := DebianSource(strings.TrimPrefix(name, "debsecan-")); err == nil {
			srcs = append(srcs, s)
		}
	case strings.HasPrefix(name, "com.ubuntu."):
		series, _, _ := strings.Cut(strings.TrimPrefix(name, "com.ubuntu."), ".")
		if s, err := UbuntuSource(series); err == nil {
			srcs = append(srcs, s)
		}
	}
	for _, s := range srcs {
		for _, f := range s.Files() {
			if s.Name(f) == name && s.URL(f) == url {
				return s, f, nil
			}
		}
	}
	return Source{}, 0, errNotFile
}
