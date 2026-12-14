package apt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strings"
	"time"

	"github.com/abbott/hardn/pkg/cve/deb"
	"github.com/abbott/hardn/pkg/host"
)

// ListsDir is where apt keeps the package lists it fetched; ListsPartial
// the directory apt fetches them into.
const (
	ListsDir     = "/var/lib/apt/lists"
	ListsPartial = ListsDir + "/partial"
)

// ListFile is the InRelease file of one suite of the vendor's in use.
type ListFile struct {
	// Name is the file's name in ListsDir.
	Name string
	// URI and Suite are the index's, as apt-cache policy prints them.
	URI, Suite string
	// ModTime is the file's modification time. apt sets it to the
	// server's Last-Modified, not to the time it checked: on deb13-vm,
	// 2026-12-13, every list's mtime has zero nanoseconds, and trixie's
	// InRelease reads 2026-11-21, the point release's, on a host whose
	// lists apt refreshed on 2026-12-13. It is no list's age: Lists.Checked
	// is.
	ModTime time.Time
	// ValidUntil is the file's "Valid-Until:" field, zero where it has
	// none: deb13-vm's trixie-security and trixie-updates have one, a week
	// after their Date; trixie's and every Ubuntu suite recorded have none
	// (aptage, deb13-vm, ubu2204-test-123, ubuntu26-vm, 2026-12-13).
	ValidUntil time.Time
}

// CheckedFrom is where Lists.Checked was read.
type CheckedFrom uint8

// The places. The zero value is none: Checked is zero.
const (
	// CheckedPartial: ListsPartial's mtime.
	CheckedPartial CheckedFrom = iota + 1
	// CheckedListsDir: ListsDir's mtime, ListsPartial not being a
	// directory.
	CheckedListsDir
)

// Lists is the package lists' state for the vendor's suites in use.
type Lists struct {
	// Files holds one ListFile a suite found, in the order of the package
	// files.
	Files []ListFile
	// Checked is when apt last refreshed its lists: ListsPartial's mtime,
	// else ListsDir's; zero where neither is a directory. apt updates
	// both on each update: on deb13-vm, ubu2204-test-123 and ubuntu26-vm
	// (aptage, 2026-12-13) the two are equal, 1.0, 8.6 and 8.1 s before
	// /var/lib/apt/periodic/update-stamp, and on the two Ubuntu hosts
	// within 7 ms of update-success-stamp, while the InRelease mtimes are
	// the servers' (ListFile.ModTime).
	Checked time.Time
	// From is where Checked was read.
	From CheckedFrom
	// ValidUntil is the earliest of Files' ValidUntil, zero where none has
	// one: past it, apt itself refuses the list as expired, so the caller
	// treats the lists as stale.
	ValidUntil time.Time
	// Missing holds the InRelease names expected and not found, a regular
	// file, in ListsDir. Each leaves that suite's state unknown.
	Missing []string
	// Unread holds the InRelease names whose Valid-Until is not known: the
	// field twice, cut, or not in the form validUntilLayout reads. Each
	// leaves that suite's expiry unknown.
	Unread []string
}

// validUntilLayout is the one form of "Valid-Until:" read: RFC 1123 in
// UTC, as deb13-vm's lists have it ("Sat, 19 Dec 2026 15:52:40 UTC").
// Another form, "+0000" or a day not zero-padded, is Unread.
const validUntilLayout = "Mon, 02 Jan 2006 15:04:05 UTC"

// parseValidUntil reads a Valid-Until value in validUntilLayout, refusing
// any text that does not format back to itself.
func parseValidUntil(s string) (time.Time, bool) {
	t, err := time.Parse(validUntilLayout, s)
	if err != nil || t.Format(validUntilLayout) != s {
		return time.Time{}, false
	}
	return t, true
}

// readValidUntil scans the InRelease file name for its release
// paragraph's "Valid-Until:" field: the paragraph after the clearsign
// armour's header lines where the file starts with one, up to its first
// empty line or the signature. ok is false where the field is there twice,
// cut, or not in validUntilLayout; the zero time with ok is no field.
func readValidUntil(ctx context.Context, sys host.System, name string) (t time.Time, ok bool, err error) {
	const armour, signature = "-----BEGIN PGP SIGNED MESSAGE-----", "-----BEGIN PGP SIGNATURE-----"
	field := []byte("valid-until:")
	ok = true
	n, inArmour, found := 0, false, false
	_, err = sys.ScanLines(ctx, name, func(l host.Line) bool {
		n++
		text := l.Text
		switch {
		case n == 1 && string(text) == armour:
			inArmour = true
			return true
		case inArmour:
			inArmour = len(text) != 0
			return true
		case len(text) == 0, string(text) == signature:
			return false
		case len(text) < len(field) || !bytes.EqualFold(text[:len(field)], field):
			return true
		}
		if found || l.Cut {
			ok = false
			return false
		}
		found = true
		t, ok = parseValidUntil(strings.TrimSpace(string(text[len(field):])))
		return ok
	})
	if err != nil {
		return time.Time{}, false, err
	}
	if !ok {
		t = time.Time{}
	}
	return t, ok, nil
}

// readChecked is Lists.Checked and From: ListsPartial's mtime where it is
// a directory, else ListsDir's. Neither, it is zero, no error.
func readChecked(ctx context.Context, sys host.System) (time.Time, CheckedFrom, error) {
	for _, c := range []struct {
		dir  string
		from CheckedFrom
	}{{ListsPartial, CheckedPartial}, {ListsDir, CheckedListsDir}} {
		fi, err := sys.Lstat(ctx, c.dir)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return time.Time{}, 0, fmt.Errorf("apt: %w", err)
		case fi.IsDir() && !fi.ModTime().IsZero():
			return fi.ModTime(), c.from, nil
		}
	}
	return time.Time{}, 0, nil
}

// scheme is a URI's "access:" prefix, which apt leaves out of a list's
// name.
var scheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)

// quoted are the characters apt quotes as "%xx" in a list's name, beside
// "%", blanks, control characters and bytes above 0x7E (apt's
// URItoFileName and QuoteString, as recalled [unverified beyond the two
// forms recorded]).
const quoted = "\\|{}[]<>\"^~_=!@#$%&*"

// InReleaseName is the name in ListsDir of the InRelease file of an index
// apt-cache policy prints as uri and suite: uri without its scheme and
// user, then "dists/<suite>/InRelease", quoted as apt quotes it, each "/"
// made "_". The two forms recorded match: "mirror+file:/etc/apt/mirrors/
// debian.list" and "trixie" give "_etc_apt_mirrors_debian.list_dists_
// trixie_InRelease" (deb13-vm), "http://security.ubuntu.com/ubuntu" and
// "jammy-security" give "security.ubuntu.com_ubuntu_dists_jammy-security_
// InRelease" (ubu2204-test-123).
func InReleaseName(uri, suite string) string {
	rest := scheme.ReplaceAllString(uri, "")
	if r, ok := strings.CutPrefix(rest, "//"); ok {
		auth, path, _ := strings.Cut(r, "/")
		if i := strings.LastIndexByte(auth, '@'); i >= 0 {
			auth = auth[i+1:]
		}
		rest = auth + "/" + path
	}
	if !strings.HasSuffix(rest, "/") {
		rest += "/"
	}
	rest += "dists/" + suite + "/InRelease"
	var b strings.Builder
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		switch {
		case c == '/':
			b.WriteByte('_')
		case c <= 0x20, c >= 0x7F, strings.IndexByte(quoted, c) >= 0:
			fmt.Fprintf(&b, "%%%02x", c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// ReadLists reads ListsDir for the suites of v's origins among files
// (ReadPackageFiles): each index whose Release o= is v's, one InRelease a
// URI and suite, its mtime and its Valid-Until; and when apt last
// refreshed the lists (Lists.Checked). A missing ListsDir leaves every
// suite Missing and Checked zero. It changes nothing.
func ReadLists(ctx context.Context, sys host.System, files deb.PackageFiles, v Vendor) (Lists, error) {
	var l Lists
	entries, err := sys.ReadDir(ctx, ListsDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return l, fmt.Errorf("apt: %w", err)
	}
	if l.Checked, l.From, err = readChecked(ctx, sys); err != nil {
		return l, err
	}
	have := map[string]fs.DirEntry{}
	for _, e := range entries {
		have[e.Name()] = e
	}
	seen := map[string]bool{}
	for _, f := range files {
		if f.Index.Kind != deb.FromIndex || !v.vendors(f.Release.Origin) {
			continue
		}
		name := InReleaseName(f.Index.URI, f.Index.Suite)
		if seen[name] {
			continue
		}
		seen[name] = true
		e, ok := have[name]
		if !ok || !e.Type().IsRegular() {
			l.Missing = append(l.Missing, name)
			continue
		}
		fi, err := e.Info()
		if err != nil {
			return l, fmt.Errorf("apt: %s: %w", name, err)
		}
		vu, ok, err := readValidUntil(ctx, sys, ListsDir+"/"+name)
		if err != nil {
			return l, fmt.Errorf("apt: %s: %w", name, err)
		}
		if !ok {
			l.Unread = append(l.Unread, name)
		}
		l.Files = append(l.Files, ListFile{Name: name, URI: f.Index.URI, Suite: f.Index.Suite, ModTime: fi.ModTime(), ValidUntil: vu})
		if !vu.IsZero() && (l.ValidUntil.IsZero() || vu.Before(l.ValidUntil)) {
			l.ValidUntil = vu
		}
	}
	return l, nil
}
