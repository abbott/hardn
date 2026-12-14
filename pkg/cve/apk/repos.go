package apk

import (
	"context"
	"crypto/sha1" // apk's own name for a cached index, not a security use
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
)

// The files read beside the installed database.
const (
	// Repositories is apk's list of repositories; RepositoriesDir holds
	// more of them, as *.list files, on apk-tools 3 [unverified: the
	// fixtures read only Repositories].
	Repositories    = "/etc/apk/repositories"
	RepositoriesDir = "/etc/apk/repositories.d"
	// ArchFile names apk's architecture, used in an index's cached name.
	ArchFile = "/etc/apk/arch"
	// IndexCache holds the cached APKINDEX.<hash>.tar.gz files (ls of
	// alpine323-vm and alpine324-test-116, 2026-12-13).
	IndexCache = "/var/cache/apk"
	// maxSmall bounds each of those small files.
	maxSmall = 64 << 10
)

// Branch returns the secdb branch of versionID, os-release's VERSION_ID:
// "v3.23" for "3.23.6". Anything that is not x.y.z digits, edge's
// "3.25.0_alpha20261001" among them, is not a stable branch: false.
func Branch(versionID string) (string, bool) {
	parts := strings.Split(versionID, ".")
	if len(parts) != 3 {
		return "", false
	}
	for _, p := range parts {
		if p == "" || len(p) > 6 || strings.Trim(p, "0123456789") != "" {
			return "", false
		}
	}
	return "v" + parts[0] + "." + parts[1], true
}

// Repository is one active line of Repositories: Tag the "@tag" it is
// pinned under ("" for none), URL as written, Branch the URL's branch
// segment ("v3.23", "edge", "latest-stable"; "" for a URL with none, a
// local or third-party repository), Name its last segment ("main").
type Repository struct {
	Tag, URL, Branch, Name string
}

// otherBranch is a path segment naming an Alpine branch.
var otherBranch = regexp.MustCompile(`^(v[0-9]+\.[0-9]+|edge|latest-stable)$`)

// ParseRepositories parses a repositories file: blank lines and "#"
// comments skipped, every other line "<url>" or "@<tag> <url>". Any other
// form is an error: what apk installs from is then not established.
func ParseRepositories(data []byte) ([]Repository, error) {
	var out []Repository
	for i, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		var r Repository
		switch {
		case len(f) == 1 && !strings.HasPrefix(f[0], "@"):
			r.URL = f[0]
		case len(f) == 2 && strings.HasPrefix(f[0], "@") && len(f[0]) > 1 && !strings.HasPrefix(f[1], "@"):
			r.Tag, r.URL = f[0][1:], f[1]
		default:
			return nil, fmt.Errorf("apk: repositories: line %d: %q: %w", i+1, l, detect.ErrUnrecognised)
		}
		if !printable(r.URL) {
			return nil, fmt.Errorf("apk: repositories: line %d: %w", i+1, detect.ErrUnrecognised)
		}
		r.Branch, r.Name = branchOf(r.URL)
		out = append(out, r)
	}
	return out, nil
}

// branchOf reads an Alpine repository URL, <mirror>/<branch>/<repo>: the
// segment before the last is the branch where it names one. A branch named
// anywhere else in the URL is returned too, with no Name, so that it is
// never taken for no branch.
func branchOf(u string) (branch, name string) {
	if _, rest, ok := strings.Cut(u, "://"); ok {
		u = rest
		if i := strings.IndexByte(u, '/'); i >= 0 {
			u = u[i:]
		} else {
			u = ""
		}
	}
	segs := strings.FieldsFunc(u, func(r rune) bool { return r == '/' })
	if n := len(segs); n >= 2 && otherBranch.MatchString(segs[n-2]) {
		return segs[n-2], segs[n-1]
	}
	for _, s := range segs {
		if otherBranch.MatchString(s) {
			return s, ""
		}
	}
	return "", ""
}

// ReadRepositories reads Repositories and each *.list in RepositoriesDir,
// where that directory exists. It changes nothing.
func ReadRepositories(ctx context.Context, sys host.System) ([]Repository, error) {
	out, err := readRepoFile(ctx, sys, Repositories)
	if err != nil {
		return nil, err
	}
	entries, err := sys.ReadDir(ctx, RepositoriesDir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return out, nil
	case err != nil:
		return nil, fmt.Errorf("apk: %w", err)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".list") {
			continue
		}
		more, err := readRepoFile(ctx, sys, path.Join(RepositoriesDir, e.Name()))
		if err != nil {
			return nil, err
		}
		out = append(out, more...)
	}
	return out, nil
}

func readRepoFile(ctx context.Context, sys host.System, name string) ([]Repository, error) {
	data, err := sys.ReadFile(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("apk: %w", err)
	}
	if len(data) > maxSmall {
		return nil, fmt.Errorf("apk: %s: over %d bytes: %w", name, maxSmall, detect.ErrUnrecognised)
	}
	return ParseRepositories(data)
}

// indexName is the name apk caches repo's index under in IndexCache:
// APKINDEX.<the first 4 bytes of the SHA-1 of "<url>/<arch>/APKINDEX.tar.gz",
// in hex>.tar.gz. Checked against both lab hosts' caches on 2026-12-13
// (v3.23 and v3.24, main and community, x86_64); a URL written with a
// trailing slash is [unverified].
func indexName(url, arch string) string {
	sum := sha1.Sum([]byte(url + "/" + arch + "/APKINDEX.tar.gz"))
	return "APKINDEX." + hex.EncodeToString(sum[:4]) + ".tar.gz"
}

var indexFile = regexp.MustCompile(`^APKINDEX\.[0-9a-f]{8}\.tar\.gz$`)

// Lists is the package lists' state: Oldest the modification time of the
// oldest cached index in IndexCache that counts (zero for none); Missing
// the URLs of active network repositories with no cached index; Arch read
// from ArchFile, "" where it is not read or not a name (the arch unknown);
// Network whether repos has an active network repository. A local
// repository's index is read where it is, not cached.
type Lists struct {
	Oldest  time.Time
	Missing []string
	Arch    string
	Network bool
}

// network is whether r is fetched, and so has its index cached.
func network(r Repository) bool { return strings.Contains(r.URL, "://") }

// ReadLists reads IndexCache and ArchFile for repos. With the arch known,
// only the indexes of repos' network repositories count toward Oldest, by
// indexName: a removed repository's leftover index is not this host's
// lists; Missing names those with none. With the arch unknown, every
// cached index counts, and Missing is not established (nil). It changes
// nothing.
func ReadLists(ctx context.Context, sys host.System, repos []Repository) (Lists, error) {
	var l Lists
	entries, err := sys.ReadDir(ctx, IndexCache)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return l, fmt.Errorf("apk: %w", err)
	}
	cached := map[string]time.Time{}
	for _, e := range entries {
		if !indexFile.MatchString(e.Name()) {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			return l, fmt.Errorf("apk: %w", err)
		}
		if fi.Mode().IsRegular() {
			cached[e.Name()] = fi.ModTime()
		}
	}
	count := func(t time.Time) {
		if l.Oldest.IsZero() || t.Before(l.Oldest) {
			l.Oldest = t
		}
	}
	for _, r := range repos {
		l.Network = l.Network || network(r)
	}
	if arch, err := sys.ReadFile(ctx, ArchFile); err == nil && len(arch) <= maxSmall {
		if a := strings.TrimSpace(string(arch)); pkgName.MatchString(a) {
			l.Arch = a
		}
	}
	if l.Arch == "" {
		for _, t := range cached {
			count(t)
		}
		return l, nil
	}
	for _, r := range repos {
		if !network(r) {
			continue
		}
		if t, ok := cached[indexName(r.URL, l.Arch)]; ok {
			count(t)
		} else {
			l.Missing = append(l.Missing, r.URL)
		}
	}
	return l, nil
}
