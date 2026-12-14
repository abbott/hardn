// Package dnf reads the security advisories dnf's cache holds for updates
// on Rocky Linux, AlmaLinux, Oracle Linux and RHEL: each advisory with its
// CVE ids, the packages that fix them and dnf's severity label, and when
// the enabled repositories' package lists were last checked with their
// mirrors. It is the dnf reader of the applicable-CVEs check
// (_internal/docs/engineering/engine/design-cve.md, unit U3).
//
// It only reads. Every dnf command runs with -C, from the cache as it is:
// no network request, no refresh, no write. It returns typed values and no
// wording: which states and ages are shown, and how, is the caller's.
//
// A hidden CVE is the failure the reader is built against: output it does
// not know, a line that does not parse, two reads that disagree or a cache
// that changes while it reads make the whole Result Unknown with the
// reason, never a shorter list. Read marks the advisories that name kernel
// packages; ReadKernels (kernel.go, U8) reads the running kernel and
// compares it, with rpm's version order (rpmver.go).
//
// What the fixtures showed, ten hosts, 2026-12-13 (testdata/README):
//   - --with-cve alone is not enough: on Oracle it prints the CVE lines
//     only, never the ELSA id, so the advisory comes from the plain list,
//     joined on the package (join).
//   - When the lists were last checked is the mtime of each enabled
//     repository's primary metadata file in dnf's cache: dnf (libdnf)
//     resets it at each check with the mirror, and it matched "dnf
//     repolist -v"'s "(last: ...)" on every host. repomd.xml's mtime is
//     when the metadata last changed, days earlier for a quiet repository
//     (extras on rocky10-test-110: 18 days), so it is not used.
//   - The advisories come from each repository's updateinfo metadata, a
//     file beside primary that the repository's repomd.xml declares:
//     Rocky, Alma, Oracle and RHEL's repositories hold one in the cache,
//     except Rocky and Alma's extras, whose repomd.xml declares none
//     (rocky9-test-113, alma10-test-112, 2026-12-14). Its mtime is when it
//     was downloaded, not reset at each check.
//   - CentOS Stream's lists are empty: it publishes no advisories.
//   - After "dnf clean all" (rocky9-test-113, 2026-12-14), both dnf -C
//     repolist -v and the lists exit 1 with "Error: Cache-only enabled but
//     no cache for '<id>'" on stderr: NoLists.
package dnf

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/packages"
)

// State is what the reader established.
type State uint8

// The states.
const (
	// Unknown: nothing is established; Result.Err says why.
	Unknown State = iota
	// Listed: dnf's list was read whole. Result.Advisories is every
	// security advisory with an update, none when it is empty.
	Listed
	// NoLists: an enabled repository has no package lists in dnf's cache
	// (dnf makecache has not run): no primary file, an updateinfo file its
	// repomd.xml declares and the cache lacks, or dnf's own "no cache"
	// refusal. Nothing was listed.
	NoLists
	// NotCovered: CentOS Stream, which publishes no advisories. Nothing
	// was run.
	NotCovered
	// NoRepos: dnf has no enabled repository (packages.ErrNoRepos's case:
	// an unregistered RHEL host): dnf -C repolist -v exited 0 and printed
	// its cachedir line on stdout and no repository. Nothing was listed.
	NoRepos
)

// Errors behind an Unknown Result, testable with errors.Is. Output not in
// a form the reader knows is detect.ErrUnrecognised; a command that failed
// is its error (*host.ExitError).
var (
	// ErrInconsistent: the two reads of the list disagree.
	ErrInconsistent = errors.New("dnf's two lists disagree")
	// ErrChanged: dnf's cache was refreshed while the reader read it.
	ErrChanged = errors.New("dnf's cache changed during the read")
	// ErrTooLarge: dnf printed more than the reader takes.
	ErrTooLarge = errors.New("dnf's output is over the reader's limit")
	// ErrNotDnf: the distribution is not one the reader covers.
	ErrNotDnf = errors.New("not a dnf distribution")
)

// Advisory is one security advisory with an update for this host.
type Advisory struct {
	// ID is dnf's advisory id (RLSA-2026:58572, ELSA-2026-60226-0).
	ID string
	// Severity is dnf's label as printed: "Important/Sec.", and
	// "Unknown/Sec." for a severity dnf has no label for.
	Severity string
	// CVEs are the CVE ids fixed by the packages, sorted, none when the
	// advisory cites none.
	CVEs []string
	// Packages are the packages that fix them, in dnf's order.
	Packages []NEVRA
	// Kernel: a package is a kernel package (IsKernel).
	Kernel bool
	// Shared: every package of the advisory is named by another advisory
	// too, so CVEs may hold some of another advisory's; each is still
	// fixed by these packages (join).
	Shared bool
}

// Repo is an enabled repository and when its package lists were last
// checked with its mirror: zero when it has none.
type Repo struct {
	ID      string
	Checked time.Time
}

// Result is what Read established.
type Result struct {
	State State
	Err   error // Unknown's reason
	// Advisories: Listed's advisories, in dnf's order.
	Advisories []Advisory
	// Repos are the enabled repositories, as read (Listed, NoLists); none
	// for NoLists when dnf -C repolist -v itself refused.
	Repos []Repo
	// Checked is the oldest Repos' Checked, the lists' age (Listed).
	Checked time.Time
	// Ignored counts the CVE ids --with-cve printed only for packages no
	// security advisory names: fixes dnf types bugfix or enhancement,
	// which the security list leaves out, and so does the reader.
	Ignored int

	// stamps are the cache files Read read and their mtimes (Listed), for
	// ReadKernels to refuse a refresh after Read.
	stamps []stamp
}

// noWait makes dnf exit 200 where another program's dnf holds its lock,
// rather than wait for it (packages.DnfNoWait). The refusal is a non-zero
// exit: Unknown, never an empty list. hardn's own dnf commands never meet
// on it: each read holds hardn's own dnf lock while it runs
// (packages.LockDnf).
const noWait = packages.DnfNoWait

// The commands, after "dnf". -q leaves the lists alone on stdout.
var (
	repolistArgs = []string{"-C", noWait, "repolist", "-v"}
	listArgs     = []string{"-C", noWait, "-q", "updateinfo", "list", "--updates", "--security"}
	cveArgs      = []string{"-C", noWait, "-q", "updateinfo", "list", "--updates", "--security", "--with-cve"}
)

// errNoCache is dnf's "no cache" refusal (noCache), which Read turns into
// NoLists.
var errNoCache = errors.New("dnf has no cache for a repository")

// noCacheRE is the stderr dnf -C prints, exiting 1, when an enabled
// repository has no cache: repolist -v and updateinfo list alike, on
// rocky9-test-113 after "dnf clean all" (testdata/rocky9-nocache-*).
var noCacheRE = regexp.MustCompile(`^Error: Cache-only enabled but no cache for '([^'\n]*)'\n?$`)

// noCache reports whether a dnf command's result is the "no cache"
// refusal: exit 1 and that line alone on stderr. Any other failure is not.
func noCache(res host.Result, err error) bool {
	var exit *host.ExitError
	if !errors.As(err, &exit) || exit.ExitCode != 1 {
		return false
	}
	m := noCacheRE.FindSubmatch(res.Stderr)
	return m != nil && validRepo.Match(m[1])
}

// Read reads the advisories with an update on a host of distribution d,
// through sys. It changes nothing. CentOS Stream is NotCovered; a
// distribution that is not EL is Unknown with ErrNotDnf.
//
// The reads, in order: dnf -C repolist -v, for the enabled repositories
// and dnf's cache directory; the cache, for each repository's lists
// (primary, and the updateinfo file its repomd.xml declares); then the
// plain list, the --with-cve list unless the plain one is empty, and the
// cache again, to refuse a refresh between the reads. Each list is read
// with host.RunQuietBounded (readList): the run log records its output as
// byte counts, and a read past listLimit or maxOutput is Unknown. The
// --updates lists are 157 KB to 1.1 MB on the fixtures' hosts.
//
// The list is what the host's repositories would install, as dnf sees
// them: an update dnf's own filters hold back (exclude= in dnf.conf or a
// .repo file, a versionlock entry) is not listed, and its advisory with
// it. Such an update is not available on this host, by the design's rule;
// the reader does not look for the filters.
func Read(ctx context.Context, sys host.System, d detect.Distro) Result {
	switch {
	case d == detect.DistroCentOS:
		return Result{State: NotCovered}
	case !d.EL():
		return unknown(fmt.Errorf("distribution %q: %w", d, ErrNotDnf))
	}
	res, err := packages.RunLocked(ctx, ctx, sys, append([]string{"dnf"}, repolistArgs...))
	if noCache(res, err) {
		return Result{State: NoLists}
	}
	if err != nil {
		return unknown(fmt.Errorf("dnf %s: %w", strings.Join(repolistArgs, " "), err))
	}
	cachedir, ids, err := parseRepolist(res)
	if err != nil {
		return unknown(fmt.Errorf("dnf %s: %w", strings.Join(repolistArgs, " "), err))
	}
	if len(ids) == 0 {
		return Result{State: NoRepos}
	}
	repos, stamps, err := readCache(ctx, sys, cachedir, ids)
	if err != nil {
		return unknown(err)
	}
	r := Result{State: Listed, Repos: repos, stamps: stamps}
	for _, rp := range repos {
		if rp.Checked.IsZero() {
			return Result{State: NoLists, Repos: repos}
		}
		if r.Checked.IsZero() || rp.Checked.Before(r.Checked) {
			r.Checked = rp.Checked
		}
	}
	plain, err := readList(ctx, sys, listArgs)
	if errors.Is(err, errNoCache) {
		return Result{State: NoLists, Repos: repos}
	}
	if err != nil {
		return unknown(err)
	}
	var withCVE []line
	if len(plain) > 0 {
		withCVE, err = readList(ctx, sys, cveArgs)
		if errors.Is(err, errNoCache) {
			return Result{State: NoLists, Repos: repos}
		}
		if err != nil {
			return unknown(err)
		}
	}
	if err := checkStamps(ctx, sys, stamps); err != nil {
		return unknown(err)
	}
	if r.Advisories, r.Ignored, err = join(plain, withCVE); err != nil {
		return unknown(fmt.Errorf("dnf: %w", err))
	}
	return r
}

func unknown(err error) Result { return Result{State: Unknown, Err: err} }

// checkStamps refuses a cache whose files changed since stamps were taken:
// ErrChanged.
func checkStamps(ctx context.Context, sys host.System, stamps []stamp) error {
	for _, s := range stamps {
		fi, err := sys.Stat(ctx, s.file)
		if err != nil {
			return fmt.Errorf("dnf: %w", err)
		}
		if !fi.ModTime().Equal(s.mtime) {
			return fmt.Errorf("dnf: %s: %w", s.file, ErrChanged)
		}
	}
	return nil
}

// The bounds of each updateinfo list read (host.RunQuietBounded): its time,
// limit then grace, and its output, stdout and stderr together, maxOutput
// (list.go). The largest lists recorded are the --installed --with-cve
// form's, 187 KB to 2.4 MB on five hosts (testdata/README). Variables so a
// test can shorten them.
var (
	listLimit = 120 * time.Second
	listGrace = 5 * time.Second
)

// runList runs dnf with args, bounded as readList says, holding hardn's
// own dnf lock, waited for with ctx before the run's bound.
func runList(ctx context.Context, sys host.System, args []string) (host.Result, error) {
	unlock, err := packages.LockDnf(ctx)
	if err != nil {
		return host.Result{}, err
	}
	defer unlock()
	return host.RunQuietBounded(ctx, sys, listLimit, listGrace, maxOutput, "dnf", args...)
}

// readList runs dnf with args, a list, and splits its stdout. The run is
// host.RunQuietBounded's: the run log records the output as byte counts,
// and output past maxOutput (host.ErrOutputLimit), a run past listLimit
// (context.DeadlineExceeded) or a System that cannot run quietly
// (host.ErrNotQuiet) is an error wrapping that one, never a list. It must
// exit 0 with nothing on stderr: -q leaves stderr empty on every fixture's
// host, so a warning there (a repository skipped, say) is refused. dnf's
// "no cache" refusal is errNoCache.
func readList(ctx context.Context, sys host.System, args []string) ([]line, error) {
	cmd := "dnf " + strings.Join(args, " ")
	res, err := runList(ctx, sys, args)
	switch {
	case noCache(res, err):
		return nil, fmt.Errorf("%s: %w", cmd, errNoCache)
	case err != nil:
		return nil, fmt.Errorf("%s: %w", cmd, err)
	case len(res.Stderr) > 0:
		return nil, fmt.Errorf("%s: printed %q on stderr: %w", cmd, clip(strings.TrimSpace(string(res.Stderr))), detect.ErrUnrecognised)
	}
	lines, err := splitList(res.Stdout)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", cmd, err)
	}
	return lines, nil
}

// repolist -v's lines the reader takes; it ignores the rest, which dnf's
// plugins add to (RHEL's "Updating Subscription Management
// repositories.").
var (
	repoIDRE   = regexp.MustCompile(`^Repo-id +: (.*)$`)
	validRepo  = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,100}$`)
	cachedirRE = regexp.MustCompile(`^cachedir: (.*)$`)
)

// parseRepolist reads dnf -C repolist -v: dnf's cache directory, its
// "cachedir: " line, and the enabled repositories, one "Repo-id : <id>"
// line each (every fixture's host, dnf 4.14 and 4.20). No enabled
// repository is taken only from positive evidence: the cachedir line on
// stdout (where rocky9-test-113 prints it) and no "Repo-" line at all
// [unverified: no fixture host had none]; empty or other output is not a
// form it knows. "Repo-" lines with no Repo-id, or a cache directory not
// named once, are not either. Both streams are read, each on its own.
func parseRepolist(res host.Result) (cachedir string, ids []string, err error) {
	repoLines := 0
	onStdout := false
	for i, out := range [][]byte{res.Stdout, res.Stderr} {
		for _, l := range strings.Split(string(out), "\n") {
			if m := cachedirRE.FindStringSubmatch(l); m != nil {
				if cachedir != "" || !path.IsAbs(m[1]) || path.Clean(m[1]) != m[1] {
					return "", nil, fmt.Errorf("cachedir line %q: %w", clip(l), detect.ErrUnrecognised)
				}
				cachedir = m[1]
				onStdout = i == 0
			}
			if strings.HasPrefix(l, "Repo-") {
				repoLines++
			}
			if m := repoIDRE.FindStringSubmatch(l); m != nil {
				if !validRepo.MatchString(m[1]) {
					return "", nil, fmt.Errorf("repository id %q: %w", clip(m[1]), detect.ErrUnrecognised)
				}
				ids = append(ids, m[1])
			}
		}
	}
	switch {
	case repoLines > 0 && len(ids) == 0:
		return "", nil, fmt.Errorf("repository lines and no Repo-id: %w", detect.ErrUnrecognised)
	case len(ids) > 0 && cachedir == "":
		return "", nil, fmt.Errorf("no cachedir line: %w", detect.ErrUnrecognised)
	case len(ids) == 0 && !onStdout:
		return "", nil, fmt.Errorf("no repository and no cachedir line on stdout: %w", detect.ErrUnrecognised)
	}
	return cachedir, ids, nil
}

// The cache's names (every fixture's host): a repository's directory is
// "<id>-<16 hex digits>" (libdnf's hash of its URL), its lists under
// repodata/, the primary file "<hex digest>-primary.xml" with gz (Rocky,
// Alma, Oracle, RHEL) or zst (CentOS Stream) after it.
var (
	hashRE    = regexp.MustCompile(`^[0-9a-f]{16}$`)
	primaryRE = regexp.MustCompile(`^([0-9a-f]{32,128}-)?primary\.xml(\.(gz|zst|xz|bz2))?$`)
)

// stamp is a cache file and its mtime as first read, checked again after
// the lists.
type stamp struct {
	file  string
	mtime time.Time
}

// readCache finds each enabled repository's primary metadata file under
// cachedir, and its mtime: when dnf last checked the repository with its
// mirror. A repository with no directory, no repodata or no primary file
// has no lists (Checked zero); so has one whose repomd.xml declares an
// updateinfo file the cache lacks. Two directories for one id (left by a
// changed URL) or two primary files are a cache the reader does not know:
// it cannot tell which one dnf reads; nor is a primary file with no
// repomd.xml beside it. stamps are the primary and updateinfo files read.
func readCache(ctx context.Context, sys host.System, cachedir string, ids []string) (repos []Repo, stamps []stamp, err error) {
	entries, err := sys.ReadDir(ctx, cachedir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		entries = nil
	case err != nil:
		return nil, nil, fmt.Errorf("dnf: %w", err)
	}
	for _, id := range ids {
		rp := Repo{ID: id}
		var dirs []string
		for _, e := range entries {
			hash, ok := strings.CutPrefix(e.Name(), id+"-")
			if ok && e.IsDir() && hashRE.MatchString(hash) {
				dirs = append(dirs, path.Join(cachedir, e.Name()))
			}
		}
		if len(dirs) > 1 {
			return nil, nil, fmt.Errorf("dnf: %s: two cache directories for %s: %w", cachedir, id, detect.ErrUnrecognised)
		}
		if len(dirs) == 1 {
			st, err := lists(ctx, sys, dirs[0])
			if err != nil {
				return nil, nil, err
			}
			if st != nil {
				rp.Checked = st[0].mtime
				stamps = append(stamps, st...)
			}
		}
		repos = append(repos, rp)
	}
	return repos, stamps, nil
}

// lists reads a repository's cache directory dir: its primary file, then
// the updateinfo file its repomd.xml declares, if any. stamps are those
// files, primary first; none when the lists are not all there.
func lists(ctx context.Context, sys host.System, dir string) (stamps []stamp, err error) {
	repodata := path.Join(dir, "repodata")
	file, err := primary(ctx, sys, repodata)
	if err != nil || file == "" {
		return nil, err
	}
	fi, err := sys.Stat(ctx, file)
	if err != nil {
		return nil, fmt.Errorf("dnf: %w", err)
	}
	stamps = append(stamps, stamp{file, fi.ModTime()})
	info, err := declaredUpdateinfo(ctx, sys, dir)
	if err != nil || info == "" {
		return stamps, err
	}
	fi, err = sys.Stat(ctx, info)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("dnf: %w", err)
	case !fi.Mode().IsRegular():
		return nil, fmt.Errorf("dnf: %s is not a regular file: %w", info, detect.ErrUnrecognised)
	}
	return append(stamps, stamp{info, fi.ModTime()}), nil
}

// maxRepomd bounds the repomd.xml the reader takes: the fixtures' hosts'
// are 2.1 to 4.9 KB.
const maxRepomd = 1 << 20

// declaredUpdateinfo is the path of the updateinfo file the repomd.xml of
// the repository's cache directory dir declares, "" when it declares none
// (Rocky's extras). A repomd.xml missing beside a primary file, over
// maxRepomd or not in parseRepomd's form is refused.
func declaredUpdateinfo(ctx context.Context, sys host.System, dir string) (string, error) {
	name := path.Join(dir, "repodata", "repomd.xml")
	var data []byte
	err := sys.ReadAtNoFollow(ctx, name, func(r io.ReaderAt, fi fs.FileInfo) error {
		size := fi.Size()
		if size > maxRepomd {
			return fmt.Errorf("%s: %d bytes, over %d: %w", name, size, maxRepomd, ErrTooLarge)
		}
		data = make([]byte, size)
		if n, err := r.ReadAt(data, 0); int64(n) < size {
			return fmt.Errorf("%s: read %d of %d bytes: %w", name, n, size, err)
		}
		return nil
	})
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", fmt.Errorf("dnf: %s: a primary file and no repomd.xml: %w", dir, detect.ErrUnrecognised)
	case err != nil:
		return "", fmt.Errorf("dnf: %w", err)
	}
	href, err := parseRepomd(data)
	if err != nil || href == "" {
		if err != nil {
			err = fmt.Errorf("dnf: %s: %w", name, err)
		}
		return "", err
	}
	return path.Join(dir, href), nil
}

// repomd.xml as createrepo writes it (the reader takes only each data
// element's type and location href):
//
//	<repomd xmlns="http://linux.duke.edu/metadata/repo" ...>
//	  <data type="updateinfo">
//	    <location href="repodata/<digest>-updateinfo.xml.gz"/>
//	    ...
//
// Every cached repomd.xml of rocky9-test-113, alma10-test-112,
// oracle9-test-117 and rhel10-test-114 (2026-12-14, testdata/repomd-*) is
// in this namespace, its updateinfo href is that form and names the file
// ls shows beside it, and the extras repositories of Rocky and Alma
// declare no updateinfo. Oracle puts the data elements in another order,
// updateinfo before primary; RHEL adds a productid data element whose
// href is "repodata/<uuid>".
const repoNS = "http://linux.duke.edu/metadata/repo"

// hrefRE is an updateinfo location: one file under repodata/.
var hrefRE = regexp.MustCompile(`^repodata/[A-Za-z0-9][A-Za-z0-9._-]{0,254}$`)

type repomdDoc struct {
	XMLName xml.Name `xml:"repomd"`
	Data    []struct {
		Type     string `xml:"type,attr"`
		Location []struct {
			Href string `xml:"href,attr"`
		} `xml:"location"`
	} `xml:"data"`
}

// parseRepomd reads repomd.xml, strict XML with nothing but white space
// after the root, and returns the updateinfo data's location href, ""
// when there is none. A root that is not repomd in createrepo's
// namespace, a data element with no type, or an updateinfo one with not
// one location, a location not under repodata/, or two of them, is
// refused with detect.ErrUnrecognised.
func parseRepomd(data []byte) (string, error) {
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = true
	var doc repomdDoc
	if err := d.Decode(&doc); err != nil {
		return "", fmt.Errorf("%v: %w", err, detect.ErrUnrecognised)
	}
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("%v: %w", err, detect.ErrUnrecognised)
		}
		if cd, ok := tok.(xml.CharData); !ok || len(bytes.TrimSpace(cd)) > 0 {
			return "", fmt.Errorf("content after </repomd>: %w", detect.ErrUnrecognised)
		}
	}
	if doc.XMLName.Space != repoNS {
		return "", fmt.Errorf("root in namespace %q: %w", clip(doc.XMLName.Space), detect.ErrUnrecognised)
	}
	href := ""
	for _, dt := range doc.Data {
		switch {
		case dt.Type == "":
			return "", fmt.Errorf("data with no type: %w", detect.ErrUnrecognised)
		case dt.Type != "updateinfo":
			continue
		case href != "":
			return "", fmt.Errorf("two updateinfo data: %w", detect.ErrUnrecognised)
		case len(dt.Location) != 1 || !hrefRE.MatchString(dt.Location[0].Href):
			return "", fmt.Errorf("updateinfo location %q: %w", clip(fmt.Sprint(dt.Location)), detect.ErrUnrecognised)
		}
		href = dt.Location[0].Href
	}
	return href, nil
}

// primary is the primary metadata file in dir, "" when there is none.
func primary(ctx context.Context, sys host.System, dir string) (string, error) {
	entries, err := sys.ReadDir(ctx, dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", nil
	case err != nil:
		return "", fmt.Errorf("dnf: %w", err)
	}
	file := ""
	for _, e := range entries {
		if !primaryRE.MatchString(e.Name()) {
			continue
		}
		if file != "" || !e.Type().IsRegular() {
			return "", fmt.Errorf("dnf: %s: %s is not one primary file: %w", dir, e.Name(), detect.ErrUnrecognised)
		}
		file = path.Join(dir, e.Name())
	}
	return file, nil
}
