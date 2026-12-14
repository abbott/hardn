package cve

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/abbott/hardn/pkg/cve/apk"
	"github.com/abbott/hardn/pkg/cve/apt"
	"github.com/abbott/hardn/pkg/cve/dnf"
	"github.com/abbott/hardn/pkg/cve/fetch"
	"github.com/abbott/hardn/pkg/cve/ubuntu"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
)

// RunTimeout bounds a whole check: the fetch (fetch.Timeout, 60 s), the
// parse of up to fetch.MaxDecompressed of data, and the family's reads
// (dnf's lists, 120 s each at most). Past it the check is Failed,
// FailTimeout.
const RunTimeout = 5 * time.Minute

// The sanity floors' per-source minimum entry counts (design-cve.md §4,
// "Sanity floors"): about half of each count measured on 2026-12-13 by the
// source's own Count. A file under its minimum is refused by the fetcher
// and the cached one kept; with none cached the check is Failed. A floor
// set too high shows as a failed check, never as a clean one.
const (
	// MinSecdbMain: secdb v3.23 main.json carried 4032 id entries
	// (apk.CountEntries).
	MinSecdbMain = 2000
	// MinSecdbCommunity: secdb v3.23 community.json carried 7423 id
	// entries (apk.CountEntries).
	MinSecdbCommunity = 3700
	// MinDebsecan: the debsecan feed for trixie carried 84,120 entries,
	// its second block's lines (apt.Count).
	MinDebsecan = 42000
	// MinOVAL: resolute's pkg OVAL file carried 90,848 entries, its
	// vulnerability definitions' <cve> elements (ubuntu.Count): 3,844
	// distinct CVEs, a kernel CVE counted once in each kernel's
	// definition; jammy's 244,546.
	MinOVAL = 45000
)

// minimums are the floors' minimums by file; a variable so that a test may
// fetch the checked-in excerpts.
var minimums = map[fetch.File]int{
	fetch.SecdbMain:      MinSecdbMain,
	fetch.SecdbCommunity: MinSecdbCommunity,
	fetch.Debsecan:       MinDebsecan,
	fetch.OVAL:           MinOVAL,
}

// floorsOf are src's floors: each file's family Count at its minimum.
func floorsOf(src fetch.Source) fetch.Floors {
	count := map[fetch.File]func([]byte) (int, error){
		fetch.SecdbMain:      apk.CountEntries,
		fetch.SecdbCommunity: apk.CountEntries,
		fetch.Debsecan:       apt.Count,
		fetch.OVAL:           ubuntu.Count,
	}
	fl := fetch.Floors{}
	for _, f := range src.Files() {
		if c, ok := count[f]; ok {
			fl[f] = fetch.Floor{Count: c, Min: minimums[f]}
		}
	}
	return fl
}

// Bounds on the text a Result carries.
const (
	maxError  = 1024 // Error, for the log
	maxPretty = 128  // Release.Pretty
)

// Run is the CVE check on the host sys, whose facts detect established,
// with f the fetcher of the vulnerability data (its Now is the check's
// clock). on is hardn.yml's checkCVEs: off, Run returns the zero Result
// at once, reads nothing and makes no request.
//
// The family comes from facts.Platform: Debian and Ubuntu (apt, the
// debsecan feed, the pkg OVAL file), Alpine (apk, secdb) and Rocky Linux,
// AlmaLinux, RHEL and Oracle Linux (dnf's own updateinfo, no request).
// Proxmox VE, CentOS Stream and a distribution hardn does not know are
// NotCovered; a release past its end of support is NoData, read and
// fetched for nothing.
//
// Data is fetched where a fetch is due (fetch.Every); otherwise, or where
// the fetch fails, the cached files are read. No cached file is Failed,
// FailFetch; a file the vendor no longer serves is NoData. The family's
// check and its kernel unit then run, and their answers are joined
// (families.go).
//
// The whole run is bounded by RunTimeout and ends with ctx. Every family
// error is a State: never a panic, never Listed. A run ended by ctx or the
// bound is Failed, whatever it had read.
func Run(ctx context.Context, sys host.System, facts detect.Facts, f *fetch.Fetcher, on bool) Result {
	if !on {
		return Result{}
	}
	now := clock(f)
	rctx, cancel := context.WithTimeout(ctx, RunTimeout)
	defer cancel()
	r := run(rctx, sys, facts, f, now)
	switch {
	case ctx.Err() != nil:
		r = failed(r, FailCancelled, ctx.Err())
	case rctx.Err() != nil:
		r = failed(r, FailTimeout, rctx.Err())
	}
	r.Format, r.Checked, r.Release = Format, now, releaseOf(facts)
	r.Error = clean(noUserinfo(r.Error), maxError)
	return r
}

// userinfo is a URL's userinfo, "user:password@", after its scheme: up to
// the last "@" before the path, the query, the fragment or a space.
var userinfo = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/?#\s]*@`)

// noUserinfo is s with the userinfo of every URL in it removed: a
// repository's credentials ("https://user:token@repo.example/alpine")
// are never saved in result.json, in a name or in Error.
func noUserinfo(s string) string { return userinfo.ReplaceAllString(s, "$1") }

// clock is f's clock, time.Now where it has none.
func clock(f *fetch.Fetcher) time.Time {
	if f != nil && f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

// failed is r Failed for fail, err its detail; nothing listed.
func failed(r Result, fail Fail, err error) Result {
	r.State, r.Fail, r.Groups, r.NotChecked = Failed, fail, nil, nil
	r.Error = ""
	if err != nil {
		r.Error = err.Error()
	}
	return r
}

// releaseOf is facts' release in detect's pieces.
func releaseOf(facts detect.Facts) Release {
	p := facts.Platform
	rel := Release{Distro: string(p.Distro), Name: p.Distro.Name(), Version: p.Version}
	if rel.Name == "" {
		rel.Pretty = clean(facts.OS.PrettyName, maxPretty)
	}
	return rel
}

// clean is s with every character that is not printable replaced by a
// space, cut to at most limit bytes on a character's boundary.
func clean(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, s)
	for len(s) > limit {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return s
}

// familyOf is the family that reads distro's hosts; "" for none.
func familyOf(distro detect.Distro) Family {
	switch distro {
	case detect.DistroDebian:
		return FamilyDebian
	case detect.DistroUbuntu:
		return FamilyUbuntu
	case detect.DistroAlpine:
		return FamilyAlpine
	case detect.DistroRocky, detect.DistroAlma, detect.DistroRHEL, detect.DistroOracle:
		return FamilyDNF
	}
	return ""
}

func run(ctx context.Context, sys host.System, facts detect.Facts, f *fetch.Fetcher, now time.Time) Result {
	p := facts.Platform
	switch p.Distro {
	case detect.DistroUnknown:
		return failed(Result{}, FailRelease, p.Err)
	case detect.DistroProxmox, detect.DistroCentOS, detect.DistroOther:
		return Result{State: NotCovered}
	}
	if p.End(now).State == detect.Ended {
		return Result{State: NoData}
	}
	switch familyOf(p.Distro) {
	case FamilyDebian:
		return runDebian(ctx, sys, facts, f)
	case FamilyUbuntu:
		return runUbuntu(ctx, sys, facts, f)
	case FamilyAlpine:
		return runAlpine(ctx, sys, facts, f)
	case FamilyDNF:
		return runDnf(ctx, sys, p.Distro)
	}
	return Result{State: NotCovered}
}

// data is a source's cached files, read after a fetch, and the oldest of
// their generation times.
type data struct {
	files     map[fetch.File][]byte
	generated time.Time
}

// fetchData fetches src where a fetch is due and reads its cached files.
// A Result is returned, and data not, where the data cannot be read: no
// fetcher or no cached file (Failed, FailFetch), or a file the vendor no
// longer serves (NoData).
func fetchData(ctx context.Context, f *fetch.Fetcher, src fetch.Source) (data, *Result) {
	if f == nil {
		r := failed(Result{}, FailFetch, errors.New("cve: no fetcher"))
		return data{}, &r
	}
	st, fetchErr := f.Fetch(ctx, true, src, floorsOf(src))
	switch {
	case fetchErr == nil, errors.Is(fetchErr, fetch.ErrNotDue), errors.Is(fetchErr, fetch.ErrBusy):
		fetchErr = nil
	case ctx.Err() != nil:
		r := failed(Result{}, FailCancelled, ctx.Err())
		return data{}, &r
	}
	d := data{files: map[fetch.File][]byte{}}
	for _, file := range src.Files() {
		if file == fetch.SecdbLastUpdate {
			continue // it dates the others, whose records hold its time
		}
		if rec, ok := st.Files[src.Name(file)]; ok && rec.Failed && rec.Reason == fetch.NotServed {
			return data{}, &Result{State: NoData}
		}
		body, rec, err := f.Cached(ctx, true, src, file)
		if err != nil {
			r := failed(Result{}, FailFetch, errors.Join(fetchErr, err))
			return data{}, &r
		}
		d.files[file] = body
		if d.generated.IsZero() || rec.Generated.Before(d.generated) {
			d.generated = rec.Generated
		}
	}
	return d, nil
}

// aptFail maps apt.Check's reasons for a result not established.
func aptFail(why apt.Reason) Fail {
	if why == apt.ReasonNoData {
		return FailData
	}
	return FailHost
}

func runDebian(ctx context.Context, sys host.System, facts detect.Facts, f *fetch.Fetcher) Result {
	res := Result{Family: FamilyDebian}
	src, err := fetch.DebianSource(facts.OS.VersionCodename)
	if err != nil {
		return failed(res, FailRelease, err)
	}
	d, stop := fetchData(ctx, f, src)
	if stop != nil {
		stop.Family = res.Family
		return *stop
	}
	feed, err := apt.ParseFeed(d.files[fetch.Debsecan])
	if err != nil {
		return failed(res, FailData, err)
	}
	r := apt.Check(ctx, sys, feed, apt.Debian)
	if r.Status != apt.StatusChecked {
		return failed(res, aptFail(r.Reason), r.Err)
	}
	if r.Lists.Checked.IsZero() {
		res.State = NoLists
		return res
	}
	var l list
	l.addApt(r)
	if len(r.Kernels) > 0 {
		// A kernel image is installed: the kernel unit reads it. Its
		// inventory and package files are read again: Check keeps
		// neither.
		inv, err := apt.ReadInventory(ctx, sys)
		if err != nil {
			return failed(res, FailHost, err)
		}
		files, err := apt.ReadPackageFiles(ctx, sys)
		if err != nil {
			return failed(res, FailHost, err)
		}
		l.addAptKernels(apt.DebianKernels(ctx, sys, inv, files, feed))
	} else {
		l.noKernelImage(facts)
	}
	res.State, res.ListsRefreshed, res.ValidUntil, res.DataGenerated = Listed, r.Lists.Checked, r.Lists.ValidUntil, d.generated
	l.into(&res)
	return res
}

func runUbuntu(ctx context.Context, sys host.System, facts detect.Facts, f *fetch.Fetcher) Result {
	res := Result{Family: FamilyUbuntu}
	series := facts.OS.VersionCodename
	src, err := fetch.UbuntuSource(series)
	if err != nil {
		return failed(res, FailRelease, err)
	}
	d, stop := fetchData(ctx, f, src)
	if stop != nil {
		stop.Family = res.Family
		return *stop
	}
	oval, err := ubuntu.Parse(d.files[fetch.OVAL], series)
	if err != nil {
		return failed(res, FailData, err)
	}
	inv, err := apt.ReadInventory(ctx, sys)
	if err != nil {
		return failed(res, FailHost, err)
	}
	files, err := apt.ReadPackageFiles(ctx, sys)
	if err != nil {
		return failed(res, FailHost, err)
	}
	lists, err := apt.ReadLists(ctx, sys, files, apt.Ubuntu)
	if err != nil {
		return failed(res, FailHost, err)
	}
	if lists.Checked.IsZero() {
		res.State = NoLists
		return res
	}
	cands, err := apt.UbuntuCandidates(ctx, sys, inv, files, ubuntu.Affected(oval, inv.OnDisk))
	if err != nil {
		return failed(res, FailHost, err)
	}
	r := ubuntu.Check(oval, inv.OnDisk, cands)
	var l list
	l.addUbuntu(r)
	l.addIncomplete(inv)
	l.addLists(lists)
	if len(r.Kernels) > 0 {
		k := apt.UbuntuKernels(ctx, sys, inv, files, oval, r.Kernels)
		l.addAptKernels(k)
		l.addUbuntuNotCarried(k)
	}
	if !ubuntuImage(r) {
		l.noKernelImage(facts)
	}
	res.State, res.ListsRefreshed, res.ValidUntil, res.DataGenerated = Listed, lists.Checked, lists.ValidUntil, d.generated
	if !oval.Generated.IsZero() && oval.Generated.Before(res.DataGenerated) {
		res.DataGenerated = oval.Generated
	}
	l.into(&res)
	return res
}

// noKernelImage notes the kernel not checked, KernelNotRecognised, on an
// apt host whose inventory shows no kernel image, unless detect found the
// host to be a container, which runs its host's kernel: a kernel image
// absent elsewhere (a kernel built by hand, a container detect did not
// recognise) never reads as a kernel with nothing to fix.
func (l *list) noKernelImage(facts detect.Facts) {
	if facts.Container.Detected != detect.Yes {
		l.note("kernel", KernelNotRecognised, "")
	}
}

// ubuntuImage reports whether r's inventory shows a kernel image: one of
// a data kernel's (ubuntu.KernelImage), or one no data kernel covers,
// which r names Unknown (ubuntu.WhyKernel) and so NotChecked already.
func ubuntuImage(r ubuntu.Result) bool {
	return slices.ContainsFunc(r.Kernels, func(k ubuntu.KernelPackage) bool { return k.Class == ubuntu.KernelImage }) ||
		slices.ContainsFunc(r.Unknown, func(u ubuntu.Unknown) bool { return u.Why == ubuntu.WhyKernel })
}

func runAlpine(ctx context.Context, sys host.System, facts detect.Facts, f *fetch.Fetcher) Result {
	res := Result{Family: FamilyAlpine}
	branch, ok := apk.Branch(facts.OS.VersionID)
	if !ok {
		return Result{State: NotCovered, Family: res.Family} // edge, or a release candidate
	}
	// A repository of another branch is known before any request.
	repos, err := apk.ReadRepositories(ctx, sys)
	if err != nil {
		return failed(res, FailHost, err)
	}
	for _, repo := range repos {
		if repo.Branch != "" && repo.Branch != branch {
			return Result{State: NotCovered, Family: res.Family}
		}
	}
	src, err := fetch.AlpineSource(strings.TrimPrefix(branch, "v"))
	if err != nil {
		return failed(res, FailRelease, err)
	}
	d, stop := fetchData(ctx, f, src)
	if stop != nil {
		stop.Family = res.Family
		return *stop
	}
	var dbs []*apk.Secdb
	for _, c := range []struct {
		file fetch.File
		repo string
	}{{fetch.SecdbMain, "main"}, {fetch.SecdbCommunity, "community"}} {
		db, err := apk.ParseSecdb(d.files[c.file], branch, c.repo)
		if err != nil {
			return failed(res, FailData, err)
		}
		dbs = append(dbs, db)
	}
	r := apk.Check(ctx, sys, facts.OS.VersionID, dbs)
	if r.Status != apk.StatusChecked {
		switch r.Reason {
		case apk.ReasonNotStable, apk.ReasonOtherBranch:
			return Result{State: NotCovered, Family: res.Family}
		case apk.ReasonNoLists:
			res.State = NoLists
			return res
		case apk.ReasonNoData:
			return failed(res, FailData, r.Err)
		}
		return failed(res, FailHost, r.Err)
	}
	var l list
	l.addApk(r)
	res.State, res.ListsRefreshed, res.DataGenerated = Listed, r.Lists.Oldest, d.generated
	l.into(&res)
	return res
}

func runDnf(ctx context.Context, sys host.System, distro detect.Distro) Result {
	res := Result{Family: FamilyDNF}
	r := dnf.Read(ctx, sys, distro)
	switch r.State {
	case dnf.Listed:
	case dnf.NoLists, dnf.NoRepos:
		res.State = NoLists
		return res
	case dnf.NotCovered:
		res.State = NotCovered
		return res
	default:
		err := r.Err
		if err == nil {
			err = fmt.Errorf("cve: dnf state %d", r.State)
		}
		return failed(res, FailHost, err)
	}
	// At once, with the same Result: ReadKernels refuses a cache
	// refreshed since Read.
	k := dnf.ReadKernels(ctx, sys, r)
	// The packages' source packages, for the groups; where rpm's answer is
	// not read, each package is a group of its own name.
	installed, srcErr := dnf.ReadSources(ctx, sys, dnf.Names(r, k))
	var l list
	l.addDnf(r, k, installed)
	res.State, res.ListsRefreshed = Listed, r.Checked
	l.into(&res)
	// For the log and result.json, never shown: why the kernel was not
	// checked, or the groups are by binary package.
	var errs []error
	if k.State != dnf.KernelChecked {
		errs = append(errs, cmp.Or(k.Err, fmt.Errorf("cve: dnf kernel reason %d", k.Reason)))
	}
	if srcErr != nil {
		errs = append(errs, srcErr)
	}
	if err := errors.Join(errs...); err != nil {
		res.Error = err.Error()
	}
	return res
}
