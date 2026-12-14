// Package fetch fetches the CVE check's vulnerability data: one whole-release
// file per source from its vendor (secdb, the debsecan feed, Ubuntu's pkg
// OVAL), at most once a day, and only where hardn.yml's checkCVEs turns the
// check on (_internal/docs/engineering/engine/design-cve.md §4, "Fetch and
// cache" and "Sanity floors"). With pkg/version/github it is the only package
// of hardn that makes a request, and cmd/hardn, which gives the transport, the
// only other one that imports net/http (imports_test.go, and .golangci.yml's
// depguard rules http-importers and cve-fetch-through-host).
//
// It asks only the hosts of its list, over HTTPS, and follows no redirect
// off the request's host; it caps each file, refuses one that fails a floor,
// and caches what passes under /var/lib/hardn/cve through revert's state
// files. It neither decompresses nor parses: each source's parser gives Fetch
// its count of entries (Floor.Count) and reads the cached file back with
// Cached, through Decompressed. A file that fails keeps the cached one: a
// hidden CVE is the failure to design against, so nothing here reads as
// fresh or complete what was not fetched and checked.
//
// Every entry point takes checkCVEs as its first argument after ctx: off,
// it returns ErrOff, makes no request and reads nothing.
package fetch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/revert"
)

// DefaultDir is the cache directory, root's, 0700, made on the first write.
const DefaultDir = "/var/lib/hardn/cve"

// Every is the least time between two fetches, counted from the last
// attempt, answered or not.
const Every = 24 * time.Hour

// Errors of the entry points, testable with errors.Is.
var (
	// ErrOff: checkCVEs is off. Nothing was requested or read.
	ErrOff = errors.New("fetch: the CVE check is off")
	// ErrNotDue: the last attempt is within Every. Nothing was requested.
	ErrNotDue = errors.New("fetch: fetched within the last day")
	// ErrBusy: a fetch is running in this Fetcher.
	ErrBusy = errors.New("fetch: a fetch is running")
	// ErrNoData: there is no cached file to read: none fetched yet, a
	// state.json that is missing or not valid, or a file that does not
	// match its record.
	ErrNoData = errors.New("fetch: no cached data")
)

// Floor is a source file's sanity floor (design-cve.md §4, "Sanity
// floors"): a new file is refused, and the cached one kept, when Count
// refuses it, finds fewer than Min entries, or under half the cached
// file's.
type Floor struct {
	// Count is the source's parser's count of the file's entries, an error
	// where it does not read it (secdb: one whose distroversion is not the
	// branch). It is given the file as served, compressed where it is.
	Count func(data []byte) (int, error)
	// Min is the fewest entries a file may have, at least 1.
	Min int
}

// Floors are a source's floors, one for each of its files but secdb's
// last-update, which this package reads itself.
type Floors map[File]Floor

// check refuses floors that do not cover src's files, or cover another's.
func (fl Floors) check(src Source) error {
	want := 0
	for _, f := range src.Files() {
		if f == SecdbLastUpdate {
			continue
		}
		want++
		if x, ok := fl[f]; !ok || x.Count == nil || x.Min < 1 {
			return fmt.Errorf("fetch: no floor for %s: %w", src.Name(f), fs.ErrInvalid)
		}
	}
	if len(fl) != want {
		return fmt.Errorf("fetch: a floor for a file not the source's: %w", fs.ErrInvalid)
	}
	return nil
}

// Fetcher fetches and reads one host's cache. Its zero value is not usable:
// System must be set. It is safe for concurrent use.
type Fetcher struct {
	// Version is this build's version, "0.9.0", for the User-Agent.
	Version string
	// System is the host the cache is on.
	System host.System
	// Dir is the cache directory; "" is DefaultDir.
	Dir string
	// Transport makes the requests; nil is Transport(). Tests give a fake:
	// no test makes a network request.
	Transport http.RoundTripper
	// Timeout bounds a fetch; zero is Timeout.
	Timeout time.Duration
	// Now is the clock; nil is time.Now.
	Now func() time.Time

	mu      sync.Mutex
	running bool
}

func (f *Fetcher) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

func (f *Fetcher) opts() revert.Options {
	if f.Dir == "" {
		return revert.Options{Dir: DefaultDir}
	}
	return revert.Options{Dir: f.Dir}
}

func (f *Fetcher) userAgent() string {
	if v := strings.TrimPrefix(f.Version, "v"); v != "" {
		return "hardn/" + v
	}
	return "hardn"
}

func (f *Fetcher) usable() error {
	if f == nil || f.System == nil {
		return fmt.Errorf("fetch: no host: %w", fs.ErrInvalid)
	}
	return nil
}

// readState is state.json where it passes every check, revert's then
// decodeState's.
func (f *Fetcher) readState(ctx context.Context, now time.Time) (State, error) {
	data, err := revert.ReadStateFile(ctx, f.System, f.opts(), StateName, MaxState)
	if err != nil {
		return State{}, err
	}
	return decodeState(data, now)
}

func (f *Fetcher) writeState(ctx context.Context, s State) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return revert.WriteStateFile(ctx, f.System, f.opts(), StateName, append(data, '\n'))
}

// ReadState is state.json, for the files' ages and failures. Missing or
// not valid as a whole, it is ErrNoData; a record that is not valid is
// left out (decodeState).
func (f *Fetcher) ReadState(ctx context.Context, on bool) (State, error) {
	if !on {
		return State{}, ErrOff
	}
	if err := f.usable(); err != nil {
		return State{}, err
	}
	s, err := f.readState(ctx, f.now())
	if err != nil {
		return State{}, fmt.Errorf("%w: %w", ErrNoData, err)
	}
	return s, nil
}

// Cached is file's cached copy, as the vendor served it, and its record:
// only where state.json is valid, names the file at its source's URL, and
// the file matches its record's digest or its pending record's, whose
// record is then the one returned. Anything else is ErrNoData.
//
// A record whose Failed is set is no error: the last fetch failed and kept
// this older copy, which is returned with a nil error however old it is.
// The caller must read Generated, the data's age, and Failed, and show
// them.
func (f *Fetcher) Cached(ctx context.Context, on bool, src Source, file File) ([]byte, FileState, error) {
	if !on {
		return nil, FileState{}, ErrOff
	}
	if err := f.usable(); err != nil {
		return nil, FileState{}, err
	}
	name := src.Name(file)
	if name == "" {
		return nil, FileState{}, ErrSource
	}
	s, err := f.readState(ctx, f.now())
	if err != nil {
		return nil, FileState{}, fmt.Errorf("%w: %w", ErrNoData, err)
	}
	rec, ok := s.Files[name]
	if !ok || rec.URL != src.URL(file) || !rec.Cached() && rec.Pending == nil {
		return nil, FileState{}, fmt.Errorf("%w: %s", ErrNoData, name)
	}
	data, err := revert.ReadStateFile(ctx, f.System, f.opts(), name, capOf(file))
	if err != nil {
		return nil, FileState{}, fmt.Errorf("%w: %w", ErrNoData, err)
	}
	got, ok := rec.matching(digest(data))
	if !ok {
		return nil, FileState{}, fmt.Errorf("%w: %s does not match its record", ErrNoData, name)
	}
	return data, got, nil
}

// matching is the record whose file has digest sum: rec's own, or its
// pending record's; false where neither.
func (s FileState) matching(sum string) (FileState, bool) {
	switch {
	case s.Cached() && sum == s.SHA256:
		s.Pending = nil
		return s, true
	case s.Pending != nil && sum == s.Pending.SHA256:
		return *s.Pending, true
	}
	return FileState{}, false
}

// settle is rec with its pending record resolved: the pending record where
// the cached file is its, else rec without it.
func (f *Fetcher) settle(ctx context.Context, name string, rec FileState, limit int64) FileState {
	if rec.Pending == nil {
		return rec
	}
	if data, err := revert.ReadStateFile(ctx, f.System, f.opts(), name, limit); err == nil {
		if got, ok := rec.matching(digest(data)); ok {
			return got
		}
	}
	rec.Pending = nil
	return rec
}

// readFile is name's cached file where it matches rec's digest.
func (f *Fetcher) readFile(ctx context.Context, name string, rec FileState, limit int64) ([]byte, error) {
	data, err := revert.ReadStateFile(ctx, f.System, f.opts(), name, limit)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoData, err)
	}
	if digest(data) != rec.SHA256 {
		return nil, fmt.Errorf("%w: %s does not match its record", ErrNoData, name)
	}
	return data, nil
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Fetch fetches src's files where a fetch is due: no attempt in state.json
// within Every. It is meant for one goroutine beside the main menu, once a
// start; a second call while one runs is ErrBusy.
//
// The attempt is written to state.json before the first request, so that
// at most one fetch is made in Every whatever ends hardn; where it cannot
// be written, no request is made. Each file is then asked for, with its
// cached validators where the cached file matches its record, within
// Timeout for them all. One served is checked (its cap, its parser's count,
// its floors, its generation time) and, where it passes, its record is
// written to state.json as pending beside the cached file's, the file
// renamed into place, and then its record written, so that the cached file
// always matches a record; one that fails keeps the cached file and its record,
// marked Failed with a Reason; a 304 keeps the file. On Alpine, last-update
// comes first and dates main.json and community.json; where it fails, they
// are not asked for, and fail with its reason. state.json is rewritten after
// each file, and keeps only src's files.
//
// A fetch ended by ctx leaves the file it was on alone: a cancel is no
// failure. The error is ctx's, an entry point's (ErrOff, ErrNotDue,
// ErrBusy, a Source or Floors that are not valid), or a cache that could
// not be written; a file's failure is in the State returned.
func (f *Fetcher) Fetch(ctx context.Context, on bool, src Source, floors Floors) (State, error) {
	if !on {
		return State{}, ErrOff
	}
	if err := f.usable(); err != nil {
		return State{}, err
	}
	if !src.valid() {
		return State{}, ErrSource
	}
	if err := floors.check(src); err != nil {
		return State{}, err
	}
	f.mu.Lock()
	if f.running {
		f.mu.Unlock()
		return State{}, ErrBusy
	}
	f.running = true
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.running = false
		f.mu.Unlock()
	}()

	now := f.now()
	prev, err := f.readState(ctx, now)
	if err != nil {
		prev = State{} // missing or not valid: no attempt, and no record trusted
	}
	if !prev.Attempted.IsZero() && now.Sub(prev.Attempted) < Every {
		return prev, ErrNotDue
	}
	st := State{Attempted: now, Files: map[string]FileState{}}
	for _, file := range src.Files() {
		name := src.Name(file)
		if rec, ok := prev.Files[name]; ok && rec.URL == src.URL(file) {
			st.Files[name] = f.settle(ctx, name, rec, capOf(file))
		}
	}
	if err := f.writeState(ctx, st); err != nil {
		return prev, fmt.Errorf("fetch: the attempt was not written: %w", err)
	}

	timeout := f.Timeout
	if timeout == 0 {
		timeout = Timeout
	}
	fctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	transport := f.Transport
	if transport == nil {
		transport = Transport()
	}
	r := run{f: f, ctx: fctx, client: client(transport), now: now, src: src, floors: floors}
	for _, file := range src.Files() {
		name := src.Name(file)
		old, had := st.Files[name]
		rec, body, err := r.one(file, old)
		switch {
		case err != nil:
			return st, err
		case body != nil:
			// The new record first, as pending, then the file: the cached
			// file matches a record whichever write fails.
			pending := old
			pending.URL, pending.Pending = rec.URL, &rec
			st.Files[name] = pending
			if err := f.writeState(context.WithoutCancel(ctx), st); err != nil {
				if st.Files[name] = old; !had {
					delete(st.Files, name)
				}
				return st, fmt.Errorf("fetch: the record was not written: %w", err)
			}
			if err := revert.WriteStateFile(r.ctx, f.System, f.opts(), name, body); err != nil {
				rec = pending
				rec.Pending = nil
				if ctx.Err() == nil { // a cancel is no failure
					rec = failedAs(rec, NotSaved)
				}
			}
		case rec.Failed && ctx.Err() != nil:
			return st, ctx.Err() // a cancel is no failure
		}
		// A file written, or a pending record, is recorded, cancelled or
		// not, so that the record is the file's.
		st.Files[name] = rec
		if err := f.writeState(context.WithoutCancel(ctx), st); err != nil {
			return st, fmt.Errorf("fetch: the record was not written: %w", err)
		}
		if ctx.Err() != nil {
			return st, ctx.Err()
		}
		if file == SecdbLastUpdate {
			r.dated, r.datedFailed = rec.Generated, rec.Reason
			if !rec.Cached() && !rec.Failed {
				r.datedFailed = NoTime
			}
		}
	}
	return st, nil
}

// run is one fetch's state across its files.
type run struct {
	f      *Fetcher
	ctx    context.Context
	client *http.Client
	now    time.Time
	src    Source
	floors Floors
	// dated is secdb's last-update's generation time, which dates
	// main.json and community.json; datedFailed its failure, which is
	// theirs.
	dated       time.Time
	datedFailed Reason
}

// failedAs is rec, its cached file and its record kept, marked failed for
// reason.
func failedAs(rec FileState, reason Reason) FileState {
	rec.Failed, rec.Reason = true, reason
	return rec
}

// one fetches file, whose record so far is rec (its zero value where there
// is none), and returns its record after; where a new file passed, it is
// also body, the file to write, which Fetch writes. Its error is a URL
// refused, which no Source makes.
func (r *run) one(file File, rec FileState) (FileState, []byte, error) {
	url, name, limit := r.src.URL(file), r.src.Name(file), capOf(file)
	rec.URL = url
	if dated(file) && r.datedFailed != "" {
		return failedAs(rec, r.datedFailed), nil, nil
	}
	var v validators
	if rec.Cached() {
		if _, err := r.f.readFile(r.ctx, name, rec, limit); err == nil {
			v = validators{etag: rec.ETag, lastModified: rec.LastModified}
		}
	}
	a, err := get(r.ctx, r.client, r.f.userAgent(), url, limit, v)
	if err != nil {
		return rec, nil, err
	}
	switch a.outcome {
	case notModified:
		rec.Fetched, rec.Failed, rec.Reason = r.now, false, ""
		if dated(file) && r.dated.After(rec.Generated) {
			rec.Generated = r.dated
		}
		return rec, nil, nil
	case failed:
		return failedAs(rec, a.reason), nil, nil
	}
	entries, generated, reason := r.check(file, a)
	switch {
	case reason != "":
	case generated.IsZero() || generated.After(r.now.Add(MaxSkew)):
		reason = NoTime
	case rec.Cached() && generated.Before(rec.Generated):
		reason = Older
	case rec.Cached() && dated(file) && modifiedBefore(a.lastModified, rec.LastModified):
		// secdb's files are dated by last-update: one served with a
		// Last-Modified before the cached one's is a stale copy.
		reason = Older
	case rec.Cached() && entries*2 < rec.Entries:
		reason = Shrunk
	}
	if reason != "" {
		return failedAs(rec, reason), nil, nil
	}
	return FileState{URL: url, Fetched: r.now, Generated: generated, LastModified: a.lastModified, ETag: a.etag,
		Entries: entries, SHA256: digest(a.body)}, a.body, nil
}

// modifiedBefore reports whether Last-Modified served is before cached;
// false where either is missing or not a date.
func modifiedBefore(served, cached string) bool {
	s, err := http.ParseTime(served)
	if served == "" || err != nil {
		return false
	}
	c, err := http.ParseTime(cached)
	return cached != "" && err == nil && s.Before(c)
}

// check reads a served file: its count of entries, under the source's
// minimum or not, and its generation time.
func (r *run) check(file File, a answer) (entries int, generated time.Time, reason Reason) {
	if file == SecdbLastUpdate {
		t, ok := parseEpoch(a.body)
		switch {
		case !ok:
			return 0, time.Time{}, Unreadable
		case t.Before(minEpoch):
			return 1, time.Time{}, NoTime
		}
		return 1, t, ""
	}
	fl := r.floors[file]
	n, err := fl.Count(a.body)
	switch {
	case err != nil || n < 0:
		return 0, time.Time{}, Unreadable
	case n < fl.Min:
		return n, time.Time{}, TooFew
	}
	if dated(file) {
		return n, r.dated, ""
	}
	t, err := http.ParseTime(a.lastModified)
	if a.lastModified == "" || err != nil {
		return n, time.Time{}, NoTime
	}
	return n, t, ""
}

// parseEpoch reads last-update: a Unix time in seconds, 1 to 12 digits with
// no sign and no leading zero, then one line break or nothing. The file was
// "1797212297\n" on 2026-12-13.
func parseEpoch(b []byte) (time.Time, bool) {
	s := strings.TrimSuffix(string(b), "\n")
	if len(s) == 0 || len(s) > 12 || s[0] == '0' || strings.Trim(s, "0123456789") != "" {
		return time.Time{}, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	return time.Unix(n, 0).UTC(), true
}
