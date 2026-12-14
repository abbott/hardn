package cve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"

	"github.com/abbott/hardn/pkg/cve/fetch"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/revert"
)

// ResultName is the saved Result's bare name in the cache directory,
// beside the fetcher's files; MaxResult the largest one written or read.
const (
	ResultName = "result.json"
	MaxResult  = 4 << 20
)

// maxField bounds every other string a saved Result carries: a name, a
// version, an id.
const maxField = 512

// ErrInvalid is a Result Save refuses: no state, or one that does not hold
// together (validate). It wraps fs.ErrInvalid.
var ErrInvalid = fmt.Errorf("cve: not a result: %w", fs.ErrInvalid)

// errTooLarge is a Result larger than MaxResult, which Save refuses rather
// than cut.
var errTooLarge = errors.New("cve: the result is larger than allowed")

func stateOpts(dir string) revert.Options {
	if dir == "" {
		dir = fetch.DefaultDir
	}
	return revert.Options{Dir: dir}
}

// Save writes r as ResultName in dir ("" is fetch.DefaultDir), the
// directory root's and made where missing, through revert's state files:
// a temporary file renamed over the last one. It refuses a Result that
// validate refuses, and one larger than MaxResult.
func Save(ctx context.Context, sys host.System, dir string, r Result) error {
	if err := r.validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if len(data) > MaxResult {
		return fmt.Errorf("%w: %d bytes", errTooLarge, len(data))
	}
	return revert.WriteStateFile(ctx, sys, stateOpts(dir), ResultName, data)
}

// SaveRun saves r, one run's Result, as Save does. Where Save fails, it
// saves in r's place a Failed Result, FailHost, of the same run (r's
// Family, Release and Checked; Error Save's error); where that fails too,
// it removes ResultName through the host (host.System.Remove, as revert
// removes its own state files). So a result from an earlier run never
// stays in place of a run that ended. It returns nil where r was saved,
// else Save's error joined with whatever failed after it.
func SaveRun(ctx context.Context, sys host.System, dir string, r Result) error {
	err := Save(ctx, sys, dir, r)
	if err == nil {
		return nil
	}
	f := failed(Result{Format: Format, Family: r.Family, Release: r.Release, Checked: r.Checked}, FailHost, err)
	f.Error = clean(noUserinfo(f.Error), maxError)
	ferr := Save(ctx, sys, dir, f)
	if ferr == nil {
		return err
	}
	rerr := sys.Remove(ctx, filepath.Join(stateOpts(dir).Dir, ResultName))
	if errors.Is(rerr, fs.ErrNotExist) {
		rerr = nil
	}
	return errors.Join(err, ferr, rerr)
}

// Load reads ResultName from dir ("" is fetch.DefaultDir), strictly: one
// JSON object of Result's fields and no other, nothing after it, of
// Format, that validate takes. Anything else, a file missing, unsafe,
// larger than MaxResult or not valid, is no result: false.
func Load(ctx context.Context, sys host.System, dir string) (Result, bool) {
	data, err := revert.ReadStateFile(ctx, sys, stateOpts(dir), ResultName, MaxResult)
	if err != nil {
		return Result{}, false
	}
	r, err := decode(data)
	if err != nil {
		return Result{}, false
	}
	return r, true
}

// decode reads data as one Result, strictly.
func decode(data []byte) (Result, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var r Result
	if err := dec.Decode(&r); err != nil {
		return Result{}, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Result{}, errors.New("cve: more than one value")
	}
	if err := r.validate(); err != nil {
		return Result{}, err
	}
	return r, nil
}

var (
	states   = map[State]bool{Listed: true, NoLists: true, Failed: true, NoData: true, NotCovered: true}
	fails    = map[Fail]bool{FailRelease: true, FailFetch: true, FailData: true, FailHost: true, FailTimeout: true, FailCancelled: true}
	families = map[Family]bool{"": true, FamilyDebian: true, FamilyUbuntu: true, FamilyAlpine: true, FamilyDNF: true}
	reboots  = map[Reboot]bool{RebootNone: true, RebootAfterUpdate: true, RebootNeeded: true}
	reasons  = map[Reason]bool{NotFromVendor: true, ProFix: true, VersionNotRead: true, KernelNotRecognised: true, NotInData: true, NotCarried: true, Incomplete: true, Other: true}
)

// text reports s printable, at most limit bytes; empty only where allowed.
func text(s string, limit int, empty bool) bool {
	return (empty || s != "") && len(s) <= limit && clean(s, limit) == s
}

// validate checks that r holds together: its format, known values, text
// that is printable and bounded, groups and entries only where Listed,
// each group with a title, an update and a package (a dnf advisory may
// cite no CVE id), and the times a Listed result needs. An old Result is
// not refused: View shows its age.
func (r Result) validate() error {
	switch {
	case r.Format != Format:
		return fmt.Errorf("format %d", r.Format)
	case !states[r.State]:
		return fmt.Errorf("state %q", r.State)
	case (r.State == Failed) != (r.Fail != ""), r.Fail != "" && !fails[r.Fail]:
		return fmt.Errorf("fail %q for state %q", r.Fail, r.State)
	case !families[r.Family]:
		return fmt.Errorf("family %q", r.Family)
	case !text(r.Error, maxError, true):
		return errors.New("error text")
	case !text(r.Release.Distro, maxField, true), !text(r.Release.Name, maxField, true),
		!text(r.Release.Version, maxField, true), !text(r.Release.Pretty, maxPretty, true):
		return errors.New("release")
	case r.Checked.IsZero():
		return errors.New("no time checked")
	case r.State != Listed && (len(r.Groups) > 0 || len(r.NotChecked) > 0):
		return fmt.Errorf("a list for state %q", r.State)
	}
	if r.State == Listed {
		switch {
		case r.Family == "":
			return errors.New("listed by no family")
		case r.Family != FamilyDNF && r.DataGenerated.IsZero():
			return errors.New("listed with no data time")
		case r.Family != FamilyAlpine && r.ListsRefreshed.IsZero():
			return errors.New("listed with no package lists' time")
		}
	}
	late := r.Checked.Add(fetch.MaxSkew)
	if r.ListsRefreshed.After(late) || r.DataGenerated.After(late) {
		return errors.New("a time past the check")
	}
	for _, g := range r.Groups {
		if err := g.validate(); err != nil {
			return fmt.Errorf("group %q: %w", g.Title, err)
		}
	}
	for _, n := range r.NotChecked {
		if !text(n.Name, maxField, false) || !reasons[n.Reason] || !text(n.CVE, maxField, true) {
			return fmt.Errorf("not checked %q", n.Name)
		}
	}
	return nil
}

func (g Group) validate() error {
	switch {
	case !text(g.Title, maxField, false), !text(g.Installed, maxField, true), !text(g.Update, maxField, false):
		return errors.New("title or version")
	case !reboots[g.Reboot]:
		return fmt.Errorf("reboot %q", g.Reboot)
	case len(g.Packages) == 0:
		return errors.New("no package")
	}
	for _, p := range g.Packages {
		if !text(p, maxField, false) {
			return errors.New("a package")
		}
	}
	for _, c := range g.CVEs {
		if !cveID.MatchString(c) {
			return fmt.Errorf("CVE id %q", c)
		}
	}
	for _, o := range g.Other {
		if !text(o, maxField, false) {
			return errors.New("an id")
		}
	}
	return nil
}
