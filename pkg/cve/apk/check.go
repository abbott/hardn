package apk

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/alpine"
)

// Status is whether Check established the host's list. The zero value is
// Unknown: a Result nobody filled in never reads as checked.
type Status uint8

const (
	StatusUnknown Status = iota // not established; Result.Reason says why
	StatusChecked               // Groups is the list; Unknown may still name packages
)

// Reason is why a Result is StatusUnknown.
type Reason uint8

const (
	ReasonNone         Reason = iota
	ReasonNotStable           // VERSION_ID is not a stable release's (edge)
	ReasonOtherBranch         // a repository names another branch than VERSION_ID's
	ReasonNoRepository        // no repository names the host's branch
	ReasonRepositories        // the repositories not read, or of a form not known
	ReasonNoData              // no secdb file for the branch and a repository it has
	ReasonInventory           // the installed database not read
	ReasonCandidates          // apk version not run, or its output not known
	ReasonNoLists             // network repositories and no cached index that counts (Lists.Oldest zero)
)

// Why is why one package is Unknown.
type Why uint8

const (
	WhyNone      Why = iota
	WhyNoOrigin      // its record has no o:, so secdb cannot be matched
	WhyInstalled     // its installed version is not one CompareVersion compares
	WhyFixed         // a secfixes key of its origin is not compared
	WhyCandidate     // its candidate is not compared
	WhyDisagree      // apk lists a candidate that CompareVersion does not put above the installed version
	WhyName          // its name is not one hardn passes to apk
)

// Unknown is one package whose CVEs are not established: Version is the
// version not compared, for WhyInstalled, WhyFixed and WhyCandidate.
type Unknown struct {
	Package, Origin, Version string
	Why                      Why
}

// Binary is one installed package of a Group's origin: its installed
// version and its candidate.
type Binary struct {
	Name, Installed, Candidate string
}

// Group is one origin with advisories an available update fixes: the
// installed packages of the origin they apply to, and the advisories, each
// with Fixed the version that fixes it, sorted CVEs first, then by ID.
type Group struct {
	Origin     string
	Binaries   []Binary
	Advisories []Advisory
}

// Result is Check's answer. Groups is the list, by origin; Unknown the
// packages not established; Other the active repositories that are not
// Alpine's for the branch (local or third-party), whose packages secdb does
// not cover; Lists the package lists' state.
type Result struct {
	Status  Status
	Reason  Reason
	Err     error // the detail of Reason, for the log
	Branch  string
	Groups  []Group
	Unknown []Unknown
	Other   []Repository
	Lists   Lists
}

// CVEs is every CVE id Groups lists, once each, sorted.
func (r Result) CVEs() []string {
	seen := map[string]bool{}
	var out []string
	for _, g := range r.Groups {
		for _, a := range g.Advisories {
			if a.CVE && !seen[a.ID] {
				seen[a.ID] = true
				out = append(out, a.ID)
			}
		}
	}
	sort.Strings(out)
	return out
}

// secdbRepos are the repositories secdb publishes a file for.
var secdbRepos = map[string]bool{"main": true, "community": true}

// Check is the CVE check on an Alpine host whose os-release VERSION_ID is
// versionID, with dbs the secdb files read for its branch (ParseSecdb). It
// reads Repositories, IndexCache and the installed database, and runs
// apk version for the affected packages only. It changes nothing.
//
// The rule (design-cve.md §4): an advisory is listed when the installed
// version is below the secfixes key naming it and the candidate is not.
// The key is the highest one naming the advisory for that origin, across
// dbs: secdb names a few CVEs under two keys, a fix and a later fuller one.
// The CVE counts as fixed only at that highest key, so a candidate below
// it does not list the CVE: no available update fixes it yet.
//
// With network repositories and no cached index that counts (ReadLists),
// the candidates are not established: Unknown, ReasonNoLists, never clean.
func Check(ctx context.Context, sys host.System, versionID string, dbs []*Secdb) Result {
	var r Result
	unknown := func(why Reason, err error) Result {
		r.Status, r.Reason, r.Err = StatusUnknown, why, err
		return r
	}
	branch, ok := Branch(versionID)
	if !ok {
		return unknown(ReasonNotStable, fmt.Errorf("apk: VERSION_ID %q is not a stable release's", versionID))
	}
	r.Branch = branch
	repos, err := ReadRepositories(ctx, sys)
	if err != nil {
		return unknown(ReasonRepositories, err)
	}
	if r.Lists, err = ReadLists(ctx, sys, repos); err != nil {
		return unknown(ReasonRepositories, err)
	}
	need := map[string]bool{}
	fetched := false
	for _, repo := range repos {
		fetched = fetched || network(repo)
		switch {
		case repo.Branch == "":
			r.Other = append(r.Other, repo)
		case repo.Branch != branch:
			return unknown(ReasonOtherBranch, fmt.Errorf("apk: repository %s is of %s, not %s", repo.URL, repo.Branch, branch))
		case secdbRepos[repo.Name]:
			need[repo.Name] = true
		default:
			r.Other = append(r.Other, repo)
		}
	}
	if len(need) == 0 {
		return unknown(ReasonNoRepository, fmt.Errorf("apk: no repository of %s", branch))
	}
	for _, db := range dbs {
		if db != nil && db.Branch == branch {
			delete(need, db.Repo)
		}
	}
	if len(need) > 0 {
		return unknown(ReasonNoData, fmt.Errorf("apk: no secdb file for %s %s", branch, strings.Join(sortedKeys(need), ", ")))
	}
	if fetched && r.Lists.Oldest.IsZero() {
		return unknown(ReasonNoLists, fmt.Errorf("apk: no cached index in %s for the network repositories (arch %q)", IndexCache, r.Lists.Arch))
	}
	inv, err := ReadInventory(ctx, sys)
	if err != nil {
		return unknown(ReasonInventory, err)
	}

	fixes := merge(dbs, branch)
	affected := map[string][]fix{}   // a package's advisories its installed version is below
	byName := map[string]Installed{} // the affected packages
	noted := map[Unknown]bool{}
	note := func(u Unknown) {
		if !noted[u] {
			noted[u] = true
			r.Unknown = append(r.Unknown, u)
		}
	}
	for _, p := range inv {
		if p.Origin == "" {
			note(Unknown{Package: p.Name, Why: WhyNoOrigin})
			continue
		}
		for _, f := range fixes[p.Origin] {
			if f.refused {
				note(Unknown{Package: p.Name, Origin: p.Origin, Version: f.Fixed, Why: WhyFixed})
				continue
			}
			c, err := alpine.CompareVersion(p.Version, f.Fixed)
			if err != nil {
				note(Unknown{Package: p.Name, Origin: p.Origin, Version: p.Version, Why: WhyInstalled})
				break
			}
			if c < 0 {
				affected[p.Name] = append(affected[p.Name], f)
				byName[p.Name] = p
			}
		}
	}
	asked := map[string]string{}
	for name, p := range byName {
		if !pkgName.MatchString(name) {
			note(Unknown{Package: name, Origin: p.Origin, Why: WhyName})
			delete(affected, name)
			continue
		}
		asked[name] = p.Version
	}
	cands := map[string]string{}
	if len(asked) > 0 {
		if cands, err = ReadCandidates(ctx, sys, asked); err != nil {
			return unknown(ReasonCandidates, err)
		}
	}

	groups := map[string]*Group{}
	for _, name := range sortedKeys(affected) {
		p := byName[name]
		cand, listed := cands[name]
		if !listed {
			cand = p.Version
		} else if c, err := alpine.CompareVersion(p.Version, cand); err != nil {
			note(Unknown{Package: name, Origin: p.Origin, Version: cand, Why: WhyCandidate})
			continue
		} else if c >= 0 {
			note(Unknown{Package: name, Origin: p.Origin, Version: cand, Why: WhyDisagree})
			continue
		}
		for _, f := range affected[name] {
			c, err := alpine.CompareVersion(cand, f.Fixed)
			if err != nil {
				note(Unknown{Package: name, Origin: p.Origin, Version: cand, Why: WhyCandidate})
				break
			}
			if c < 0 {
				continue
			}
			g := groups[p.Origin]
			if g == nil {
				g = &Group{Origin: p.Origin}
				groups[p.Origin] = g
			}
			if n := len(g.Binaries); n == 0 || g.Binaries[n-1].Name != name {
				g.Binaries = append(g.Binaries, Binary{Name: name, Installed: p.Version, Candidate: cand})
			}
			if !hasAdvisory(g.Advisories, f.ID) {
				g.Advisories = append(g.Advisories, f.Advisory)
			}
		}
	}
	for _, o := range sortedKeys(groups) {
		g := groups[o]
		sort.Slice(g.Advisories, func(i, j int) bool {
			a, b := g.Advisories[i], g.Advisories[j]
			if a.CVE != b.CVE {
				return a.CVE
			}
			return a.ID < b.ID
		})
		r.Groups = append(r.Groups, *g)
	}
	r.Status = StatusChecked
	return r
}

func hasAdvisory(as []Advisory, id string) bool {
	for _, a := range as {
		if a.ID == id {
			return true
		}
	}
	return false
}

// fix is one advisory of an origin with its effective key; refused when a
// key naming it is not one CompareVersion compares.
type fix struct {
	Advisory
	refused bool
}

// merge joins dbs' advisories for branch by origin and ID, keeping for each
// the highest key naming it and the union of its aliases.
func merge(dbs []*Secdb, branch string) map[string][]fix {
	type key struct{ origin, id string }
	at := map[key]int{}
	out := map[string][]fix{}
	for _, db := range dbs {
		if db == nil || db.Branch != branch {
			continue
		}
		for _, origin := range sortedKeys(db.Origins) {
			for _, a := range db.Origins[origin] {
				k := key{origin, a.ID}
				i, seen := at[k]
				if !seen {
					at[k] = len(out[origin])
					f := fix{Advisory: a}
					f.Aliases = append([]string(nil), a.Aliases...)
					_, err := alpine.CompareVersion(a.Fixed, a.Fixed)
					f.refused = err != nil
					out[origin] = append(out[origin], f)
					continue
				}
				cur := &out[origin][i]
				for _, al := range a.Aliases {
					if !contains(cur.Aliases, al) {
						cur.Aliases = append(cur.Aliases, al)
					}
				}
				if cur.refused {
					continue
				}
				c, err := alpine.CompareVersion(a.Fixed, cur.Fixed)
				switch {
				case err != nil:
					cur.refused, cur.Fixed = true, a.Fixed
				case c > 0:
					cur.Fixed = a.Fixed
				}
			}
		}
	}
	return out
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
