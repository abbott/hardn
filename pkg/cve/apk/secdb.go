// Package apk is the CVE check's reader for Alpine
// (_internal/docs/engineering/engine/design-cve.md §4, unit U4): Alpine's
// security database (secdb) for the host's branch, the installed packages
// with their origins, and the candidates apk would install for the affected
// ones, joined by the rule. It reads files and runs one read-only apk
// command through host.System, and changes nothing.
//
// Everything is strict. What is not established is Unknown, a host-level
// Reason or a per-package Unknown, and never "not affected": a CVE the check
// hides is the failure it is built against.
package apk

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/abbott/hardn/pkg/host/detect"
)

// MaxSecdb is the largest secdb file parsed: the design's cap per file
// (design-cve.md §4). The v3.23 files fetched on 2026-12-13 were 101 KiB
// (main) and 168 KiB (community).
const MaxSecdb = 1 << 20

// Bounds on the strings a secdb file carries, past which the file is
// refused rather than carried to a screen.
const (
	maxName = 128 // an origin's name
	maxKey  = 64  // a secfixes key, a version
	maxID   = 256 // one id entry, "CVE-2020-29568 XSA-349"
)

// Advisory is one id a secfixes key names, for one origin. Fixed is the key:
// the first version with the fix. CVE is whether ID is a CVE id; when it is
// not, ID is the entry as secdb gives it ("XSA-248", "GHSA-...", "CVE
// pending (#2039)"), reported as it is, never merged into a CVE. Aliases are
// the other ids of a CVE's entry that are not CVE ids ("XSA-349" of
// "CVE-2020-29568 XSA-349").
type Advisory struct {
	ID      string
	CVE     bool
	Aliases []string
	Fixed   string
}

// Secdb is one parsed secdb file: Branch its distroversion ("v3.23"), Repo
// its reponame ("main"), and Origins each origin's advisories. A key "0"
// (not affected) is left out.
type Secdb struct {
	Branch, Repo string
	Origins      map[string][]Advisory
	entries      int
}

// Entries is the number of id entries the file carries, those under "0"
// included (CountEntries).
func (s *Secdb) Entries() int { return s.entries }

var (
	// cveID is a CVE id: CVE-<year>-<four or more digits>.
	cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
	// pkgName is a package name hardn takes from secdb or passes to apk:
	// it cannot start with "-", so apk cannot read it as an option, and
	// holds nothing a screen would interpret.
	pkgName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]*$`)
	// branchForm is a stable branch's distroversion.
	branchForm = regexp.MustCompile(`^v[0-9]+\.[0-9]+$`)
)

// ParseSecdb parses one secdb file, which must be for branch ("v3.23") and
// repo ("main" or "community"). It refuses a file over MaxSecdb, one that is
// not exactly the shape secdb has (a key it does not know, a key twice, a
// value of another type, data after the object), a distroversion or
// reponame other than asked, and an origin twice.
func ParseSecdb(data []byte, branch, repo string) (*Secdb, error) {
	s, err := parseSecdb(data)
	if err != nil {
		return nil, err
	}
	if s.Branch != branch {
		return nil, fmt.Errorf("apk: secdb: distroversion %q, not %q: %w", s.Branch, branch, detect.ErrUnrecognised)
	}
	if s.Repo != repo {
		return nil, fmt.Errorf("apk: secdb: reponame %q, not %q: %w", s.Repo, repo, detect.ErrUnrecognised)
	}
	return s, nil
}

// CountEntries parses data as ParseSecdb does, without the branch and repo
// asked, and returns its number of id entries, each element of each
// secfixes list, "0" keys included: the fetcher's sanity floor
// (design-cve.md §4, "Sanity floors"). The v3.23 files of 2026-12-13
// carried 4032 (main) and 7423 (community).
func CountEntries(data []byte) (int, error) {
	s, err := parseSecdb(data)
	if err != nil {
		return 0, err
	}
	return s.entries, nil
}

func parseSecdb(data []byte) (*Secdb, error) {
	if len(data) > MaxSecdb {
		return nil, fmt.Errorf("apk: secdb: %d bytes, over %d: %w", len(data), MaxSecdb, detect.ErrUnrecognised)
	}
	s := &Secdb{Origins: map[string][]Advisory{}}
	var havePackages bool
	err := object(data, true, func(key string, val json.RawMessage) error {
		switch key {
		case "distroversion":
			if err := str(val, &s.Branch); err != nil {
				return err
			}
			if !branchForm.MatchString(s.Branch) {
				return fmt.Errorf("distroversion %q", s.Branch)
			}
		case "reponame":
			if err := str(val, &s.Repo); err != nil {
				return err
			}
			if !pkgName.MatchString(s.Repo) || len(s.Repo) > maxName {
				return fmt.Errorf("reponame %q", s.Repo)
			}
		case "apkurl", "urlprefix":
			var v string
			return str(val, &v)
		case "archs":
			var v []string
			return list(val, &v)
		case "packages":
			havePackages = true
			return s.packages(val)
		default:
			return fmt.Errorf("unknown key %q", key)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("apk: secdb: %v: %w", err, detect.ErrUnrecognised)
	}
	if s.Branch == "" || s.Repo == "" || !havePackages {
		return nil, fmt.Errorf("apk: secdb: no distroversion, reponame or packages: %w", detect.ErrUnrecognised)
	}
	return s, nil
}

// packages reads the packages array: each element {"pkg": {"name": ...,
// "secfixes": {...}}} and nothing else.
func (s *Secdb) packages(val json.RawMessage) error {
	var elems []json.RawMessage
	if err := list(val, &elems); err != nil {
		return err
	}
	for i, e := range elems {
		var name string
		var fixes []Advisory
		var haveName, haveFixes bool
		err := object(e, false, func(key string, pkg json.RawMessage) error {
			if key != "pkg" {
				return fmt.Errorf("unknown key %q", key)
			}
			return object(pkg, false, func(key string, v json.RawMessage) error {
				switch key {
				case "name":
					haveName = true
					if err := str(v, &name); err != nil {
						return err
					}
					if !pkgName.MatchString(name) || len(name) > maxName {
						return fmt.Errorf("name %q", name)
					}
				case "secfixes":
					haveFixes = true
					var err error
					fixes, err = s.secfixes(v)
					return err
				default:
					return fmt.Errorf("unknown key %q", key)
				}
				return nil
			})
		})
		switch {
		case err != nil:
			return fmt.Errorf("packages[%d]: %v", i, err)
		case !haveName || !haveFixes:
			return fmt.Errorf("packages[%d]: no name or no secfixes", i)
		}
		if _, twice := s.Origins[name]; twice {
			return fmt.Errorf("packages[%d]: %s twice", i, name)
		}
		s.Origins[name] = fixes
	}
	return nil
}

// secfixes reads one origin's secfixes: each key a fixed version, each
// value a list of id entries. Key "0" is counted and left out.
func (s *Secdb) secfixes(val json.RawMessage) ([]Advisory, error) {
	out := []Advisory{}
	err := object(val, false, func(key string, v json.RawMessage) error {
		if key == "" || len(key) > maxKey || !printable(key) {
			return fmt.Errorf("secfixes key %q", key)
		}
		var ids []string
		if err := list(v, &ids); err != nil {
			return fmt.Errorf("secfixes %q: %v", key, err)
		}
		for _, id := range ids {
			if id == "" || len(id) > maxID || !printable(id) {
				return fmt.Errorf("secfixes %q: id %q", key, id)
			}
			s.entries++
			if key == "0" {
				continue
			}
			out = append(out, splitID(id, key)...)
		}
		return nil
	})
	return out, err
}

// splitID reads one id entry under key: each CVE id in it is an Advisory,
// with the entry's other ids as aliases; an entry with no CVE id is one
// Advisory, not a CVE, holding the entry as it is.
func splitID(entry, key string) []Advisory {
	var cves, others []string
	for _, f := range strings.Fields(entry) {
		if cveID.MatchString(f) {
			cves = append(cves, f)
		} else {
			others = append(others, f)
		}
	}
	if len(cves) == 0 {
		return []Advisory{{ID: entry, Fixed: key}}
	}
	out := make([]Advisory, 0, len(cves))
	for _, c := range cves {
		out = append(out, Advisory{ID: c, CVE: true, Aliases: others, Fixed: key})
	}
	return out
}

// printable is s in printable ASCII, the space included.
func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// object reads raw as exactly one JSON object, calling field for each
// member in order. A key twice is an error (encoding/json would keep the
// last one silently); top also refuses anything after the object.
func object(raw []byte, top bool, field func(key string, val json.RawMessage) error) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return errors.New("not an object")
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := t.(string)
		if !ok {
			return errors.New("not an object")
		}
		if seen[key] {
			return fmt.Errorf("key %q twice", key)
		}
		seen[key] = true
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return err
		}
		if err := field(key, v); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil { // the closing brace
		return err
	}
	if top {
		if _, err := dec.Token(); err != io.EOF {
			return errors.New("data after the object")
		}
	}
	return nil
}

// str reads raw as a JSON string, refusing null and any other type.
func str(raw json.RawMessage, v *string) error {
	if len(raw) == 0 || raw[0] != '"' {
		return errors.New("not a string")
	}
	return json.Unmarshal(raw, v)
}

// list reads raw as a JSON array into v, refusing null and any other type.
func list(raw json.RawMessage, v any) error {
	if len(raw) == 0 || raw[0] != '[' {
		return errors.New("not an array")
	}
	return json.Unmarshal(raw, v)
}
