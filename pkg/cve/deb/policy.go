package deb

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// The output of "apt-cache policy <pkg>...", one block a package, as apt
// 2.4.15 (ubu2204-test-123), 3.0.4 (deb13-vm) and 3.2.1 (ubuntu26-vm)
// print it:
//
//	openssl:
//	  Installed: 3.5.10-1~deb13u1
//	  Candidate: 3.5.10-1~deb13u1
//	  Version table:
//	 *** 3.5.10-1~deb13u1 500
//	        500 mirror+file:/etc/apt/mirrors/debian-security.list trixie-security/main amd64 Packages
//	        100 /var/lib/dpkg/status
//	     3.5.9-1~deb13u1 500
//	        500 mirror+file:/etc/apt/mirrors/debian.list trixie/main amd64 Packages
//
// Ubuntu adds " (phased N%)" to a version line under phased updates
// (ubu2204-test-123; ubuntu26-vm's recording has none, its upgradable
// versions printed with no mark). The output names no origin (no "o=", "a=" or label): the
// no-argument form does, for each index, and PackageFiles.Release finds a
// source line's there by its URI, suite, component and architecture. On a
// Debian cloud image the URI is a "mirror+file:" list, which names no
// host.
var (
	policyName    = regexp.MustCompile(`^([a-z0-9][a-z0-9+.-]+(?::[a-z0-9][a-z0-9-]*)?):$`)
	policyVersion = regexp.MustCompile(`^ (\*\*\*|   ) (\S+) (-?[0-9]+)(?: \(phased ([0-9]+)%\))?$`)
	policySource  = regexp.MustCompile(`^        (-?[0-9]+) (\S.*)$`)
)

// DpkgStatusIndex is the "index" apt lists for the installed version: the
// status file, not a repository.
const DpkgStatusIndex = "/var/lib/dpkg/status"

// Policy is one package's block of "apt-cache policy".
type Policy struct {
	// Name is the package as apt prints it: "libc6", or "libc6:i386" for
	// a foreign architecture's.
	Name string
	// Installed and Candidate are the installed version and the one apt
	// would install, "" where apt prints "(none)".
	Installed, Candidate string
	// Versions is the version table, in apt's order (by its priority, then
	// newest first).
	Versions []PolicyVersion
}

// PolicyVersion is one version of the version table.
type PolicyVersion struct {
	Version string
	// Current marks the installed version, apt's "***".
	Current bool
	// Priority is the version's pin priority.
	Priority int
	// Phased is set where Ubuntu phases the version's rollout, and
	// PhasedPercent is the share of hosts it is offered to.
	Phased        bool
	PhasedPercent int
	// Sources are the indexes that offer the version, at least one.
	Sources []PolicySource
}

// HasKnownOrigin reports whether at least one of v's sources is a
// repository's index (FromIndex), the form whose origin ParsePackageFiles
// can name. A version offered by the status file alone, or only by lines
// of another form, has no known origin: a candidate without one is Unknown
// to the caller, never a fix.
func (v PolicyVersion) HasKnownOrigin() bool {
	for _, s := range v.Sources {
		if s.Kind == FromIndex {
			return true
		}
	}
	return false
}

// SourceKind is what a version-table source line names.
type SourceKind uint8

// The kinds. The zero value is none.
const (
	// FromStatus: the dpkg status file, DpkgStatusIndex. A version offered
	// by it alone is installed and in no repository's index, as a build a
	// later one superseded.
	FromStatus SourceKind = iota + 1
	// FromIndex: a repository's Packages index, "<URI> <suite>/<component>
	// <arch> Packages".
	FromIndex
	// FromOther: any other form, Raw alone kept. An origin check reads it
	// as no known origin.
	FromOther
)

// PolicySource is one source line under a version.
type PolicySource struct {
	Priority int
	Kind     SourceKind
	// URI, Suite, Component and Arch are a FromIndex line's:
	// "http://security.ubuntu.com/ubuntu", "jammy-security", "main",
	// "amd64". Suite and Component are split at the last "/", so an old
	// "buster/updates/main" reads as suite "buster/updates".
	URI, Suite, Component, Arch string
	// Raw is the line after its priority.
	Raw string
}

// ParsePolicy parses the output of "apt-cache policy <pkg>...", standard
// output alone: a notice line ("N: ...", "W: ...") here is an error. A
// package apt does not know is left out without a word, standard error
// included (linux-image-arm64 on deb13-vm and ubu2204-test-123). Strict: each
// block is the name, then Installed, Candidate and "Version table:" in
// that order, then version lines each with one or more source lines; the
// one "***" version is the Installed one and there is none where
// Installed is "(none)"; the candidate is in the table; no package
// appears twice. Any other line or order is an error naming the line. A
// package asked and not in the output is not noticed here: ParsePolicyFor
// does.
func ParsePolicy(out []byte) ([]Policy, error) {
	if len(out) == 0 {
		return nil, nil
	}
	if out[len(out)-1] != '\n' {
		return nil, fmt.Errorf("deb: apt-cache policy: the last line has no newline: cut short")
	}
	var ps []Policy
	seen := map[string]bool{}
	// step: 0 before a block, 1 after its name, 2 after Installed, 3 after
	// Candidate, 4 in its version table.
	step := 0
	end := func() error {
		if len(ps) == 0 {
			return nil
		}
		p := &ps[len(ps)-1]
		if step != 4 {
			return fmt.Errorf("%s: no version table", p.Name)
		}
		current, candidate := 0, p.Candidate == ""
		for _, v := range p.Versions {
			if len(v.Sources) == 0 {
				return fmt.Errorf("%s: version %s: no source", p.Name, v.Version)
			}
			if v.Current {
				current++
				if v.Version != p.Installed {
					return fmt.Errorf("%s: *** on %s, installed %q", p.Name, v.Version, p.Installed)
				}
			}
			candidate = candidate || v.Version == p.Candidate
		}
		switch {
		case p.Installed != "" && current != 1, p.Installed == "" && current != 0:
			return fmt.Errorf("%s: %d versions marked installed", p.Name, current)
		case !candidate:
			return fmt.Errorf("%s: candidate %s not in the version table", p.Name, p.Candidate)
		}
		return nil
	}
	for i, l := range strings.Split(string(out[:len(out)-1]), "\n") {
		n := i + 1
		bad := func(format string, a ...any) ([]Policy, error) {
			return nil, fmt.Errorf("deb: apt-cache policy: line %d: "+format, append([]any{n}, a...)...)
		}
		if m := policyName.FindStringSubmatch(l); m != nil {
			if err := end(); err != nil {
				return bad("%v", err)
			}
			if seen[m[1]] {
				return bad("%s twice", m[1])
			}
			seen[m[1]] = true
			ps = append(ps, Policy{Name: m[1]})
			step = 1
			continue
		}
		if step == 0 {
			return bad("not a package's name")
		}
		p := &ps[len(ps)-1]
		switch {
		case step == 1 && strings.HasPrefix(l, "  Installed: "):
			v, err := noneOr(l[len("  Installed: "):])
			if err != nil {
				return bad("Installed: %v", err)
			}
			p.Installed, step = v, 2
		case step == 2 && strings.HasPrefix(l, "  Candidate: "):
			v, err := noneOr(l[len("  Candidate: "):])
			if err != nil {
				return bad("Candidate: %v", err)
			}
			p.Candidate, step = v, 3
		case step == 3 && l == "  Version table:":
			step = 4
		case step == 4 && policyVersion.MatchString(l):
			m := policyVersion.FindStringSubmatch(l)
			v := PolicyVersion{Version: m[2], Current: m[1] == "***"}
			var err error
			if v.Priority, err = strconv.Atoi(m[3]); err != nil {
				return bad("priority %q: %v", m[3], err)
			}
			if m[4] != "" {
				v.Phased = true
				if v.PhasedPercent, err = strconv.Atoi(m[4]); err != nil || v.PhasedPercent > 100 {
					return bad("phased %q: not a percentage", m[4])
				}
			}
			p.Versions = append(p.Versions, v)
		case step == 4 && len(p.Versions) > 0 && policySource.MatchString(l):
			m := policySource.FindStringSubmatch(l)
			s, err := policySourceLine(m[1], m[2])
			if err != nil {
				return bad("%v", err)
			}
			v := &p.Versions[len(p.Versions)-1]
			v.Sources = append(v.Sources, s)
		default:
			return bad("not in apt-cache policy's form")
		}
	}
	if err := end(); err != nil {
		return nil, fmt.Errorf("deb: apt-cache policy: at the end: %w", err)
	}
	return ps, nil
}

// ParsePolicyFor is ParsePolicy for output asked of want: each name in
// want must have its block, matched by the name as apt prints it
// ("libc6", "libc6:i386"). A name with none is a *MissingError naming it,
// empty output included, so that a package apt left out is never read as
// one with nothing to fix. Blocks not in want are kept.
func ParsePolicyFor(out []byte, want []string) ([]Policy, error) {
	ps, err := ParsePolicy(out)
	if err != nil {
		return nil, err
	}
	have := make(map[string]bool, len(ps))
	for _, p := range ps {
		have[p.Name] = true
	}
	for _, w := range want {
		if !have[w] {
			return nil, &MissingError{Command: "apt-cache policy", Package: w}
		}
	}
	return ps, nil
}

// noneOr reads an Installed or Candidate value: "(none)" is "", anything
// else one word.
func noneOr(v string) (string, error) {
	switch {
	case v == "(none)":
		return "", nil
	case v == "" || strings.ContainsAny(v, " \t()"):
		return "", fmt.Errorf("%q: not a version", v)
	}
	return v, nil
}

// policySourceLine reads a source line's priority and rest.
func policySourceLine(prio, rest string) (PolicySource, error) {
	s := PolicySource{Raw: rest, Kind: FromOther}
	var err error
	if s.Priority, err = strconv.Atoi(prio); err != nil {
		return s, fmt.Errorf("priority %q: %v", prio, err)
	}
	if rest == DpkgStatusIndex {
		s.Kind = FromStatus
		return s, nil
	}
	f := strings.Split(rest, " ")
	if len(f) != 4 || f[3] != "Packages" || f[0] == "" || f[2] == "" {
		return s, nil
	}
	i := strings.LastIndexByte(f[1], '/')
	if i <= 0 || i == len(f[1])-1 {
		return s, nil
	}
	s.Kind, s.URI, s.Suite, s.Component, s.Arch = FromIndex, f[0], f[1][:i], f[1][i+1:], f[2]
	return s, nil
}
