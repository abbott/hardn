package dnf

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
)

// The installed packages the advisories name, and their source packages:
// the caller groups the advisories' binary packages by source package, as
// apt's are (curl and libcurl are one group, curl, however many advisories
// name them). One rpm query, read-only, after the lists: ReadSources.
//
// It only groups. A package rpm does not answer for, or whose SOURCERPM is
// not in rpm's form, keeps a group of its own name; the advisories' CVEs
// stay with the packages Read put them with.

// Installed is one installed package as rpm lists it.
type Installed struct {
	Name string
	EVR  EVR
	Arch string
	// Source is its source package's name, from SOURCERPM; "" where
	// SOURCERPM is not in rpm's form (sourceName).
	Source string
}

// The rpm read of the advisories' packages: one quiet, bounded query, its
// time rpmLimit and rpmGrace (kernel.go), its output under
// maxSourceOutput. Every name is nameRE's (ParseNEVRA's), at most
// maxSourceName bytes, and at most maxSourceNames of them.
const (
	// sourceQF is the query format, one installed package a line;
	// %{EPOCHNUM} is 0 for a package with no epoch.
	sourceQF        = `%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH} %{SOURCERPM}\n`
	maxSourceOutput = 1 << 20
	maxSourceNames  = 4096
	maxSourceName   = 256
)

// sourceArgs are rpm's arguments for names.
func sourceArgs(names []string) []string {
	return append([]string{"-q", "--qf", sourceQF}, names...)
}

// ErrSourceNames: ReadSources was given a name it does not pass to rpm, or
// too many.
var ErrSourceNames = errors.New("dnf: names not passed to rpm")

// Names are the binary package names r's advisories and k's name, sorted,
// each once: ReadSources' names.
func Names(r Result, k Kernels) []string {
	var names []string
	for _, a := range r.Advisories {
		for _, p := range a.Packages {
			names = append(names, p.Name)
		}
	}
	for _, a := range k.Advisories {
		for _, p := range a.Packages {
			names = append(names, p.Name)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// ReadSources reads the installed packages of names, with their source
// packages, through sys: rpm -q --qf sourceQF <names>, read-only, quiet and
// bounded (host.RunQuietBounded). It changes nothing. The map holds each
// name rpm lists, every installed instance of it (an installonly kernel
// package, a second arch); a name rpm reports not installed, or does not
// answer for, has no entry.
//
// rpm exits non-zero when a name is not installed, printing "package <name>
// is not installed"; such an exit is taken only with one of those lines.
// Any other failure, a line not in sourceQF's form or naming a package not
// asked for, anything else on stderr, or names not passed (a name not
// nameRE's, over maxSourceName, more than maxSourceNames: ErrSourceNames)
// is an error, and nothing is grouped.
func ReadSources(ctx context.Context, sys host.System, names []string) (map[string][]Installed, error) {
	if len(names) == 0 {
		return map[string][]Installed{}, nil
	}
	if len(names) > maxSourceNames {
		return nil, fmt.Errorf("%d names, over %d: %w", len(names), maxSourceNames, ErrSourceNames)
	}
	asked := map[string]bool{}
	for _, n := range names {
		if len(n) > maxSourceName || !nameRE.MatchString(n) {
			return nil, fmt.Errorf("name %q: %w", clip(n), ErrSourceNames)
		}
		asked[n] = true
	}
	args := sourceArgs(names)
	cmd := "rpm -q --qf ... (" + fmt.Sprint(len(names)) + " names)"
	res, err := host.RunQuietBounded(ctx, sys, rpmLimit, rpmGrace, maxSourceOutput, "rpm", args...)
	var exit *host.ExitError
	if err != nil && (!errors.As(err, &exit) || exit.ExitCode <= 0) {
		return nil, fmt.Errorf("dnf: %s: %w", cmd, err)
	}
	out := map[string][]Installed{}
	missing := 0
	notInstalled := func(l string) bool {
		name, ok := strings.CutPrefix(l, "package ")
		name, ok2 := strings.CutSuffix(name, " is not installed")
		if ok && ok2 && asked[name] {
			missing++
			return true
		}
		return false
	}
	if len(res.Stderr) > 0 {
		for _, l := range strings.Split(strings.TrimSuffix(string(res.Stderr), "\n"), "\n") {
			if !notInstalled(l) {
				return nil, fmt.Errorf("dnf: %s: printed %q on stderr: %w", cmd, clip(l), detect.ErrUnrecognised)
			}
		}
	}
	if len(res.Stdout) > 0 {
		if res.Stdout[len(res.Stdout)-1] != '\n' {
			return nil, fmt.Errorf("dnf: %s: no newline at the end: %w", cmd, detect.ErrUnrecognised)
		}
		for _, l := range strings.Split(strings.TrimSuffix(string(res.Stdout), "\n"), "\n") {
			if notInstalled(l) {
				continue
			}
			p, err := parseInstalled(l)
			if err != nil || !asked[p.Name] {
				return nil, fmt.Errorf("dnf: %s: line %q: %w", cmd, clip(l), detect.ErrUnrecognised)
			}
			out[p.Name] = append(out[p.Name], p)
		}
	}
	if exit != nil && missing == 0 {
		return nil, fmt.Errorf("dnf: %s: %w", cmd, err)
	}
	return out, nil
}

// parseInstalled reads one line of sourceQF's form: "<name>
// <epoch>:<version>-<release>.<arch> <SOURCERPM>". The arch is after the
// last "." of the second field, the release after the last "-" before it.
// What does not read back as the line is refused.
func parseInstalled(l string) (Installed, error) {
	bad := func() (Installed, error) {
		return Installed{}, fmt.Errorf("%q is not <name> <epoch>:<version>-<release>.<arch> <source rpm>: %w", clip(l), detect.ErrUnrecognised)
	}
	f := strings.Split(l, " ")
	if len(f) != 3 || len(f[0]) > maxSourceName || !nameRE.MatchString(f[0]) {
		return bad()
	}
	epoch, rest, ok := strings.Cut(f[1], ":")
	dot := strings.LastIndexByte(rest, '.')
	if !ok || !evrEpochRE.MatchString(epoch) || dot < 0 {
		return bad()
	}
	vr, arch := rest[:dot], rest[dot+1:]
	dash := strings.LastIndexByte(vr, '-')
	if dash < 0 || !rpmArchRE.MatchString(arch) {
		return bad()
	}
	e, err := ParseEVR(epoch + ":" + vr)
	if err != nil || e.Release == "" || e.Version != vr[:dash] || e.Release != vr[dash+1:] {
		return bad()
	}
	return Installed{Name: f[0], EVR: e, Arch: arch, Source: sourceName(f[2])}, nil
}

// sourceName is the source package's name in rpm's SOURCERPM,
// "<name>-<version>-<release>.src.rpm": curl-7.76.1-31.el9.src.rpm is curl.
// "" for anything else: "(none)", a .nosrc.rpm, a part not in rpm's form.
func sourceName(s string) string {
	rest, ok := strings.CutSuffix(s, ".src.rpm")
	if !ok {
		return ""
	}
	i := strings.LastIndexByte(rest, '-')
	if i < 0 || !verRE.MatchString(rest[i+1:]) {
		return ""
	}
	rest = rest[:i]
	i = strings.LastIndexByte(rest, '-')
	if i < 0 || !verRE.MatchString(rest[i+1:]) {
		return ""
	}
	name := rest[:i]
	if len(name) > maxSourceName || !nameRE.MatchString(name) {
		return ""
	}
	return name
}
