package apk

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
)

// candidateLimit bounds apk version's run; past it, and candidateGrace
// more, the read fails (host.RunBounded).
const (
	candidateLimit = 60 * time.Second
	candidateGrace = 5 * time.Second
)

// VersionArgs is the read of candidates for names: "apk version -l '<'"
// naming them, sorted. It lists each named package whose installed version
// is below the one its repositories offer, from the cached indexes: it
// fetches no index (design-cve.md §4, apk: apk-tools refreshes an index
// only for a command that writes).
func VersionArgs(names []string) []string {
	sorted := append([]string(nil), names...)
	sort.Strings(sorted)
	return append([]string{"version", "-l", "<"}, sorted...)
}

// ParseVersionList parses the output of VersionArgs for the packages
// installed names, each mapped to its installed version, into each listed
// package's candidate. The form is apk-tools 3.0's on Alpine 3.23 and 3.24
// (testdata/README): an optional header "Installed: Available:", then
// per line "<name>-<installed> < <available>", the columns apart by spaces.
// A line of any other form, a package not asked or not at its installed
// version, or one twice, is an error: the candidates are then not
// established. A package asked and not listed is not below its candidate:
// apk offers nothing newer.
func ParseVersionList(out []byte, installed map[string]string) (map[string]string, error) {
	cands := map[string]string{}
	for i, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		switch {
		case len(f) == 0:
			continue
		case i == 0 && len(f) == 2 && f[0] == "Installed:" && f[1] == "Available:":
			continue
		case len(f) != 3 || f[1] != "<" || !printable(f[2]):
			return nil, fmt.Errorf("apk: apk version: line %d: %q: %w", i+1, l, detect.ErrUnrecognised)
		}
		name := ""
		for j := strings.IndexByte(f[0], '-'); j >= 0; {
			if v, ok := installed[f[0][:j]]; ok && f[0][j+1:] == v {
				if name != "" {
					return nil, fmt.Errorf("apk: apk version: line %d: %q names two packages: %w", i+1, f[0], detect.ErrUnrecognised)
				}
				name = f[0][:j]
			}
			k := strings.IndexByte(f[0][j+1:], '-')
			if k < 0 {
				break
			}
			j += k + 1
		}
		switch {
		case name == "":
			return nil, fmt.Errorf("apk: apk version: line %d: %q is no package asked at its installed version: %w", i+1, f[0], detect.ErrUnrecognised)
		case cands[name] != "":
			return nil, fmt.Errorf("apk: apk version: line %d: %s twice: %w", i+1, name, detect.ErrUnrecognised)
		}
		cands[name] = f[2]
	}
	return cands, nil
}

// ReadCandidates runs VersionArgs for installed's packages and parses its
// output. Anything on stderr, or an exit other than 0, is an error. It
// changes nothing: apk version only reads.
func ReadCandidates(ctx context.Context, sys host.System, installed map[string]string) (map[string]string, error) {
	names := make([]string, 0, len(installed))
	for n := range installed {
		if !pkgName.MatchString(n) {
			return nil, fmt.Errorf("apk: package name %q: %w", n, detect.ErrUnrecognised)
		}
		names = append(names, n)
	}
	res, err := host.RunBounded(ctx, sys, candidateLimit, candidateGrace, "apk", VersionArgs(names)...)
	if err != nil {
		return nil, fmt.Errorf("apk: %w", err)
	}
	if len(strings.TrimSpace(string(res.Stderr))) > 0 {
		return nil, fmt.Errorf("apk: apk version wrote to stderr: %q: %w", firstLine(res.Stderr), detect.ErrUnrecognised)
	}
	return ParseVersionList(res.Stdout, installed)
}

func firstLine(b []byte) string {
	l, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	return l
}
