package apt

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/abbott/hardn/pkg/cve/deb"
	"github.com/abbott/hardn/pkg/host"
)

// The bounds of each apt-cache read: its time (host.RunQuietBounded's limit
// and grace) and its output, stdout and stderr together, past which it is
// killed and the read fails. Each read is logged as byte counts.
const (
	runLimit  = 60 * time.Second
	runGrace  = 5 * time.Second
	MaxOutput = 16 << 20
)

// aptName is a name ReadPolicy and ReadShow pass to apt-cache, a package
// name and an optional ":arch"; aptVersion is the version ReadShow adds
// after "=". A name cannot start with "-", so it is never read as an
// option.
var (
	aptName    = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+(?::[a-z0-9][a-z0-9-]*)?$`)
	aptVersion = regexp.MustCompile(`^[A-Za-z0-9.+~:-]+$`)
)

// ErrArg is a name or version not passed to apt-cache.
var ErrArg = errors.New("apt: not a package name or version passed to apt-cache")

// run runs apt-cache with args, read-only, bounded. Standard error is not
// read: a package apt does not know is noticed by its absence from
// standard output. An exit other than 0 is an error unless exitOK.
func run(ctx context.Context, sys host.System, exitOK bool, args ...string) ([]byte, error) {
	res, err := host.RunQuietBounded(ctx, sys, runLimit, runGrace, MaxOutput, "apt-cache", args...)
	if err != nil {
		var ee *host.ExitError
		if !exitOK || !errors.As(err, &ee) {
			return nil, fmt.Errorf("apt: %w", err)
		}
	}
	return res.Stdout, nil
}

// ReadPolicy runs "apt-cache policy" for names, each as AptName gives it,
// and returns each one's block by name. A name apt printed no block for is
// in missing, in names' order: Unknown to the caller, never "not
// affected". A name not in aptName's form, a failed run or output
// deb.ParsePolicy refuses is an error. No names runs nothing.
func ReadPolicy(ctx context.Context, sys host.System, names []string) (map[string]deb.Policy, []string, error) {
	if len(names) == 0 {
		return map[string]deb.Policy{}, nil, nil
	}
	for _, n := range names {
		if !aptName.MatchString(n) {
			return nil, nil, fmt.Errorf("%w: %q", ErrArg, n)
		}
	}
	out, err := run(ctx, sys, false, append([]string{"policy"}, names...)...)
	if err != nil {
		return nil, nil, err
	}
	ps, err := deb.ParsePolicyFor(out, names)
	var me *deb.MissingError
	if errors.As(err, &me) {
		ps, err = deb.ParsePolicy(out)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("apt: %w", err)
	}
	got := make(map[string]deb.Policy, len(ps))
	for _, p := range ps {
		got[p.Name] = p
	}
	var missing []string
	for _, n := range names {
		if _, ok := got[n]; !ok && !slices.Contains(missing, n) {
			missing = append(missing, n)
		}
	}
	return got, missing, nil
}

// Want is one version asked of apt-cache show: Name as AptName gives it,
// and Version.
type Want struct {
	Name, Version string
}

func (w Want) arg() string { return w.Name + "=" + w.Version }

// ReadShow runs "apt-cache show name=version" for wants and returns each
// one's paragraph. A want with no paragraph whose Package, Version and,
// for "name:arch", Architecture are its own, or with two such paragraphs
// whose Source or source version differ, is in missing: its source
// version is not known. An exit other than 0 is read as the output allows,
// since apt-cache show fails as a whole for one version it does not find
// [unverified]; each want is checked for in the output all the same.
func ReadShow(ctx context.Context, sys host.System, wants []Want) (map[Want]deb.Show, []Want, error) {
	if len(wants) == 0 {
		return map[Want]deb.Show{}, nil, nil
	}
	args := []string{"show"}
	for _, w := range wants {
		if !aptName.MatchString(w.Name) || !aptVersion.MatchString(w.Version) {
			return nil, nil, fmt.Errorf("%w: %q", ErrArg, w.arg())
		}
		args = append(args, w.arg())
	}
	out, err := run(ctx, sys, true, args...)
	if err != nil {
		return nil, nil, err
	}
	shows, err := deb.ParseShow(out)
	if err != nil {
		return nil, nil, fmt.Errorf("apt: %w", err)
	}
	got := map[Want]deb.Show{}
	var missing []Want
	for _, w := range wants {
		name, arch, _ := strings.Cut(w.Name, ":")
		var found []deb.Show
		for _, s := range shows {
			if s.Package == name && s.Version == w.Version && (arch == "" || s.Arch == arch) {
				found = append(found, s)
			}
		}
		agree := len(found) > 0
		for _, s := range found {
			agree = agree && s.Source == found[0].Source && s.SourceVersion == found[0].SourceVersion
		}
		if !agree {
			if !slices.Contains(missing, w) {
				missing = append(missing, w)
			}
			continue
		}
		got[w] = found[0]
	}
	return got, missing, nil
}

// ReadPackageFiles runs "apt-cache policy" with no argument and parses it
// (deb.ParsePackageFiles): every index apt reads and its Release fields,
// the origins CheckOrigin and ReadLists read.
func ReadPackageFiles(ctx context.Context, sys host.System) (deb.PackageFiles, error) {
	out, err := run(ctx, sys, false, "policy")
	if err != nil {
		return nil, err
	}
	files, err := deb.ParsePackageFiles(out)
	if err != nil {
		return nil, fmt.Errorf("apt: %w", err)
	}
	return files, nil
}
