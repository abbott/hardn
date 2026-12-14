package apt

import (
	"context"
	"slices"

	"github.com/abbott/hardn/pkg/cve/deb"
	"github.com/abbott/hardn/pkg/cve/ubuntu"
	"github.com/abbott/hardn/pkg/host"
)

// UbuntuCandidates is pkg/cve/ubuntu's candidates for keys
// (ubuntu.Affected's): one apt-cache policy for their names, read against
// files (ReadPackageFiles) with the Ubuntu vendor's origins. A key that is
// not in inv's OnDisk, whose name is not one passed to apt-cache, or for
// which apt printed no block has no candidate: ubuntu.Check reads it as
// WhyNoCandidate, never as clean.
//
//   - Origin, of each version: OriginUbuntu where any index offering it is
//     o=Ubuntu; OriginESM where every index offering it is o=UbuntuESM or
//     UbuntuESMApps; OriginOther where another origin offers it;
//     OriginUnknown where an index offering it has no package file, or a
//     source line is of another form. A version only dpkg's status file
//     offers is OriginUbuntu when every index offering any version of the
//     package is Ubuntu's or ESM's, OriginOther when another origin's
//     offers one (that build may be its), OriginUnknown when an index is
//     not known.
//   - Installed is OriginUnknown where apt's installed version is not
//     dpkg's; Version is "" where apt names no candidate.
//   - Held is dpkg's hold; Phased is the candidate's "(phased N%)".
func UbuntuCandidates(ctx context.Context, sys host.System, inv Inventory, files deb.PackageFiles, keys []ubuntu.Key) (map[ubuntu.Key]ubuntu.Candidate, error) {
	byKey := map[ubuntu.Key]deb.Package{}
	for _, p := range inv.OnDisk {
		byKey[ubuntu.Key{Name: p.Name, Arch: p.Arch}] = p
	}
	var names []string
	for _, k := range keys {
		p, ok := byKey[k]
		if n := inv.AptName(p); ok && aptName.MatchString(n) && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	pols, _, err := ReadPolicy(ctx, sys, names)
	if err != nil {
		return nil, err
	}
	out := map[ubuntu.Key]ubuntu.Candidate{}
	for _, k := range keys {
		p, ok := byKey[k]
		if !ok {
			continue
		}
		pol, ok := pols[inv.AptName(p)]
		if !ok {
			continue
		}
		c := ubuntu.Candidate{Version: pol.Candidate, Held: p.Hold}
		if pol.Installed == p.Version {
			c.Installed = ubuntuOrigin(files, pol, pol.Installed)
		}
		if pol.Candidate != "" {
			c.Origin = ubuntuOrigin(files, pol, pol.Candidate)
			for _, pv := range pol.Versions {
				if pv.Version == pol.Candidate {
					c.Phased = pv.Phased
				}
			}
		}
		out[k] = c
	}
	return out, nil
}

// ubuntuSources is what the sources of one version are, by Ubuntu's
// origins.
type ubuntuSources struct{ ubuntu, esm, other, unknown, status bool }

func ubuntuSourcesOf(files deb.PackageFiles, pv deb.PolicyVersion) ubuntuSources {
	var s ubuntuSources
	for _, src := range pv.Sources {
		switch src.Kind {
		case deb.FromStatus:
			s.status = true
		case deb.FromIndex:
			rel, ok := files.Release(src)
			switch {
			case !ok:
				s.unknown = true
			case Ubuntu.vendors(rel.Origin):
				s.ubuntu = true
			case slices.Contains(Ubuntu.Kin, rel.Origin):
				s.esm = true
			default:
				s.other = true
			}
		default:
			s.unknown = true
		}
	}
	return s
}

// ubuntuOrigin is the origin of version in pol's version table, as
// UbuntuCandidates sets it out.
func ubuntuOrigin(files deb.PackageFiles, pol deb.Policy, version string) ubuntu.Origin {
	i := slices.IndexFunc(pol.Versions, func(pv deb.PolicyVersion) bool { return pv.Version == version })
	if i < 0 {
		return ubuntu.OriginUnknown
	}
	s := ubuntuSourcesOf(files, pol.Versions[i])
	switch {
	case s.ubuntu:
		return ubuntu.OriginUbuntu
	case s.unknown:
		return ubuntu.OriginUnknown
	case s.other:
		return ubuntu.OriginOther
	case s.esm:
		return ubuntu.OriginESM
	case !s.status:
		return ubuntu.OriginUnknown
	}
	// Only the status file offers it: Ubuntu's when no other origin
	// offers the package.
	var other bool
	for _, pv := range pol.Versions {
		s := ubuntuSourcesOf(files, pv)
		if s.unknown {
			return ubuntu.OriginUnknown
		}
		other = other || s.other
	}
	if other {
		return ubuntu.OriginOther
	}
	return ubuntu.OriginUbuntu
}
