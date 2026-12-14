package dnf

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/abbott/hardn/pkg/host/detect"
)

// NEVRA is a package as dnf's updateinfo list prints it:
// <name>-[<epoch>:]<version>-<release>.<arch>, the epoch left out when it
// is 0 (dnf's evr).
type NEVRA struct {
	Name    string
	Epoch   int // 0 when dnf printed none
	Version string
	Release string
	Arch    string
}

// String is n as dnf prints it.
func (n NEVRA) String() string {
	e := ""
	if n.Epoch != 0 {
		e = strconv.Itoa(n.Epoch) + ":"
	}
	return n.Name + "-" + e + n.Version + "-" + n.Release + "." + n.Arch
}

// The parts of a NEVRA, as rpm allows them in the packages the fixtures
// list (every NEVRA of ten hosts' lists, 2026-12-13): a name starts with a
// letter, digit or underscore and holds "+" (libstdc++); a version or
// release holds no "-"; an arch is lowercase (x86_64, noarch, aarch64).
var (
	nameRE    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+-]*$`)
	versionRE = regexp.MustCompile(`^[A-Za-z0-9._+~^]+$`)
	archRE    = regexp.MustCompile(`^[a-z0-9_]+$`)
	epochRE   = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)
)

// ParseNEVRA reads s as dnf prints a package: the arch after the last ".",
// the release after the last "-" before it, the version (with an epoch
// "<n>:" before it) after the "-" before that, the name the rest. Anything
// that does not read back as s, an epoch of 0 or with a leading zero
// included, is refused with detect.ErrUnrecognised.
func ParseNEVRA(s string) (NEVRA, error) {
	bad := func() (NEVRA, error) {
		return NEVRA{}, fmt.Errorf("package %q is not <name>-[<epoch>:]<version>-<release>.<arch>: %w", s, detect.ErrUnrecognised)
	}
	dot := strings.LastIndexByte(s, '.')
	if dot < 0 {
		return bad()
	}
	rest, arch := s[:dot], s[dot+1:]
	dash := strings.LastIndexByte(rest, '-')
	if dash < 0 {
		return bad()
	}
	rest, release := rest[:dash], rest[dash+1:]
	dash = strings.LastIndexByte(rest, '-')
	if dash < 0 {
		return bad()
	}
	name, ev := rest[:dash], rest[dash+1:]
	n := NEVRA{Name: name, Version: ev, Release: release, Arch: arch}
	if e, v, ok := strings.Cut(ev, ":"); ok {
		if !epochRE.MatchString(e) {
			return bad()
		}
		n.Epoch, _ = strconv.Atoi(e)
		n.Version = v
	}
	if !nameRE.MatchString(n.Name) || !versionRE.MatchString(n.Version) ||
		!versionRE.MatchString(n.Release) || !archRE.MatchString(n.Arch) || n.String() != s {
		return bad()
	}
	return n, nil
}

// IsKernel reports whether name is a kernel package: one dnf installs
// beside the running kernel, used from the next boot. Any package named
// kernel or kernel-* is one, flavour or part (kernel-uek-container,
// kernel-zfcpdump-core, kernel-64k-core, kernel-rt-core), unless it is in
// the userspace set: packages updated in place, or never booted.
//
// The set, from the fixtures' installed kernel packages (rpm -qa
// 'kernel*' on ten hosts, 2026-12-13) and RHEL's kernel packaging:
//   - seen on the hosts: kernel-tools, kernel-tools-libs. The kernels seen:
//     kernel, kernel-core, kernel-modules, kernel-modules-core,
//     kernel-uek-core, kernel-uek-modules-core.
//   - from RHEL's packaging, not seen: kernel-headers (userspace headers,
//     as Grype leaves them out), kernel-cross-headers, kernel-doc and any
//     -doc (kernel-uek-doc), kernel-devel and any -devel
//     (kernel-tools-libs-devel, kernel-rt-devel), any -devel-matched,
//     kernel-abi-stablelists (kernel-abi-whitelists on EL8),
//     kernel-srpm-macros, kernel-rpm-macros, kernel-selftests-internal,
//     and the debuginfo forms (kernel-debuginfo,
//     kernel-debuginfo-common-x86_64, kernel-rt-debuginfo).
func IsKernel(name string) bool {
	if name != "kernel" && !strings.HasPrefix(name, "kernel-") {
		return false
	}
	switch name {
	case "kernel-headers", "kernel-cross-headers", "kernel-tools", "kernel-tools-libs",
		"kernel-abi-stablelists", "kernel-abi-whitelists", "kernel-srpm-macros",
		"kernel-rpm-macros", "kernel-selftests-internal":
		return false
	}
	for _, s := range []string{"-devel", "-devel-matched", "-doc", "-debuginfo"} {
		if strings.HasSuffix(name, s) {
			return false
		}
	}
	return !strings.Contains(name, "-debuginfo-")
}
