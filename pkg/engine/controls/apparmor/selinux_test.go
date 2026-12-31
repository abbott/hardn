package apparmor_test

import (
	"slices"
	"testing"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/host/detect"
)

const (
	enforceFile = "/sys/fs/selinux/enforce"
	configFile  = "/etc/selinux/config"
)

// rockyConfig is a Rocky Linux 10 host's /etc/selinux/config, its comments cut
// to the ones that name SELINUX= and the modes; seConfig is it with another
// mode.
const rockyConfig = "# This file controls the state of SELinux on the system.\n# SELINUX= can take one of these three values:\n" +
	"#     enforcing - SELinux security policy is enforced.\n#    grubby --update-kernel ALL --args selinux=0\n#\nSELINUX=enforcing\n" +
	"# SELINUXTYPE= can take one of these three values:\nSELINUXTYPE=targeted\n"

func seConfig(mode string) string { return "SELINUX=" + mode + "\nSELINUXTYPE=targeted\n" }

// TestSELinux: the row's lines on dnf's family (the maintainer's words,
// 2026-12-31) and what each was read from. SELinux enforcing now is
// Configured only where it enforces after a restart too, and AppArmor's
// files decide nothing.
func TestSELinux(t *testing.T) {
	config := func(mode string) string { return configFile + ": SELINUX=" + mode }
	for _, c := range []struct {
		row
		evidence []string
	}{
		{row{name: "enforcing", site: site{selinux: "1", seconfig: rockyConfig}, state: engine.Configured, detail: "enforcing"},
			[]string{enforceFile + `: "1"`, config("enforcing")}},
		{row{name: "setenforce 1, the file permissive", site: site{selinux: "1", seconfig: seConfig("permissive")}, state: engine.Partial, detail: "permissive after restart"},
			[]string{enforceFile + `: "1"`, config("permissive")}},
		{row{name: "enforcing, enforcing=0 at boot", site: site{selinux: "1", seconfig: rockyConfig, cmdline: "ro enforcing=0"}, state: engine.Partial, detail: "permissive after restart"},
			[]string{enforceFile + `: "1"`, config("enforcing"), "/proc/cmdline: enforcing=0"}},
		{row{name: "enforcing, the file disabled", site: site{selinux: "1", seconfig: seConfig("disabled")}, state: engine.Partial, detail: "disabled after restart"},
			[]string{enforceFile + `: "1"`, config("disabled")}},
		{row{name: "permissive", site: site{selinux: "0", seconfig: seConfig("permissive")}, state: engine.Partial, detail: "permissive"},
			[]string{enforceFile + `: "0"`}},
		{row{name: "setenforce 0, the file enforcing", site: site{selinux: "0", seconfig: rockyConfig}, state: engine.Partial, detail: "permissive"},
			[]string{enforceFile + `: "0"`}},
		{row{name: "disabled", site: site{seconfig: seConfig("disabled")}, state: engine.NotConfigured, detail: "disabled"},
			[]string{enforceFile + ": absent"}},
		{row{name: "AppArmor's module there and off", site: site{enabled: "N\n", selinux: "1", seconfig: rockyConfig}, state: engine.Configured, detail: "enforcing"},
			[]string{enforceFile + `: "1"`, config("enforcing")}},

		{row{name: "a mode not known", site: site{selinux: "2"}, state: engine.Unknown, detail: cantRead, err: "DETECT_UNRECOGNISED"},
			[]string{enforceFile + `: "2"`}},
		{row{name: "the mode unreadable", site: site{selinux: "1", deny: []string{enforceFile}}, state: engine.Unknown, detail: cantRead, err: "PERMISSION_DENIED"},
			[]string{enforceFile + ": not read"}},
		{row{name: "enforcing, no file", site: site{selinux: "1"}, state: engine.Unknown, detail: cantRead, err: "FILE_NOT_FOUND"},
			[]string{enforceFile + `: "1"`, configFile + ": not read"}},
		{row{name: "enforcing, no mode in the file", site: site{selinux: "1", seconfig: "SELINUXTYPE=targeted\n"}, state: engine.Unknown, detail: cantRead, err: "DETECT_UNRECOGNISED"},
			[]string{enforceFile + `: "1"`, configFile + ": no mode"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.site.plat = rocky102()
			if c.site.enabled == "" {
				c.site.enabled = noParam
			}
			if st := run(t, c.row); !slices.Equal(st.Evidence, c.evidence) {
				t.Errorf("evidence %q, want %q", st.Evidence, c.evidence)
			}
		})
	}
}

// TestSELinuxDistros: the row is SELinux's on every distribution of dnf's
// family, and AppArmor's on the others.
func TestSELinuxDistros(t *testing.T) {
	for _, d := range []detect.Distro{detect.DistroRocky, detect.DistroAlma, detect.DistroRHEL, detect.DistroCentOS, detect.DistroOracle} {
		s := site{plat: rocky102(), enabled: noParam, selinux: "0", facts: func(f *detect.Facts) { f.Platform.Distro = d }}
		run(t, row{site: s, state: engine.Partial, detail: "permissive"})
	}
	for _, p := range []platform{debian13(), ubuntu2604(), pve9()} {
		run(t, row{site: site{plat: p, enabled: noParam, selinux: "1", seconfig: rockyConfig}, state: engine.NotConfigured, detail: offKernel})
	}
}
