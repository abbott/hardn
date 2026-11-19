package updates_test

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/dnfauto"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

// TestSectionRows: each state of the section the hosts' screens don't
// draw: a job masked or missing, a timer off after restart, Enable "0", a
// record hardn can't read, an "always" interval, crond's jobs unread; and
// a host on but with apt's settings unread is offered Enable, saying so,
// not shown on outside hardn. On Rocky Linux: the install timer off after
// restart, stopped and starting after restart (its name whole), or masked
// for this boot; automatic.conf unread or changed since hardn; rpm unread,
// drawing no timer row. On Raspberry Pi OS the row says the Pi's own
// packages are not upgraded.
func TestSectionRows(t *testing.T) {
	for _, tt := range []struct {
		name  string
		host  func(*testing.T) *model
		shows []string
		not   string
	}{
		{"masked", func(t *testing.T) *model { return newHost(t, "masked") },
			[]string{"Upgrade Timer Masked apt-daily-upgrade.service"}, ""},
		{"missing", func(t *testing.T) *model { return newHost(t, "missing") },
			[]string{"Upgrade Timer Missing apt-daily-upgrade.service"}, ""},
		{"off after restart", func(t *testing.T) *model {
			m := aptHost(t, debian13(), autoOn)
			m.units["is-active apt-daily-upgrade.timer"], m.units["is-enabled apt-daily-upgrade.timer"] = "active", "disabled"
			return m
		}, []string{"Upgrade Timer Off after restart"}, ""},
		{"Enable 0", func(t *testing.T) *model { return newHost(t, "enable-off") },
			[]string{"Periodic Jobs Off by 99site"}, ""},
		{"record unreadable", func(t *testing.T) *model { return newHost(t, "corrupt-record") },
			[]string{"Turned on by Can't read hardn's record"}, ""},
		{"always", func(t *testing.T) *model {
			m := aptHost(t, debian13(), autoOn)
			m.file(confDir+"/99site", "APT::Periodic::Unattended-Upgrade \"always\";\n")
			return m
		}, []string{"Upgrades Each run by 99site"}, ""},
		{"jobs unread", func(t *testing.T) *model {
			m := newModel(t, alpine323())
			m.f.AddSymlink("/etc/periodic/hourly/loop", "/etc/periodic/hourly/loop")
			return m
		}, []string{"Other Jobs Can't read"}, ""},
		{"on, apt's settings unread", func(t *testing.T) *model {
			m := aptHost(t, debian13(), autoOn)
			m.file(confDir+"/99site", "Unattended-Upgrade::Origins-Pattern:: \"origin=Debian\";\n")
			return m
		}, []string{"+ unattended-upgrades", "1) Enable automatic updates"}, "Turned on outside hardn"},
		{"Raspberry Pi OS", func(t *testing.T) *model {
			m := aptHost(t, debian13(), autoOn)
			m.facts.Platform.Variant = detect.VariantRaspiOS
			return m
		}, []string{"+ unattended-upgrades", "Pi packages not upgraded"}, ""},
		{"Debian: no Pi line", func(t *testing.T) *model { return aptHost(t, debian13(), autoOn) },
			[]string{"+ unattended-upgrades"}, "Pi packages"},
		{"dnf, off after restart", func(t *testing.T) *model {
			m := dnfHost(t, true)
			m.units["is-active "+dnfauto.InstallTimer], m.units["is-enabled "+dnfauto.InstallTimer] = "active", "disabled"
			return m
		}, []string{"Install Timer Off after restart"}, ""},
		{"dnf, starts after restart", func(t *testing.T) *model {
			m := dnfHost(t, true)
			m.units["is-enabled "+dnfauto.InstallTimer] = "enabled"
			return m
		}, []string{"Partial ~ starts after restart", "Install Timer Stopped " + dnfauto.InstallTimer}, ""},
		{"dnf, masked for this boot", func(t *testing.T) *model {
			m := dnfHost(t, true)
			m.units["is-enabled "+dnfauto.InstallTimer] = "masked-runtime"
			return m
		}, []string{"Install Timer Masked"}, ""},
		{"dnf, automatic.conf unread", func(t *testing.T) *model {
			m := dnfHost(t, true)
			m.file(dnfauto.Conf, strings.Replace(dnfConf, "upgrade_type = default", "upgrade_type = all", 1))
			return m
		}, []string{"Updates Can't read"}, "by automatic.conf"},
		{"dnf, automatic.conf changed since hardn", func(t *testing.T) *model {
			m := newHost(t, "by-hardn-rocky")
			data, err := m.f.ReadFile(t.Context(), dnfauto.Conf)
			if err != nil {
				t.Fatal(err)
			}
			m.file(dnfauto.Conf, string(data)+"# an operator's line\n")
			return m
		}, []string{"Updates Security only changed since hardn"}, ""},
		{"dnf, rpm unread", func(t *testing.T) *model {
			m := dnfHost(t, true)
			m.f.Respond(hostfake.Response{Stderr: "error: rpmdb: damaged header\n", ExitCode: 1}, "rpm", "-q", dnfauto.Package)
			return m
		}, []string{"dnf-automatic Can't read"}, "Install Timer"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := play(tt.host(t), false)
			for _, w := range tt.shows {
				if !shows(p.out, w) {
					t.Errorf("no %q in\n%s", w, p.out)
				}
			}
			if tt.not != "" && strings.Contains(p.out, tt.not) {
				t.Errorf("%q in\n%s", tt.not, p.out)
			}
		})
	}
}

// TestUpdatesRow: the Updates row (gallery-updates-row.md §4) on apt and
// Alpine hosts: what the origins allow, after the timers and before
// Proxmox VE's row, or after crond; Can't read where apt's settings are
// not read with the package installed or unknown; no row with the package
// not installed (the dump failing too), with no origin allowed, without
// apk-cron, or with the whole reading cut short.
func TestUpdatesRow(t *testing.T) {
	const (
		debStock = "Unattended-Upgrade::Origins-Pattern { \"origin=Debian,codename=${distro_codename},label=Debian\"; " +
			"\"origin=Debian,codename=${distro_codename},label=Debian-Security\"; \"origin=Debian,codename=${distro_codename}-security,label=Debian-Security\"; };\n"
		syntaxErr = "APT::Periodic::Verbose 1\n"
	)
	withFile := func(m *model, name, data string) *model { m.file(name, data); return m }
	for _, tt := range []struct {
		name string
		host func(*testing.T) *model
		ctx  func() context.Context
		want []string // the Updates rows' values
	}{
		{"Debian", func(t *testing.T) *model { return newHost(t, "debian13") }, nil, []string{"Security, point releases"}},
		{"Debian, stock origins", func(t *testing.T) *model { return withFile(newHost(t, "debian13"), uuConf, debStock) }, nil, []string{"Security, point releases"}},
		{"Debian, security only", func(t *testing.T) *model {
			return withFile(newHost(t, "debian13"), uuConf, "Unattended-Upgrade::Origins-Pattern { \"origin=Debian,codename=${distro_codename}-security,label=Debian-Security\"; };\n")
		}, nil, []string{"Security only"}},
		{"Debian, backports", func(t *testing.T) *model {
			return withFile(newHost(t, "debian13"), confDir+"/60backports", "Unattended-Upgrade::Origins-Pattern { \"origin=Debian Backports,codename=${distro_codename}-backports\"; };\n")
		}, nil, []string{"Custom"}},
		{"Ubuntu", func(t *testing.T) *model { return newHost(t, "ubuntu2604") }, nil, []string{"Security only"}},
		{"Ubuntu, -updates", func(t *testing.T) *model {
			return withFile(newHost(t, "ubuntu2604"), confDir+"/60updates", "Unattended-Upgrade::Allowed-Origins { \"${distro_id}:${distro_codename}-updates\"; };\n")
		}, nil, []string{"All updates"}},
		{"Raspberry Pi OS", func(t *testing.T) *model {
			m := newHost(t, "debian13")
			m.facts.Platform.Variant = detect.VariantRaspiOS
			return m
		}, nil, []string{"Custom"}},
		{"Proxmox VE, the package installed", func(t *testing.T) *model { return aptHost(t, pve9(), autoOn) }, nil, []string{"Security, point releases"}},
		{"Proxmox VE's origin", func(t *testing.T) *model {
			return withFile(aptHost(t, pve9(), autoOn), confDir+"/60pve", "Unattended-Upgrade::Origins-Pattern { \"origin=Proxmox,codename=${distro_codename}\"; };\n")
		}, nil, []string{"All updates"}},
		{"Proxmox VE as installed", func(t *testing.T) *model { return newHost(t, "pve9") }, nil, nil},
		{"package not installed", func(t *testing.T) *model { return newHost(t, "debian-installer") }, nil, nil},
		{"package not installed, dump failing", func(t *testing.T) *model {
			return withFile(newHost(t, "debian-installer"), confDir+"/99site", syntaxErr)
		}, nil, nil},
		{"dump failing, package installed", func(t *testing.T) *model { return newHost(t, "not-read") }, nil, []string{"Can't read"}},
		{"dump failing, package unknown", func(t *testing.T) *model {
			m := withFile(newHost(t, "debian-installer"), confDir+"/99site", syntaxErr)
			m.f.Respond(hostfake.Response{Stderr: "dpkg-query: error: parsing file '/var/lib/dpkg/status'\n", ExitCode: 2},
				"dpkg-query", "--show", "--showformat=${Status}\\t${Version}\\n", uuName)
			return m
		}, nil, []string{"Can't read"}},
		{"apt's settings unread, origins read", func(t *testing.T) *model {
			return withFile(newHost(t, "debian13"), confDir+"/99site", "Unattended-Upgrade::Origins-Pattern:: \"origin=Debian\";\n")
		}, nil, []string{"Custom"}},
		{"no origin", func(t *testing.T) *model { return newHost(t, "no-origin") }, nil, nil},
		{"reading cut short", func(t *testing.T) *model { return newHost(t, "debian13") }, func() context.Context {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx
		}, nil},
		{"Alpine, apk-cron", func(t *testing.T) *model { return newHost(t, "by-hardn-alpine") }, nil, []string{"All updates"}},
		{"Alpine, no apk-cron", func(t *testing.T) *model { return newHost(t, "alpine323") }, nil, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.ctx != nil {
				ctx = tt.ctx()
			}
			p := playIn(ctx, tt.host(t), false, nil, "0")
			first := screens(p.out)
			if len(first) == 0 {
				t.Fatalf("no screen:\n%s", p.out)
			}
			var got []string
			for _, m := range updatesLine.FindAllStringSubmatch(first[0], -1) {
				got = append(got, m[1])
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("Updates %q, want %q:\n%s", got, tt.want, first[0])
			}
			upd, timer, pve := updatesLine.FindStringIndex(first[0]), strings.Index(first[0], "Lists Timer  "), strings.Index(first[0], "Proxmox VE  ")
			if upd != nil && (timer >= 0 && upd[0] < timer || pve >= 0 && upd[0] > pve) {
				t.Errorf("Updates not after Lists Timer, before Proxmox VE:\n%s", first[0])
			}
			if tt.ctx != nil && !shows(first[0], "Upgrades Can't read") {
				t.Errorf("cut short: no Can't read row:\n%s", first[0])
			}
		})
	}
}

// updatesLine is the Updates row, plain: its value.
var updatesLine = regexp.MustCompile(`(?m)^ +(?:-|\[.\]) +Updates {2,}(\S.*?)\s*$`)
