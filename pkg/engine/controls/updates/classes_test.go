package updates_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/engine/controls/updates"
	"github.com/abbott/hardn/pkg/host/detect"
)

// The stock origin lists, as captured on the lab VMs (2026-11-18,
// vm-runs/updates-row): Debian 13's Origins-Pattern (unattended-upgrades
// 2.12) and Ubuntu 26.04's Allowed-Origins (2.12ubuntu9).
var (
	debianStock = []string{
		"origin=Debian,codename=${distro_codename},label=Debian",
		"origin=Debian,codename=${distro_codename},label=Debian-Security",
		"origin=Debian,codename=${distro_codename}-security,label=Debian-Security",
	}
	ubuntuStock = []string{
		"${distro_id}:${distro_codename}",
		"${distro_id}:${distro_codename}-security",
		"${distro_id}ESMApps:${distro_codename}-apps-security",
		"${distro_id}ESM:${distro_codename}-infra-security",
	}
)

var (
	debianPlat  = detect.Platform{Distro: detect.DistroDebian}
	ubuntuPlat  = detect.Platform{Distro: detect.DistroUbuntu}
	pvePlat     = detect.Platform{Distro: detect.DistroProxmox}
	raspiPlat   = detect.Platform{Distro: detect.DistroDebian, Variant: detect.VariantRaspiOS}
	otherPlat   = detect.Platform{Distro: detect.DistroOther}
	withEntries = func(base []string, more ...string) []string { return append(append([]string{}, base...), more...) }
)

// TestClassify: each origin list's class, by the widest entry; any entry
// not recognised is Custom.
func TestClassify(t *testing.T) {
	for _, tt := range []struct {
		name              string
		allowed, patterns []string
		plat              detect.Platform
		codename, version string
		want              updates.Class
	}{
		{"Debian stock", nil, debianStock, debianPlat, "trixie", "13", updates.ClassPoint},
		{"Debian stock, expanded", nil, []string{"origin=Debian,codename=trixie,label=Debian", "o=Debian,n=trixie-security,l=Debian-Security"}, debianPlat, "trixie", "13", updates.ClassPoint},
		{"Debian security alone", nil, debianStock[1:], debianPlat, "trixie", "13", updates.ClassSecurity},
		{"Debian -security, no label", nil, []string{"origin=Debian,codename=${distro_codename}-security"}, debianPlat, "trixie", "13", updates.ClassSecurity},
		{"Debian -updates", nil, withEntries(debianStock, "origin=Debian,codename=${distro_codename}-updates"), debianPlat, "trixie", "13", updates.ClassPoint},
		{"Debian -updates, labelled", nil, withEntries(debianStock[1:], "o=Debian,n=trixie-updates,l=Debian"), debianPlat, "trixie", "13", updates.ClassPoint},
		{"Debian -proposed-updates", nil, withEntries(debianStock, "origin=Debian,codename=${distro_codename}-proposed-updates"), debianPlat, "trixie", "13", updates.ClassCustom},
		{"Debian -backports", nil, withEntries(debianStock, "o=Debian Backports,n=${distro_codename}-backports,l=Debian Backports"), debianPlat, "trixie", "13", updates.ClassCustom},
		{"Debian c=main", nil, []string{"origin=Debian,codename=${distro_codename}-security,label=Debian-Security,c=main"}, debianPlat, "trixie", "13", updates.ClassSecurity},
		{"Debian component=main", nil, withEntries(debianStock[1:], "origin=Debian,codename=trixie,label=Debian,component=main"), debianPlat, "trixie", "13", updates.ClassPoint},
		{"Debian site=", nil, []string{"origin=Debian,codename=${distro_codename},label=Debian-Security,site=deb.debian.org"}, debianPlat, "trixie", "13", updates.ClassSecurity},
		{"c= alone", nil, []string{"c=main"}, debianPlat, "trixie", "13", updates.ClassCustom},
		{"Debian Allowed-Origins", []string{"Debian:trixie-security"}, nil, debianPlat, "trixie", "13", updates.ClassCustom},
		{"Debian testing, no version", nil, debianStock[:1], debianPlat, "forky", "", updates.ClassCustom},
		{"Debian, another codename", nil, []string{"origin=Debian,codename=bookworm,label=Debian"}, debianPlat, "trixie", "13", updates.ClassCustom},
		{"wildcard", nil, withEntries(debianStock, "origin=Debian,codename=*"), debianPlat, "trixie", "13", updates.ClassCustom},
		{"origin alone", nil, []string{"origin=Debian"}, debianPlat, "trixie", "13", updates.ClassCustom},
		{"a key twice", nil, []string{"o=Debian,origin=Debian,n=trixie,l=Debian"}, debianPlat, "trixie", "13", updates.ClassCustom},
		{"a key not read", nil, []string{"o=Debian,n=trixie,l=Debian,v=13"}, debianPlat, "trixie", "13", updates.ClassCustom},
		{"third party", nil, withEntries(debianStock, "origin=Docker,label=Docker CE"), debianPlat, "trixie", "13", updates.ClassCustom},
		{"empty entries", []string{" "}, []string{""}, debianPlat, "trixie", "13", updates.ClassNone},
		{"no entries", nil, nil, debianPlat, "trixie", "13", updates.ClassNone},

		{"Ubuntu stock", ubuntuStock, nil, ubuntuPlat, "resolute", "26.04", updates.ClassSecurity},
		{"Ubuntu stock, expanded", []string{"Ubuntu:resolute", "Ubuntu resolute-security"}, nil, ubuntuPlat, "resolute", "26.04", updates.ClassSecurity},
		{"Ubuntu, Origins-Pattern", nil, []string{"origin=Ubuntu,archive=${distro_codename}-security"}, ubuntuPlat, "resolute", "26.04", updates.ClassSecurity},
		{"Ubuntu -updates", withEntries(ubuntuStock, "${distro_id}:${distro_codename}-updates"), nil, ubuntuPlat, "resolute", "26.04", updates.ClassAll},
		{"Ubuntu -proposed", withEntries(ubuntuStock, "${distro_id}:${distro_codename}-proposed"), nil, ubuntuPlat, "resolute", "26.04", updates.ClassCustom},
		{"Ubuntu -backports", withEntries(ubuntuStock, "${distro_id}:${distro_codename}-backports"), nil, ubuntuPlat, "resolute", "26.04", updates.ClassCustom},
		{"Ubuntu c=main", nil, []string{"o=Ubuntu,a=resolute-security,c=main"}, ubuntuPlat, "resolute", "26.04", updates.ClassSecurity},
		{"Ubuntu site=", ubuntuStock, []string{"o=Ubuntu,a=resolute-updates,site=archive.ubuntu.com"}, ubuntuPlat, "resolute", "26.04", updates.ClassAll},
		{"Ubuntu ESM alone", []string{"${distro_id}ESMApps:${distro_codename}-apps-security"}, nil, ubuntuPlat, "resolute", "26.04", updates.ClassSecurity},
		{"Ubuntu ESM infra alone", []string{"UbuntuESM:resolute-infra-security"}, nil, ubuntuPlat, "resolute", "26.04", updates.ClassSecurity},
		{"Ubuntu, codename", nil, []string{"o=Ubuntu,n=resolute"}, ubuntuPlat, "resolute", "26.04", updates.ClassCustom},
		{"Ubuntu third party", withEntries(ubuntuStock, "LP-PPA-example:resolute"), nil, ubuntuPlat, "resolute", "26.04", updates.ClassCustom},
		{"Allowed-Origins form refused", []string{"Ubuntu:resolute:x"}, nil, ubuntuPlat, "resolute", "26.04", updates.ClassCustom},
		{"Debian's list on Ubuntu", nil, debianStock, ubuntuPlat, "resolute", "26.04", updates.ClassCustom},

		{"Proxmox VE, Debian stock", nil, debianStock, pvePlat, "trixie", "13", updates.ClassPoint},
		{"Proxmox VE's origin", nil, withEntries(debianStock, "origin=Proxmox,codename=${distro_codename}"), pvePlat, "trixie", "13", updates.ClassAll},
		{"Proxmox VE's origin, Allowed-Origins", []string{"Proxmox:stable"}, debianStock, pvePlat, "trixie", "13", updates.ClassAll},
		{"Proxmox VE, o=*", nil, []string{"o=*"}, pvePlat, "trixie", "13", updates.ClassCustom},
		{"Proxmox VE, codename alone", nil, []string{"codename=${distro_codename}"}, pvePlat, "trixie", "13", updates.ClassCustom},
		{"Proxmox VE, a=stable", nil, []string{"a=stable"}, pvePlat, "trixie", "13", updates.ClassCustom},
		{"Proxmox VE, l=Proxmox*", nil, []string{"l=Proxmox*"}, pvePlat, "trixie", "13", updates.ClassCustom},
		{"Proxmox VE, o=Proxmox,n=*", nil, []string{"o=Proxmox,n=*"}, pvePlat, "trixie", "13", updates.ClassCustom},
		{"Proxmox VE's origin, a component", nil, withEntries(debianStock, "origin=Proxmox,component=pve-no-subscription"), pvePlat, "trixie", "13", updates.ClassCustom},
		{"Proxmox's origin on Debian", nil, withEntries(debianStock, "origin=Proxmox"), debianPlat, "trixie", "13", updates.ClassCustom},

		{"Raspberry Pi OS", nil, debianStock, raspiPlat, "trixie", "13", updates.ClassCustom},
		{"Raspberry Pi OS, no entries", nil, nil, raspiPlat, "trixie", "13", updates.ClassNone},
		{"a distribution hardn does not list", nil, debianStock, otherPlat, "trixie", "13", updates.ClassCustom},
		{"no codename", nil, debianStock, debianPlat, "", "13", updates.ClassCustom},
	} {
		if got := updates.Classify(tt.allowed, tt.patterns, tt.plat, tt.codename, tt.version); got != tt.want {
			t.Errorf("%s: %d, want %d", tt.name, got, tt.want)
		}
	}
}

// TestClassifyFixtures: the fixtures' origins (testdata) are their stock
// classes: Debian 13's and Proxmox VE 9's security and point releases,
// Ubuntu 26.04's security only.
func TestClassifyFixtures(t *testing.T) {
	for _, tt := range []struct {
		plat platform
		want updates.Class
	}{{debian13(), updates.ClassPoint}, {ubuntu2604(), updates.ClassSecurity}, {pve9(), updates.ClassPoint}} {
		data, err := os.ReadFile(filepath.Join("testdata", tt.plat.name, "apt-config-dump"))
		if err != nil {
			t.Fatal(err)
		}
		var allowed, patterns []string
		for line := range strings.SplitSeq(string(data), "\n") {
			name, v, ok := strings.Cut(line, `:: "`)
			v = strings.TrimSuffix(v, `";`)
			switch {
			case !ok:
			case name == "Unattended-Upgrade::Allowed-Origins":
				allowed = append(allowed, v)
			case name == "Unattended-Upgrade::Origins-Pattern":
				patterns = append(patterns, v)
			}
		}
		f := tt.plat.facts
		if got := updates.Classify(allowed, patterns, f.Platform, f.OS.VersionCodename, f.OS.VersionID); got != tt.want || len(allowed)+len(patterns) == 0 {
			t.Errorf("%s: %d, want %d (%d entries)", tt.plat.name, got, tt.want, len(allowed)+len(patterns))
		}
	}
}
