package restore

import (
	"path"
	"slices"
	"strings"

	"github.com/abbott/hardn/pkg/engine/controls/dns"
	"github.com/abbott/hardn/pkg/engine/controls/logforward"
	"github.com/abbott/hardn/pkg/engine/controls/timesync"
	"github.com/abbott/hardn/pkg/engine/controls/updates"
	"github.com/abbott/hardn/pkg/host/alpine"
	"github.com/abbott/hardn/pkg/host/authkeys"
	"github.com/abbott/hardn/pkg/host/backup"
	"github.com/abbott/hardn/pkg/host/dnfauto"
	"github.com/abbott/hardn/pkg/host/revert"
	"github.com/abbott/hardn/pkg/host/sshd"
	"github.com/abbott/hardn/pkg/host/sudoers"
	khost "github.com/abbott/hardn/pkg/host/sysctl"
	"github.com/abbott/hardn/pkg/host/ufw"
)

// Area is a part of the host that a run's files belong to, named as the main
// menu names it, or hardn.yml.
type Area string

// The areas, and hardn.yml. Their names are Changed Files' (pkg/screens/
// changedfiles; its test holds them equal).
const (
	User       Area = "User"
	SSH        Area = "SSH"
	Firewall   Area = "Firewall"
	Kernel     Area = "Kernel"
	Updates    Area = "Auto Updates"
	DNS        Area = "DNS Settings"
	NTP        Area = "NTP Settings"
	Syslog     Area = "Syslog Settings"
	HardnYML   Area = "hardn.yml"
	noArea     Area = ""
	stateDir        = revert.DefaultDir + "/"
	socketDir       = "/etc/systemd/system/ssh.socket.d/"
	aptConfD        = "/etc/apt/apt.conf.d/"
	keysSuffix      = "/" + authkeys.Planned
	sshdDir         = "/etc/ssh/"
	ufwDir          = "/etc/ufw/"
	ymlBase         = "hardn.yml"
)

// order is the areas in the main menu's order, hardn.yml last.
var order = []Area{User, SSH, Firewall, Kernel, Updates, DNS, NTP, Syslog, HardnYML}

// never are the areas a run does not restore: a run holds files alone, and
// the firewall's rules, and the packages and services of automatic updates,
// are not in it. Their own screens undo them.
var never = []Area{Firewall, Updates}

// updatesRecord is what Enable updates changed, by which Disable undoes it.
var updatesRecord, _ = revert.RecordPath(revert.Options{}, updates.ID)

// areaOf is the area the file at name belongs to; noArea for one of hardn's
// own (Own), or one no change writes.
func areaOf(name string) Area {
	dir, base := path.Dir(name), path.Base(name)
	switch {
	case name == updatesRecord, strings.HasPrefix(name, aptConfD), name == dnfauto.Conf, name == alpine.LegacyScript:
		return Updates
	case Own(name):
		return noArea
	case dir == sudoers.DropInDir, dir == sudoers.DoasDir, strings.HasSuffix(name, keysSuffix):
		return User
	case strings.HasPrefix(name, sshdDir), strings.HasPrefix(name, socketDir):
		return SSH
	case strings.HasPrefix(name, ufwDir), name == ufw.ProfileFile:
		return Firewall
	case name == khost.File:
		return Kernel
	case dns.Owns(name):
		return DNS
	case timesync.Owns(name):
		return NTP
	case logforward.Owns(name):
		return Syslog
	case base == ymlBase:
		return HardnYML
	}
	return noArea
}

// Own reports whether name is one of hardn's own records, which no run
// restores and Backup Runs does not list: the files list and what else
// /var/lib/hardn holds, but the record of automatic updates, and the boot
// unit. The engine keeps them.
func Own(name string) bool {
	switch name {
	case updatesRecord:
		return false
	case revert.SystemdUnitDir + "/" + revert.BootUnitName + ".service", revert.OpenRCInitDir + "/" + revert.BootUnitName:
		return true
	}
	return strings.HasPrefix(name, stateDir)
}

// Areas are the areas whose files m holds, in the main menu's order;
// hardn.yml only where it is alone, as most changes save a setting there
// beside what they change.
func Areas(m backup.Manifest) []Area {
	var out []Area
	for _, a := range order {
		if a == HardnYML && len(out) > 0 {
			continue
		}
		if slices.ContainsFunc(m.Entries, func(e backup.Entry) bool { return areaOf(e.Path) == a }) {
			out = append(out, a)
		}
	}
	return out
}

// partial reports whether SSH's files in m are more than 00-hardn.conf: a
// move of an older hardn's settings, whose files are restored together or
// not at all.
func partial(m backup.Manifest) bool {
	return slices.ContainsFunc(m.Entries, func(e backup.Entry) bool { return areaOf(e.Path) == SSH && e.Path != sshd.HardnDropIn })
}
