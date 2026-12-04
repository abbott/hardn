package screen

import (
	"slices"
	"strconv"

	"github.com/abbott/hardn/pkg/ui/component"
)

// The Configuration group (the maintainer, 2026-11-14): main menu 8, a menu of
// the screens that are settings and no hardening step of their own on the main
// menu: hardn.yml (Config), DNS Settings, NTP Settings and Syslog Settings, in
// the maintainer's order, then Changed Files (ChangedFiles), the files hardn
// created or edited (_internal/docs/engineering/engine/gallery-menu-layout.md, decision 3 (a)):
// DNS came from main menu 4, and Kernel Settings went there. It revises
// gallery-logforward.md's decision 8 and gallery-timesync.md's decision 9,
// which had the two on the main menu. Here with no colour and ASCII glyphs:
//
//	# Configuration ################################################
//
//	   1) hardn.yml            View or edit the file hardn reads
//	   2) DNS Settings         Configure nameservers
//	   3) NTP Settings         Keep the clock in sync
//	   4) Syslog Settings      Send logs to a syslog server
//	   5) Changed Files        Files hardn created or edited
//
//	   0) Return
//
//	    > Option [0-5 or q]:
//
// It reads nothing: its items say what each screen is, with no state beside
// them. There is no Figma frame.

// The Configuration group's items, by key with DNS Settings among them
// (ConfigGroup.Key has each item's key as the group is drawn).
const (
	ConfigFileItem       = "1" // hardn.yml: the Configuration screen (Config)
	ConfigDNSItem        = "2" // DNS Settings: the DNS screen
	ConfigTimeSyncItem   = "3" // NTP Settings
	ConfigLogForwardItem = "4" // Syslog Settings
	ConfigChangedItem    = "5" // Changed Files
)

// The Configuration group's words. The Syslog Settings and NTP Settings items say
// what the main menu's said.
const (
	configFileLabel       = "hardn.yml"
	configFileDesc        = "View or edit the file hardn reads"
	configLogForwardLabel = logFwdTitle
	configLogForwardDesc  = "Send logs to a syslog server"
	configTimeSyncLabel   = timeTitle
	configTimeSyncDesc    = "Keep the clock in sync"
	configDNSLabel        = "DNS Settings"
	configDNSDesc         = "Configure nameservers"
)

// ConfigGroup is the Configuration group. Nothing on it depends on the host
// or on hardn.yml.
type ConfigGroup struct {
	// DNS: the group has the DNS Settings item. Without it the items after
	// it move up: NTP Settings 2, Syslog Settings 3, Changed Files 4. The
	// area's glue sets it from config.DNSSupport.
	DNS bool
}

// items are the group's items, by their constants, in order: DNS Settings
// left out where the group has none.
func (g ConfigGroup) items() []string {
	out := []string{ConfigFileItem, ConfigDNSItem, ConfigTimeSyncItem, ConfigLogForwardItem, ConfigChangedItem}
	if !g.DNS {
		out = slices.DeleteFunc(out, func(it string) bool { return it == ConfigDNSItem })
	}
	return out
}

// Key returns the key the group draws item with, one of the item
// constants: its place among the group's items, from 1; "" for DNS Settings
// where the group has none, and for a key that is no item.
func (g ConfigGroup) Key(item string) string {
	if i := slices.Index(g.items(), item); i >= 0 {
		return strconv.Itoa(i + 1)
	}
	return ""
}

// SubMenu returns the screen: the title bar, the items, Return, "Option".
func (g ConfigGroup) SubMenu() SubMenu {
	var items []component.MenuItem
	for _, it := range []component.MenuItem{
		{Key: ConfigFileItem, Label: configFileLabel, Description: configFileDesc},
		{Key: ConfigDNSItem, Label: configDNSLabel, Description: configDNSDesc},
		{Key: ConfigTimeSyncItem, Label: configTimeSyncLabel, Description: configTimeSyncDesc},
		{Key: ConfigLogForwardItem, Label: configLogForwardLabel, Description: configLogForwardDesc},
		{Key: ConfigChangedItem, Label: changedTitle, Description: changedDesc},
	} {
		if it.Key = g.Key(it.Key); it.Key != "" {
			items = append(items, it)
		}
	}
	return SubMenu{
		Title:  trail(configTitle),
		Menu:   component.Menu{Items: items, Exit: returnItem()},
		Prompt: menuPrompt,
	}
}
