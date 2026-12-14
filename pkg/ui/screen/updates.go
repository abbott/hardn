package screen

import (
	"slices"
	"strconv"

	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/flow"
)

// The Auto Updates screen (refactor plan slice 7, unit (c), next/s7-screen):
// the mock the maintainer adopted on 2026-11-03 (_internal/docs/engineering/engine/gallery-updates.md
// §4, "Adopt all, start (b)", with the words of §5), on the sub-menu layout
// (no Figma frame). One screen: the Auto Updates row, the Update
// Configuration section, and one item named by its result (P-12), shown as
// unavailable (P-22) for a state of the host itself; and each direction's
// words. pkg/ui cannot reach the host: pkg/screens/updates reads it through
// the Auto Updates control (pkg/engine/controls/updates), fills these with
// its rows, and runs the item (_internal/docs/engineering/engine/screen-updates.md).

// The screen's words: decided (gallery-updates.md §5).
const (
	updatesTitle   = "Auto Updates"
	updatesSection = "Update Configuration"

	updatesEnable      = "Enable updates"
	updatesDisable     = "Disable updates"
	updatesDescInstall = "Install unattended-upgrades"
	updatesDescApt     = "Daily, by unattended-upgrades"
	updatesDescApk     = "Daily, by apk-cron"
	updatesDescDnf     = "Daily security updates, by dnf-automatic" // proposed, el-updates.md §1.4
	updatesDescDnfInst = "Install dnf-automatic"                    // proposed, el-updates.md §1.4

	updatesAskOn  = "Turn automatic updates on?"
	updatesAskOff = "Turn automatic updates off?"
	updatesOn     = "On"
	updatesOff    = "Off"
)

// The section's keys (gallery-updates.md §5), which pkg/screens/updates'
// rows.go fills with the control's reading.
const (
	UpdatesPackageKey  = "unattended-upgrades"
	UpdatesUpgradesKey = "Upgrades"
	UpdatesListsKey    = "Package Lists"
	UpdatesPeriodicKey = "Periodic Jobs"
	UpdatesUpTimerKey  = "Upgrade Timer"
	UpdatesLsTimerKey  = "Lists Timer"
	UpdatesApkCronKey  = "apk-cron"
	UpdatesScriptKey   = "Daily Script"
	UpdatesCrondKey    = "crond"
	UpdatesLegacyKey   = "Old Script"
	UpdatesOthersKey   = "Other Jobs"
	UpdatesPVEKey      = "Proxmox VE"
	UpdatesDnfAutoKey  = "dnf-automatic" // Rocky Linux and AlmaLinux: el-updates.md §1.4
	UpdatesInTimerKey  = "Install Timer"
	UpdatesTypeKey     = "Updates"
	UpdatesRebootKey   = "Restarts"
	UpdatesLastRunKey  = "Last Run" // gallery-last-run.md
	UpdatesByKey       = "Owner"
)

// UpdatesItemKey is the screen's one item's key.
const UpdatesItemKey = "1"

// UpdatesItem is what the screen's item does.
type UpdatesItem uint8

// The item's states (gallery-updates.md decisions 1 and 7).
const (
	// UpdatesEnable is Enable updates: off, or partial.
	UpdatesEnable UpdatesItem = iota
	// UpdatesDisable is Disable updates: on by hardn.
	UpdatesDisable
	// UpdatesOutside is no item: on, turned on by the system, not hardn.
	UpdatesOutside
	// UpdatesPVE is no item: Proxmox VE, updated by hand.
	UpdatesPVE
)

// Updates is the Auto Updates screen's reading of the host, which
// pkg/screens/updates fills from the Auto Updates control's.
type Updates struct {
	// Status is the Auto Updates row, as the main menu draws it, with the
	// "changed since hardn" line where the control finds it (decision 9).
	Status component.StatusList
	// Rows are the Update Configuration section: what the host has, never
	// hardn.yml.
	Rows []component.KeyValue
	// Item is what the item does.
	Item UpdatesItem
	// Apk: Alpine, whose updates run by apk-cron.
	Apk bool
	// Dnf: Rocky Linux and AlmaLinux, whose updates run by dnf-automatic
	// (_internal/docs/engineering/engine/el-updates.md §1.4).
	Dnf bool
	// Install: the package (unattended-upgrades, or dnf-automatic with
	// Dnf) is not installed, so Enable installs it.
	Install bool
	// Blocked is what is in the way of the item, in the control's words
	// (R1: updates.Reading.Blocked); "" for nothing. An unavailable item
	// keeps its own description.
	Blocked string
	// Fixes is the CVE check's result, its Security Fixes row at the end
	// of the section and, while it has a list, the Security fixes option;
	// nil while checkCVEs is off (fixes.go).
	Fixes *Fixes
	// NoPlugin: dnf has no needs-restarting command, so whether a reboot
	// is pending is not read (reboot.go). The screen then has the
	// dnf-plugins-core row, after the section's rows and before Security
	// Fixes, the warning routed to the Reboot check option, and that
	// option, last, so the others keep their numbers.
	NoPlugin bool
}

// Off reports whether the item turns updates off.
func (u Updates) Off() bool { return u.Item == UpdatesDisable || u.Item == UpdatesOutside }

// MenuItem is the screen's one item, named by its result (P-12). Where
// hardn makes no change (the system turned updates on, or Proxmox VE) there
// is no item: an option that cannot be chosen is not listed (the maintainer,
// 2026-12-13). The zero MenuItem is not shown.
func (u Updates) MenuItem() component.MenuItem {
	it := component.MenuItem{Key: UpdatesItemKey, Label: updatesEnable, Description: updatesDescApt}
	switch {
	case u.Apk:
		it.Description = updatesDescApk
	case u.Dnf && u.Install && u.Item != UpdatesDisable:
		it.Description = updatesDescDnfInst
	case u.Dnf:
		it.Description = updatesDescDnf
	case u.Install && u.Item != UpdatesDisable:
		it.Description = updatesDescInstall
	}
	switch u.Item {
	case UpdatesPVE:
		return component.MenuItem{}
	case UpdatesDisable: // described as Enable is: what it turns off (the maintainer, 2026-12-13)
		it.Label = updatesDisable
	case UpdatesOutside:
		return component.MenuItem{}
	}
	if u.Blocked != "" && !it.Disabled {
		it.Description = u.Blocked
	}
	return it
}

// SubMenu returns the Auto Updates screen: the title bar; the row; the
// section; the item; Return; "Select an option"; "Option". Every
// section at every height (Firewall's decision 9).
func (u Updates) SubMenu() SubMenu {
	rows, items := slices.Clip(u.Rows), []component.MenuItem{u.MenuItem()}
	if u.NoPlugin {
		rows = append(rows, pluginRow())
	}
	if u.Fixes != nil {
		rows = append(rows, u.Fixes.Row())
		if u.Fixes.Listed() {
			items = append(items, fixesItem(u.FixesItemKey()))
		}
	}
	var alert *Alert
	if u.NoPlugin {
		items = append(items, rebootCheckItem(u.RebootCheckKey()))
		alert = &Alert{Title: RebootUnknownTitle, Fix: rebootFixPlugin, Item: RebootCheckLabel}
	}
	return SubMenu{
		Title:    trail(updatesTitle),
		Status:   u.Status,
		Alert:    alert,
		Sections: []Section{{Header: component.SectionHeader{Title: updatesSection}, Rows: component.BulletList{Items: rows}}},
		Heading:  fixtureHeading,
		Menu:     component.Menu{Items: items, Exit: returnItem()},
		Prompt:   menuPrompt,
	}
}

// FixesItemKey is the Security fixes option's key: the next free number,
// 1 where the screen has no other option, else 2.
func (u Updates) FixesItemKey() string {
	if u.MenuItem().Shown() {
		return "2"
	}
	return UpdatesItemKey
}

// RebootCheckKey is the Reboot check option's key, with NoPlugin: the
// next free number, after the item and Security fixes where they are
// shown.
func (u Updates) RebootCheckKey() string {
	n := 1
	if u.MenuItem().Shown() {
		n++
	}
	if u.Fixes != nil && u.Fixes.Listed() {
		n++
	}
	return strconv.Itoa(n)
}

// UpdatesChange is the item's change: the title bar over its flow, its
// question, and its review.
type UpdatesChange struct {
	Step     WorkflowStep
	Question string
	Review   flow.Review
}

// Change is the item's change, its review the row as the change leaves it,
// then notes, the control's lines beyond the change (updates.Auto's Notes).
func (u Updates) Change(notes []component.KeyValue) UpdatesChange {
	label, question, value := updatesEnable, updatesAskOn, updatesOn
	if u.Off() {
		label, question, value = updatesDisable, updatesAskOff, updatesOff
	}
	items := append([]component.KeyValue{{Key: updatesTitle, Value: value}}, notes...)
	return UpdatesChange{Step: WorkflowStep{Title: trail(updatesTitle, label)}, Question: question,
		Review: flow.Review{Title: updatesSection, Items: items}}
}
