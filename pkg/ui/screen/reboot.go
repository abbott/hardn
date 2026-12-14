package screen

import (
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/flow"
)

// The warning of a pending reboot hardn cannot read for a lasting cause
// (the maintainer, 2026-12-14; _internal/docs/engineering/engine/gallery-reboot.md):
// on the main menu (MainMenu.Reboot), drawn as Alert is, after Fixes and
// before Notice; and, for the plugin missing, on the Auto Updates screen
// (Updates.NoPlugin), with its row and its option. Here with no colour and
// ASCII glyphs, each cause on the main menu:
//
//	# Warning: Pending reboot status unknown
//	# Install dnf-plugins-core.
//	# Select option: 5) Auto Updates
//
//	# Warning: Pending reboot status unknown
//	# Not supported on Arch Linux.
//
//	# Warning: Pending reboot status unknown
//	# See /var/log/hardn.log.
//
// A passing cause (another dnf holding dnf's lock, a read cut short) shows
// nothing: it is the caller's not to raise one.

// RebootCause is why the pending reboot is not read, for a lasting cause.
type RebootCause uint8

// The causes.
const (
	// RebootNoPlugin: Rocky Linux, AlmaLinux, Oracle Linux, RHEL or
	// CentOS Stream without dnf's needs-restarting command.
	RebootNoPlugin RebootCause = iota + 1
	// RebootNoCheck: a distribution the check has no source for.
	RebootNoCheck
	// RebootUnread: the kernel's own files, or another source, not read
	// or not in a form hardn recognises.
	RebootUnread
)

// The warning's words, the row's and the option's (the maintainer,
// 2026-12-14).
const (
	RebootUnknownTitle = "Pending reboot status unknown"
	// RebootPluginPackage is the package that brings needs-restarting.
	RebootPluginPackage = "dnf-plugins-core"
	rebootFixPlugin     = "Install " + RebootPluginPackage + "."
	rebootNotSupported  = "Not supported on "
	rebootSeeLog        = "See /var/log/hardn.log."
	// RebootCheckLabel is the Auto Updates screen's option.
	RebootCheckLabel = "Reboot check"
	rebootCheckDesc  = "Install " + RebootPluginPackage
	// UpdatesPluginKey is the Auto Updates screen's row.
	UpdatesPluginKey = RebootPluginPackage
	rebootNotInstall = "Not installed"
)

// RebootAlert is the main menu's warning for cause, its route to Auto
// Updates for the plugin missing; distro is the distribution's name, which
// RebootNoCheck's line names. Nil for no cause, and for RebootNoCheck
// with no name, which has no words: the caller gives RebootUnread there.
func RebootAlert(cause RebootCause, distro string) *Alert {
	a := &Alert{Title: RebootUnknownTitle}
	switch cause {
	case RebootNoPlugin:
		a.Fix, a.Item = rebootFixPlugin, updatesTitle
	case RebootNoCheck:
		if distro == "" {
			return nil
		}
		a.Fix = rebootNotSupported + distro + "."
	case RebootUnread:
		a.Fix = rebootSeeLog
	default:
		return nil
	}
	return a
}

// pluginRow is the Auto Updates screen's row for the plugin missing:
// Not installed, needing attention.
func pluginRow() component.KeyValue {
	return component.KeyValue{Key: UpdatesPluginKey, Value: rebootNotInstall, State: component.ValueBad}
}

// rebootCheckItem is the Auto Updates screen's option that installs the
// plugin, key its number.
func rebootCheckItem(key string) component.MenuItem {
	return component.MenuItem{Key: key, Label: RebootCheckLabel, Description: rebootCheckDesc}
}

// The Reboot check's change: its question, and the row as the install
// leaves it. The question follows Install firewalld's ("Install
// firewalld?"); not yet approved (gallery-reboot.md, Not worded).
const (
	rebootCheckAsk  = "Install " + RebootPluginPackage + "?"
	rebootInstalled = "Installed"
)

// RebootCheckChange is the Reboot check option's change: the title bar
// over its flow, Auto Updates › Reboot check; its question; its review,
// the row as the install leaves it.
func RebootCheckChange() UpdatesChange {
	return UpdatesChange{Step: WorkflowStep{Title: trail(updatesTitle, RebootCheckLabel)}, Question: rebootCheckAsk,
		Review: flow.Review{Title: updatesSection, Items: []component.KeyValue{{Key: UpdatesPluginKey, Value: rebootInstalled}}}}
}
