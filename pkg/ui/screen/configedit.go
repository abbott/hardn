package screen

import (
	"strconv"

	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/theme"
)

// Editing hardn.yml from the Configuration screen
// (_internal/docs/engineering/engine/design-config-edit.md, adopted 2026-11-15): the screen's one
// item, "Edit a setting"; the keys it edits, numbered, each with its value
// (ConfigEdit); a list key's screen, its entries and Add and Remove, and
// for users a user's Add key and Remove key (ConfigList;
// _internal/docs/engineering/engine/design-users-list.md, decision 7 (a)); and the title bar a key's flow runs under (ConfigStep). Here
// with no colour and ASCII glyphs:
//
//	# Edit a setting ###############################################
//
//	   1) users                george (1 key)
//	   2) sshPort              22
//	   ...
//	  11) enableAutoUpdates    false
//
//	   0) Return
//
//	    > Option [0-11 or q]:
//
// There is no Figma frame.

// ConfigEditItem is the Configuration screen's item, by key.
const ConfigEditItem = "1"

// The list screen's items, by key: Remove only where the list has an entry,
// and Change protocol only for syslogServers with one. users has Add key
// with a user, and Remove key where a user has a key.
const (
	ConfigListAdd       = "1"
	ConfigListRemove    = "2"
	ConfigListChange    = "3"
	ConfigListAddKey    = "3"
	ConfigListRemoveKey = "4"
)

// users' items for one user's keys.
const (
	configAddKey    = "Add key"
	configRemoveKey = "Remove key"
)

// configChangeProto is syslogServers' change of a server's protocol.
const configChangeProto = "Change protocol"

// The editing words (design-config-edit.md §3).
const (
	configEditLabel = "Edit a setting"
	configEditDesc  = "Change a key in hardn.yml"
	configCreate    = "Start hardn again to create one."
	configHeading   = "Select an option"
	configNone      = "None"
)

// configEditKeys are the keys Configuration edits, in the menu's order
// (decision 1 (a)): the keys no other screen saves, checkReleases, and
// enableAutoUpdates, which Auto Updates saves only as it changes the host;
// then sshListenAddress (_internal/docs/engineering/engine/design-ssh-listen-address.md §4),
// and checkCVEs, edited as checkReleases is
// (_internal/docs/engineering/engine/design-cve.md), each last when added,
// so that each item before it keeps its number.
var configEditKeys = []string{
	"users", "sshPort", "permitRootLogin", "enableUfwSshPolicy", "configureDns",
	"syslogServers", "ntpServers", "kernel", "confirmTimeout", "checkReleases", "enableAutoUpdates",
	"sshListenAddress", "checkCVEs",
}

// configListWords are a list key's words: its section, its rows' key, and
// its items.
var configListWords = map[string]struct{ title, row, add, remove string }{
	"users":         {"Users", "User", "Add user", "Remove user"},
	"ntpServers":    {"Servers", "Server", "Add server", "Remove server"},
	"syslogServers": {"Servers", "Server", "Add server", "Remove server"},

	"sshListenAddress": {"Addresses", "Address", "Add address", "Remove address"},
}

// ConfigEditKeys returns the keys Configuration edits, in the menu's order
// (ConfigEdit.Keys has those a menu lists).
func ConfigEditKeys() []string { return append([]string(nil), configEditKeys...) }

// ConfigEdit is "Edit a setting": the keys, each with its value as the
// Configuration screen words it.
type ConfigEdit struct {
	// Values are the values, by key (ConfigEditKeys); "" is "Not set". A
	// key with no value here has no item, and the items after it move up:
	// configureDns while DNS support is off (pkg/screens/config).
	Values map[string]string
}

// Keys returns the keys the menu lists, in its order: the key of item n is
// the n-th.
func (v ConfigEdit) Keys() []string {
	var keys []string
	for _, k := range configEditKeys {
		if _, ok := v.Values[k]; ok {
			keys = append(keys, k)
		}
	}
	return keys
}

// SubMenu returns the screen: the title bar; an item for each key, its value
// beside it; Return; "Option".
func (v ConfigEdit) SubMenu() SubMenu {
	keys := v.Keys()
	items := make([]component.MenuItem, len(keys))
	for i, k := range keys {
		value := v.Values[k]
		if value == "" {
			value = configNotSet
		}
		items[i] = component.MenuItem{Key: strconv.Itoa(i + 1), Label: k, Description: value}
		if len(k) >= theme.LabelWidth {
			// A key that reaches the value column would stack the whole
			// menu (component.Menu): its value follows it on its line.
			items[i] = component.MenuItem{Key: items[i].Key, Label: k + "  " + value}
		}
	}
	return SubMenu{
		Title:  trail(configTitle, configEditLabel),
		Menu:   component.Menu{Items: items, Exit: returnItem()},
		Prompt: menuPrompt,
	}
}

// ConfigStep is the title bar a key's flow runs under: the key.
func ConfigStep(key string) WorkflowStep {
	return WorkflowStep{Title: trail(configTitle, configEditLabel, key)}
}

// ConfigList is a list key's screen: users, ntpServers, syslogServers or
// sshListenAddress.
type ConfigList struct {
	// Key is the key as the file writes it.
	Key string
	// Entries are the list's, in the file's order, each as it is shown: a
	// server, or a user with their keys counted.
	Entries []string
	// Keys: an entry of users has a key, so there is one to remove.
	Keys bool
	// Note is a warning under the entries; "" for none.
	Note string
}

// SubMenu returns the screen: the title bar; a row for each entry, None with
// none; the note; Add, and Remove (and syslogServers' Change protocol, or
// users' Add key and Remove key) where there is an entry; Return; "Option".
func (v ConfigList) SubMenu() SubMenu {
	w := configListWords[v.Key]
	var rows []component.KeyValue
	for _, e := range v.Entries {
		rows = append(rows, component.KeyValue{Key: w.row, Value: e, StackLong: true})
	}
	if len(rows) == 0 {
		rows = []component.KeyValue{{Key: w.row, Value: configNone}}
	}
	if v.Note != "" {
		rows = append(rows, component.KeyValue{Key: v.Note, State: component.ValueWarn, Finding: true})
	}
	items := []component.MenuItem{{Key: ConfigListAdd, Label: w.add}}
	if len(v.Entries) > 0 {
		items = append(items, component.MenuItem{Key: ConfigListRemove, Label: w.remove})
		if v.Key == "syslogServers" {
			items = append(items, component.MenuItem{Key: ConfigListChange, Label: configChangeProto})
		}
		if v.Key == "users" {
			items = append(items, component.MenuItem{Key: ConfigListAddKey, Label: configAddKey})
			if v.Keys {
				items = append(items, component.MenuItem{Key: ConfigListRemoveKey, Label: configRemoveKey})
			}
		}
	}
	return SubMenu{
		Title:    trail(configTitle, configEditLabel, v.Key),
		Sections: []Section{configSection(w.title, rows)},
		Menu:     component.Menu{Items: items, Exit: returnItem()},
		Prompt:   menuPrompt,
	}
}
