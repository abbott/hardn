package screen

import "github.com/abbott/hardn/pkg/ui/component"

// The Configuration screen (docs/roadmap.md, "Configuration"; units
// (a) and (b), next/config-gallery and next/config-screen): hardn.yml, item 1 of main menu 8's
// group (ConfigGroup), which
// since 2026-11-15 edits too (configedit.go), on the sub-menu layout as the Logs screen is, as the maintainer adopted
// its mock (_internal/docs/engineering/engine/gallery-config.md). There is no Figma frame. pkg/ui
// cannot load hardn.yml: pkg/screens/config fills Config from it as loaded
// (_internal/docs/engineering/engine/screen-config.md).

// The Configuration screen's words (gallery-config.md, "Words").
const (
	configTitle       = "Configuration"
	configFileSection = "File"
	configPathKey     = "Path"
	configFoundByKey  = "From"
	configNoFile      = "None found"
	configNotFound    = "not found"
	configDefaults    = "hardn is using its defaults."
	configDefault     = "(default)"
	configNotSet      = "Not set"
	configUnused      = "Not used"
)

// ConfigFound is how hardn.yml was looked for.
type ConfigFound uint8

const (
	// ConfigNoFile: neither -f nor HARDN_CONFIG, and no file on the search path.
	ConfigNoFile ConfigFound = iota
	// ConfigByFlag: -f named it.
	ConfigByFlag
	// ConfigByEnv: HARDN_CONFIG named it.
	ConfigByEnv
	// ConfigBySearch: the first file of the search path.
	ConfigBySearch
	// ConfigRead: a file read that none of these found; no "From" row.
	ConfigRead
)

// configFoundBy are the "From" row's values.
var configFoundBy = map[ConfigFound]string{ConfigByFlag: "-f", ConfigByEnv: "HARDN_CONFIG", ConfigBySearch: "Search path"}

// configGroups are the screen's sections and their rows, each row a hardn.yml key
// as the file writes it, grouped by the screen that uses it.
var configGroups = []struct {
	title string
	keys  []string
}{
	{"Users", []string{"users"}},
	{"SSH", []string{"sshPort", "sshListenAddress", "permitRootLogin", "sshAllowedUsers"}},
	{"Firewall", []string{"enableUfwSshPolicy", "ufwAppProfiles", "ufwTrustedInterfaces"}},
	{"DNS", []string{"configureDns", "nameservers"}},
	{"Auto Updates", []string{"enableAutoUpdates"}},
	{"Syslog", []string{"syslogServers"}},
	{"NTP", []string{"ntpServers"}},
	{"Kernel", []string{"kernel"}},
	{"Backup", []string{"enableBackups", "backupPath"}},
	{"General", []string{"dryRun", "confirmTimeout", "checkReleases", "checkCVEs", "statusGroup"}},
}

// configLists are the keys whose value is a list of servers or users, which
// stacks under its key rather than being cut (design-syslog-servers.md §2.1).
var configLists = map[string]bool{"syslogServers": true, "users": true}

// ConfigKeys returns the hardn.yml keys the screen has a row for, in its order.
func ConfigKeys() []string {
	var keys []string
	for _, g := range configGroups {
		keys = append(keys, g.keys...)
	}
	return keys
}

// ConfigValue is one key's value as the screen says it.
type ConfigValue struct {
	// Text is the value, in words: "true", "2: 1.1.1.1, 1.0.0.1"; "" is "Not set".
	Text string
	// Set: the file sets the key. A value it does not set carries the note
	// "default".
	Set bool
}

// ConfigUnused is a key the file sets that nothing in hardn reads.
type ConfigUnused struct {
	// Key is the key as the file writes it; Value its value, "" for none to show.
	Key, Value string
}

// Config is the Configuration screen's reading of hardn.yml, which its caller
// fills.
type Config struct {
	// Path is the file, "" with By ConfigNoFile.
	Path string
	// By is how it was looked for.
	By ConfigFound
	// Missing: -f or HARDN_CONFIG names Path and no file is there.
	Missing bool
	// Values are the keys' values, by key (ConfigKeys); a key with none has no row.
	Values map[string]ConfigValue
	// Unused are the keys the file sets that nothing reads, in order.
	Unused []ConfigUnused
	// Notes are warnings, by key, each a line under its key's row: a
	// syslogServers the host's logger can't use.
	Notes map[string]string
}

// read reports whether a file was read: only then is there one to edit.
func (v Config) read() bool { return v.By != ConfigNoFile && !v.Missing }

// fileSection is the section that names the file and how it was found, ending,
// where no file was read, with the line that says the defaults are in use.
func (v Config) fileSection() Section {
	path := component.KeyValue{Key: configPathKey, Value: v.Path}
	switch {
	case v.By == ConfigNoFile:
		path.Value = configNoFile
	case v.Missing:
		path.State, path.Note, path.KeepNote = component.ValueBad, configNotFound, true
	}
	rows := []component.KeyValue{path}
	if by := configFoundBy[v.By]; by != "" {
		rows = append(rows, component.KeyValue{Key: configFoundByKey, Value: by})
	}
	if v.By == ConfigNoFile || v.Missing {
		rows = append(rows, component.KeyValue{Key: configDefaults, State: component.ValueNone})
	}
	return configSection(configFileSection, rows)
}

// configSection is a section of rows under title.
func configSection(title string, rows []component.KeyValue) Section {
	return Section{Header: component.SectionHeader{Title: title}, Rows: component.BulletList{Items: rows}}
}

// sections are "File", a section for each group of keys, and "Not used" where the
// file sets a key nothing reads, each a warning row.
func (v Config) sections() []Section {
	out := []Section{v.fileSection()}
	for _, g := range configGroups {
		var rows []component.KeyValue
		for _, k := range g.keys {
			val, ok := v.Values[k]
			if !ok {
				continue
			}
			row := component.KeyValue{Key: k, Value: val.Text}
			if row.Value == "" {
				row.Value = configNotSet
			}
			if !val.Set {
				row.Note, row.KeepNote = configDefault, true // a long value keeps it
			}
			row.StackLong = configLists[k] // a list too long for the row goes under its key
			rows = append(rows, row)
			if note := v.Notes[k]; note != "" {
				rows = append(rows, component.KeyValue{Key: note, State: component.ValueWarn, Finding: true})
			}
		}
		out = append(out, configSection(g.title, rows))
	}
	var unused []component.KeyValue
	for _, u := range v.Unused {
		unused = append(unused, component.KeyValue{Key: u.Key, Value: u.Value, State: component.ValueWarn})
	}
	return append(out, configSection(configUnused, unused))
}

// SubMenu returns the screen: the title bar; the sections; "Edit a setting"
// where a file was read, under "Select an option"; Return; "Option". With no
// file read it has no item, and "File" ends with how to create one
// (design-config-edit.md, decision 7 (a)).
func (v Config) SubMenu() SubMenu {
	sub := SubMenu{
		Title:    trail(configTitle),
		Sections: v.sections(),
		Menu:     component.Menu{Exit: returnItem()},
		Prompt:   menuPrompt,
	}
	if !v.read() {
		file := &sub.Sections[0].Rows
		file.Items = append(file.Items, component.KeyValue{Key: configCreate, State: component.ValueNone})
		return sub
	}
	sub.Heading = configHeading
	sub.Menu.Items = []component.MenuItem{{Key: ConfigEditItem, Label: configEditLabel, Description: configEditDesc}}
	return sub
}

// Report renders the title bar and the sections for c, with no menu and no prompt:
// hardn config. Each value is cut at its row on a terminal, and whole under
// component.OffTerminal, as SystemDetails.Report's.
func (v Config) Report(c component.Ctx) string {
	blocks := []string{titleBar(trail(configTitle), TitleTrail).Render(c)}
	for _, s := range v.sections() {
		blocks = append(blocks, s.Render(c))
	}
	return join(blocks...)
}
