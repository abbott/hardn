package screen

import "github.com/abbott/hardn/pkg/ui/component"

// The Changed Files screen (_internal/docs/engineering/engine/files-ledger.md): the
// Configuration group's item, read only, the files hardn created and the
// existing files it edited, from its files list (/var/lib/hardn/files.json),
// each beside the menu name of the area that last wrote it. Here with no
// colour and ASCII glyphs:
//
//	# Changed Files ################################################
//
//	  Created by hardn ---------------------------------------------
//
//	   -  User                 /etc/sudoers.d/hardn-grant-george
//	   -  Kernel               /etc/sysctl.d/90-hardn.conf
//	   -  Auto Updates
//	      /etc/apt/apt.conf.d/52hardn-auto-upgrades
//
//	  Edited by hardn ----------------------------------------------
//
//	   -  NTP Settings         /etc/chrony/chrony.conf
//
//	   0) Return
//
//	    > Option [0 or q]:
//
// A path with no room beside its name goes under it; one too wide even
// there keeps its end. A section with no rows is left out; with none, the
// screen says "No files yet". The list printed whole, its top scrolling off
// a short terminal, as System Details is. pkg/screens/changedfiles reads the
// list and fills the rows. There is no Figma frame.

// The Changed Files screen's words.
const (
	changedTitle   = "Changed Files"
	changedDesc    = "Files hardn created or edited"
	changedCreated = "Created by hardn"
	changedEdited  = "Edited by hardn"
	changedNone    = "No files yet"
)

// ChangedFiles is the Changed Files screen: the rows of each section, in
// the order to show them.
type ChangedFiles struct {
	Created, Edited []ChangedFile
	// Err, when set, is the one line the screen shows, a warning, in place
	// of the sections: the list could not be read.
	Err string
}

// ChangedFile is one file: the menu name of the area that last wrote it,
// and its path.
type ChangedFile struct {
	Control, Path string
}

// sections are the screen's sections: Created, Edited, each left out with
// no row; "No files yet" with neither; the warning alone with Err.
func (v ChangedFiles) sections() []Section {
	if v.Err != "" {
		return []Section{{Bare: true, Rows: component.BulletList{Items: []component.KeyValue{{Key: v.Err, State: component.ValueWarn}}}}}
	}
	var out []Section
	for _, s := range []struct {
		title string
		files []ChangedFile
	}{{changedCreated, v.Created}, {changedEdited, v.Edited}} {
		if len(s.files) == 0 {
			continue
		}
		var rows []component.KeyValue
		for _, f := range s.files {
			rows = append(rows, component.KeyValue{Key: f.Control, Value: f.Path, StackLong: true, KeepEnd: true})
		}
		out = append(out, Section{Header: component.SectionHeader{Title: s.title}, Rows: component.BulletList{Items: rows}})
	}
	if len(out) == 0 {
		return []Section{{Bare: true, Rows: component.BulletList{Items: []component.KeyValue{{Key: changedNone, State: component.ValueNone}}}}}
	}
	return out
}

// SubMenu returns the screen: the title bar, the sections, Return, "Option".
// It has no item but Return.
func (v ChangedFiles) SubMenu() SubMenu {
	return SubMenu{
		Title:    trail(changedTitle),
		Sections: v.sections(),
		Menu:     component.Menu{Exit: returnItem()},
		Prompt:   menuPrompt,
	}
}
