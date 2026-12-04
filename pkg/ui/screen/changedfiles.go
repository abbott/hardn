package screen

import "github.com/abbott/hardn/pkg/ui/component"

// The Changed Files screen (_internal/docs/engineering/engine/files-ledger.md): the
// Configuration group's item, read only, the files hardn created and the
// existing files it edited, from its files list (/var/lib/hardn/files.json),
// each under the menu name of the area that last wrote it. Here with no
// colour and ASCII glyphs:
//
//	# Changed Files ################################################
//
//	  Created by hardn ---------------------------------------------
//
//	   -  User
//	      /etc/sudoers.d/hardn-grant-george
//	      /home/george/.ssh/authorized_keys
//	   -  Kernel
//	      /etc/sysctl.d/90-hardn.conf
//
//	  Edited by hardn ----------------------------------------------
//
//	   -  NTP Settings
//	      /etc/chrony/chrony.conf
//
//	   0) Return
//
//	    > Option [0 or q]:
//
// Each name has one bullet per section, its paths on the lines under it;
// a path too wide for its line keeps its end. A section with no rows is
// left out; with none, the screen says "No files yet". The list printed
// whole, its top scrolling off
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

// ChangedFile is one area's files in a section: the menu name of the area
// that last wrote them, and their paths, in the order to show them.
type ChangedFile struct {
	Control string
	Paths   []string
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
			for i, p := range f.Paths {
				r := component.KeyValue{Value: p, Stack: true, KeepEnd: true}
				if i == 0 {
					r.Key = f.Control
				}
				rows = append(rows, r)
			}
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
