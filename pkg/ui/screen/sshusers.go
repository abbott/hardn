package screen

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/abbott/hardn/pkg/ui/component"
)

// The Allowed Users screen (_internal/docs/engineering/engine/design-allowed-users.md, adopted
// 2026-11-28; its §3 mocks and decision 10's words): under SSH, item 7. Who
// sshd lets log in, hardn's one AllowUsers line: the names, each marked
// where it is the session's user or an admin; Add a user, Remove a user,
// and Use hardn.yml's list where it differs. Where the list is one hardn
// does not change (another file's, a Match block's, a group list, a
// pattern), the rows say where it is set, a note says why, and no change
// is offered. There is no Figma frame. pkg/screens/ssh fills SSHUsers:
// pkg/ui cannot read a host.

// The screen's words.
const (
	sshUsersTitle       = "Allowed Users"
	sshUsersEntryLabel  = "Allowed users"
	sshUsersNow         = "Now %s"
	sshUsersAddLabel    = "Add a user"
	sshUsersAddAbout    = "Let one more account log in"
	sshUsersRemoveLabel = "Remove a user"
	sshUsersManyAbout   = "%d users"
	sshUsersFileLabel   = "Use hardn.yml's list"
	sshUsersNoteTitle   = "Note"

	// SSHUsersAnyone is the value with no list: the SSH screen's row, and
	// the Allowed Users screen's one row.
	SSHUsersAnyone = "Anyone"
	// The marks beside a name.
	SSHUsersYou     = "You"
	SSHUsersAdmin   = "Admin"
	SSHUsersPVERoot = "Kept for the Proxmox VE cluster"
	// SSHUsersField is Add a user's field; SSHUsersRemoveField Remove a
	// user's.
	SSHUsersField       = "User to allow"
	SSHUsersRemoveField = "User to remove"
	// SSHUsersHave refuses, at the field, a name the list has.
	sshUsersHave = "%s is in the list already."
)

// The Allowed Users screen's items, by key.
const (
	SSHUsersAdd    = "1" // Add a user
	SSHUsersRemove = "2" // Remove a user, with a name to remove
	SSHUsersFile   = "3" // Use hardn.yml's list, where it differs
)

// sshUsersNamed is the most names Remove a user's description says: with
// more it counts them.
const sshUsersNamed = 3

// SSHUsersNow is the SSH screen's Allowed users item's description for
// value, the Allowed Users row's: "Now anyone", "Now george, alice", "Now
// group ssh-users". startsWithName says value begins with an account's
// name, which keeps its case; any other first word is put in lower case.
func SSHUsersNow(value string, startsWithName bool) string {
	if !startsWithName {
		r, n := utf8.DecodeRuneInString(value)
		value = string(unicode.ToLower(r)) + value[n:]
	}
	return fmt.Sprintf(sshUsersNow, value)
}

// SSHUsersHave refuses name at Add a user's field: the list has it.
func SSHUsersHave(name string) string { return fmt.Sprintf(sshUsersHave, name) }

// SSHUsers is the Allowed Users screen's reading of the host, which
// pkg/screens/ssh fills.
type SSHUsers struct {
	// Rows are the list: a name and its mark, or, where hardn does not
	// change the list, what is set and by which file; one row, Anyone,
	// with no list.
	Rows []component.KeyValue
	// Note is why hardn changes nothing here; "" where it can. With a
	// note no item is offered.
	Note string
	// Remove are the names Remove a user offers; none shows no item.
	Remove []string
	// File is hardn.yml's list where it is not sshd's; none shows no item.
	File []string
}

// SubMenu returns the Allowed Users screen: the title bar; the list; the
// note; Add a user, Remove a user naming whom, Use hardn.yml's list naming
// it; Return.
func (s SSHUsers) SubMenu() SubMenu {
	sub := SubMenu{
		Title:    trail(sshTitle, sshUsersTitle),
		Sections: []Section{{Header: component.SectionHeader{Title: sshUsersTitle}, Rows: component.BulletList{Items: s.Rows}}},
		Heading:  fixtureHeading,
		Menu:     component.Menu{Exit: returnItem()},
		Prompt:   menuPrompt,
	}
	if s.Note != "" {
		sub.Note = &component.Callout{Kind: component.MessageInfo, Title: sshUsersNoteTitle, Body: []string{s.Note}}
		return sub
	}
	sub.Menu.Items = []component.MenuItem{{Key: SSHUsersAdd, Label: sshUsersAddLabel, Description: sshUsersAddAbout}}
	if len(s.Remove) > 0 {
		about := fmt.Sprintf(sshUsersManyAbout, len(s.Remove))
		if n := len(s.Remove); n == 1 {
			about = s.Remove[0]
		} else if n <= sshUsersNamed {
			about = strings.Join(s.Remove[:n-1], ", ") + " or " + s.Remove[n-1]
		}
		sub.Menu.Items = append(sub.Menu.Items, component.MenuItem{Key: SSHUsersRemove, Label: sshUsersRemoveLabel, Description: about})
	}
	if len(s.File) > 0 {
		sub.Menu.Items = append(sub.Menu.Items, component.MenuItem{Key: SSHUsersFile, Label: sshUsersFileLabel, Description: strings.Join(s.File, ", ")})
	}
	return sub
}

// SSHUsersKind is what a change of the allowed users does.
type SSHUsersKind uint8

// The changes.
const (
	// SSHUsersStart adds the first name: the list starts.
	SSHUsersStart SSHUsersKind = iota
	// SSHUsersMore adds a name to a list that exists.
	SSHUsersMore
	// SSHUsersLess removes a name, others staying.
	SSHUsersLess
	// SSHUsersNone removes the last name: the line goes.
	SSHUsersNone
	// SSHUsersFromFile makes the list hardn.yml's.
	SSHUsersFromFile
)

// SSHUsersChange is a change of the allowed users: its title bar, its
// review row, the Allowed Users row as the change leaves it (value: "george
// alone", "george, alice", Anyone), and its question. name is the user
// added or removed; shutOut the accounts with SSH keys the list leaves
// out, which the question of a change that takes someone out names.
func SSHUsersChange(kind SSHUsersKind, name, value string, shutOut []string) SSHChange {
	label, question := sshUsersAddLabel, "Allow "+value+"?"
	switch kind {
	case SSHUsersMore:
		question = "Let " + name + " log in over SSH?"
	case SSHUsersLess:
		label, question = sshUsersRemoveLabel, "Stop "+name+" logging in over SSH?"
	case SSHUsersNone:
		label, question = sshUsersRemoveLabel, "Let every account log in over SSH?"
	case SSHUsersFromFile:
		label = sshUsersFileLabel
	}
	if kind == SSHUsersStart || kind == SSHUsersFromFile {
		question += sshUsersShutOut(shutOut)
	}
	return SSHChange{Step: WorkflowStep{Title: trail(sshTitle, sshUsersTitle, label)}, Question: question,
		Review: flowReview(component.KeyValue{Key: SSHUsersKey, Value: value})}
}

// sshUsersShutOut is what a question says of the accounts left out: "
// alice can't log in.", " alice and 2 more accounts can't log in."; "" for
// none.
func sshUsersShutOut(names []string) string {
	switch n := len(names); n {
	case 0:
		return ""
	case 1:
		return " " + names[0] + " can't log in."
	case 2:
		return " " + names[0] + " and 1 more account can't log in."
	default:
		return fmt.Sprintf(" %s and %d more accounts can't log in.", names[0], n-1)
	}
}
