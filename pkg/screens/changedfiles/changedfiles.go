// Package changedfiles runs hardn's Changed Files screen on a host
// (_internal/docs/engineering/engine/files-ledger.md): the Configuration group's
// item, read only, the files hardn created and the existing files it edited,
// from the files list the engine keeps (revert.ReadFiles), drawn by pkg/ui
// (screen.ChangedFiles). It writes nothing and runs nothing, under plan only
// too.
package changedfiles

import (
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"slices"

	"github.com/abbott/hardn/pkg/engine/confirm"
	"github.com/abbott/hardn/pkg/engine/controls/dns"
	"github.com/abbott/hardn/pkg/engine/controls/firewall"
	"github.com/abbott/hardn/pkg/engine/controls/kernelsettings"
	"github.com/abbott/hardn/pkg/engine/controls/logforward"
	"github.com/abbott/hardn/pkg/engine/controls/ssh"
	"github.com/abbott/hardn/pkg/engine/controls/sshchange"
	"github.com/abbott/hardn/pkg/engine/controls/timesync"
	"github.com/abbott/hardn/pkg/engine/controls/updates"
	"github.com/abbott/hardn/pkg/engine/controls/users"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/revert"
	"github.com/abbott/hardn/pkg/ui/nav"
	"github.com/abbott/hardn/pkg/ui/screen"
)

// cantRead is the screen's one line when the list cannot be read.
const cantRead = "Can't read %s"

// menu is each area's menu name, in the main menu's order, and the
// controls that write files for it: the one place a control id gets the
// name the screen shows.
var menu = []struct {
	name     string
	controls []string
}{
	{"User", []string{users.ID}},
	{screen.SSHTitle, []string{ssh.Port{}.ID(), ssh.Auth{}.ID(), ssh.Login{}.ID(), sshchange.ListenID, sshchange.MigrateID, sshchange.UsersID, confirm.ControlID}},
	{"Firewall", []string{firewall.ID}},
	{"Kernel", []string{kernelsettings.ID}},
	{"Auto Updates", []string{updates.ID}},
	{"DNS Settings", []string{dns.ID}},
	{"NTP Settings", []string{timesync.ID}},
	{"Syslog Settings", []string{logforward.ID}},
}

// Name is the menu name of the area control writes for, and its place in
// the menu's order; an unknown control's id, after every area.
func Name(control string) (string, int) {
	for i, m := range menu {
		if slices.Contains(m.controls, control) {
			return m.name, i
		}
	}
	return control, len(menu)
}

// Options is what the Changed Files screen runs with.
type Options struct {
	// Prompter asks and writes the screen through the one line reader,
	// rendering with its Ctx.
	Prompter nav.Prompter
	// System is the host the list is read from.
	System host.System
	// Revert names the state directory the list is in: its Dir, empty for
	// /var/lib/hardn.
	Revert revert.Options
}

// Run shows the Changed Files screen until 0 (nil) or q (nav.ErrQuit); the end
// of the input and Ctrl-C abort (prompt.ErrAborted). Each round reads the list
// once and draws it whole, its top scrolling off a short terminal. It returns an
// error wrapping fs.ErrInvalid, writing nothing, without a Prompter's In and Out
// or a System.
func Run(ctx context.Context, o Options) error {
	if o.Prompter.In == nil || o.Prompter.Out == nil || o.System == nil {
		return fmt.Errorf("changed files screen: %w: it needs a Prompter with In and Out, and a System", fs.ErrInvalid)
	}
	return o.Prompter.Run(func() nav.Screen {
		l, err := revert.ReadFiles(ctx, o.System, o.Revert)
		sub := View(l, err, revert.FilesPath(o.Revert)).SubMenu()
		return sub.Screen(o.Prompter.Ctx, nav.Menu{Exit: sub.Menu.Exit})
	})
}

// View is the list l as the screen draws it: its rows not Removed, each under
// Created or Edited, grouped by its area's menu name, the names in the menu's
// order and each name's paths sorted. With err, the list at path could not be
// read, and the screen says so alone.
func View(l revert.FileList, err error, path string) screen.ChangedFiles {
	if err != nil {
		return screen.ChangedFiles{Err: fmt.Sprintf(cantRead, path)}
	}
	type row struct {
		name, path string
		place      int
	}
	var created, edited []row
	for _, f := range l.Files {
		if f.Removed {
			continue
		}
		name, place := Name(f.Control)
		r := row{name, f.Path, place}
		if f.How == revert.HowEdited {
			edited = append(edited, r)
		} else {
			created = append(created, r)
		}
	}
	files := func(rows []row) []screen.ChangedFile {
		slices.SortStableFunc(rows, func(a, b row) int {
			return cmp.Or(cmp.Compare(a.place, b.place), cmp.Compare(a.name, b.name), cmp.Compare(a.path, b.path))
		})
		var out []screen.ChangedFile
		for _, r := range rows {
			if n := len(out); n > 0 && out[n-1].Control == r.name {
				out[n-1].Paths = append(out[n-1].Paths, r.path)
				continue
			}
			out = append(out, screen.ChangedFile{Control: r.name, Paths: []string{r.path}})
		}
		return out
	}
	return screen.ChangedFiles{Created: files(created), Edited: files(edited)}
}
