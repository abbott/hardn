package ssh

import (
	"context"
	"path"
	"slices"
	"strings"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/sshchange"
	"github.com/abbott/hardn/pkg/engine/controls/users"
	"github.com/abbott/hardn/pkg/engine/logview"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/screens/screenkit"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/form"
	"github.com/abbott/hardn/pkg/ui/nav"
	"github.com/abbott/hardn/pkg/ui/screen"
)

// The Allowed Users screen, item 7 (_internal/docs/engineering/engine/design-allowed-users.md,
// adopted 2026-11-28): who sshd lets log in, hardn's one AllowUsers line,
// changed by the control (sshchange.Users) through the SSH screen's flow,
// every change lockout-risk: the hostname typed, confirmed from a new
// connection or reverted. Each change saves hardn.yml's sshAllowedUsers in
// its plan. Where the list is one hardn does not change, the screen says
// where it is set and why, and offers nothing.

// The rows' words for a list hardn does not change, each entry by the
// keyword that sets it.
const (
	usersGroup    = "Group "
	usersNot      = "Not "
	usersNotGroup = "Not group "
	usersMatchIn  = "Match block, "
)

// usersScreen is item 7, Allowed users: the Allowed Users screen, read
// again on each draw. It opens and closes on a cleared screen, a sub-menu
// (nav.Prompter.Open).
func (r *runner) usersScreen(ctx context.Context) error {
	return r.o.Prompter.Open(func() error {
		return r.o.Prompter.Run(func() nav.Screen { return r.drawUsers(ctx) })
	})
}

// drawUsers reads the host and returns the Allowed Users screen, its items
// bound.
func (r *runner) drawUsers(ctx context.Context) nav.Screen {
	rd, err := sshchange.Read(ctx, r.o.System, r.o.Facts, r.o.Config, r.o.Session, r.o.Getenv)
	h := reading{Reading: rd, err: err}
	view := usersView(ctx, r.o.System, h, r.cfg)
	sub := view.SubMenu()
	actions := map[string]func() error{
		screen.SSHUsersAdd:    func() error { return r.addUser(ctx, h) },
		screen.SSHUsersRemove: func() error { return r.removeUser(ctx, h, view.Remove) },
		screen.SSHUsersFile:   func() error { return r.useFile(ctx, view.File) },
	}
	menu := nav.Menu{Exit: sub.Menu.Exit}
	for _, it := range sub.Menu.Items {
		menu.Options = append(menu.Options, nav.Option{Item: it, Action: actions[it.Key]})
	}
	return sub.Screen(r.o.Prompter.Ctx, menu)
}

// usersView is h as the Allowed Users screen draws it, with cfg's
// sshAllowedUsers: Can't read where sshd's settings are not read; the
// lists and where they are set, with the control's refusal as the note,
// where hardn changes nothing here (sshchange.Reading.UsersRefusal); else
// hardn's names, each marked, Remove a user's names, and hardn.yml's list
// (sshAllowedUsers' names and the listed users found as asked, as Run All
// sets it) where it holds
// names and they are not sshd's.
func usersView(ctx context.Context, sys host.System, h reading, cfg *config.Config) screen.SSHUsers {
	if h.notRead() {
		return screen.SSHUsers{Rows: []component.KeyValue{{Key: screen.SSHUsersKey, Value: cantRead, State: component.ValueUnknown}},
			Note: screenkit.RefusalWords(h.UsersRefusal())}
	}
	if err := h.UsersRefusal(); err != nil {
		return screen.SSHUsers{Rows: setRows(h), Note: screenkit.RefusalWords(err)}
	}
	v := screen.SSHUsers{Remove: h.UsersNames()}
	for _, n := range h.Access().Own {
		v.Rows = append(v.Rows, component.KeyValue{Key: logview.Safe(n), Value: usersMark(h, n)})
	}
	if len(v.Rows) == 0 {
		v.Rows = []component.KeyValue{{Key: anyone}}
	}
	// hardn.yml's list is what Run All sets from the file: the key's
	// names and the listed users found as asked
	// (sshchange.Reading.FileList; design-users-list.md, decision 5 (a)).
	// Not offered where users is not valid or the accounts are not read.
	if want, err := h.FileList(ctx, sys, cfg); err == nil {
		if h.PVE {
			want = slices.DeleteFunc(want, func(n string) bool { return n == "root" })
		}
		if len(want) > 0 && !sameNames(want, v.Remove) {
			v.File = want
		}
	}
	return v
}

// sameNames reports whether a and b hold the same names, in any order.
func sameNames(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

// usersMark is the mark beside name: on Proxmox VE root's, kept; You for
// the session's login; Admin for an admin; "" for any other.
func usersMark(h reading, name string) string {
	switch {
	case h.PVE && name == "root":
		return screen.SSHUsersPVERoot
	case name == h.Login.User:
		return screen.SSHUsersYou
	case slices.ContainsFunc(h.Users.Users, func(u users.User) bool { return u.Name == name && u.Admin == detect.Yes }):
		return screen.SSHUsersAdmin
	}
	return ""
}

// setRows are the lists as sshd's files set them, where hardn changes
// nothing: each entry of hardn's own lines, then each entry of the others,
// by its file, a Match block's said so.
func setRows(h reading) []component.KeyValue {
	acc := h.Access()
	var rows []component.KeyValue
	for _, n := range acc.Own {
		rows = append(rows, component.KeyValue{Key: logview.Safe(n)})
	}
	for _, n := range acc.OwnDeny {
		rows = append(rows, component.KeyValue{Key: usersNot + logview.Safe(n)})
	}
	for _, l := range acc.Elsewhere {
		lead := map[string]string{"allowgroups": usersGroup, "denyusers": usersNot, "denygroups": usersNotGroup}[l.Keyword]
		by := noteBy + logview.Safe(path.Base(l.File))
		if l.Match != nil {
			by = usersMatchIn + logview.Safe(path.Base(l.File))
		}
		for _, e := range l.Args {
			rows = append(rows, component.KeyValue{Key: lead + logview.Safe(e), Value: by})
		}
	}
	if len(rows) == 0 { // the refusal is of something else: sshd's lists as sshd -T shows them
		rows = []component.KeyValue{{Key: screen.SSHUsersKey, Value: usersValue(h.Effective)}}
	}
	return rows
}

// users is the control of a change of the allowed users, saving cfg, the
// copy of hardn.yml the change plans with.
func (r *runner) users(c sshchange.Users, cfg *config.Config) engine.Control {
	c.Getenv, c.Save = r.o.Getenv, cfg
	return c
}

// usersWords reads the host afresh and returns the words of c's change:
// its review row and its question, from what the change would leave
// (sshchange.Reading.UsersNext). A reading or a refusal that fails here
// gives the words of the change as asked; the plan, made next, says why.
func (r *runner) usersWords(ctx context.Context, c sshchange.Users) screen.SSHChange {
	rd, _ := sshchange.Read(ctx, r.o.System, r.o.Facts, r.o.Config, r.o.Session, r.o.Getenv)
	c.Getenv = r.o.Getenv
	u, _ := rd.UsersNext(ctx, r.o.System, c)
	kind := screen.SSHUsersFromFile
	switch {
	case len(u.Line) == 0:
		kind = screen.SSHUsersNone
	case c.Action == sshchange.UsersRemove:
		kind = screen.SSHUsersLess
	case c.Action == sshchange.UsersAdd && len(u.Was) > 0:
		kind = screen.SSHUsersMore
	case c.Action == sshchange.UsersAdd:
		kind = screen.SSHUsersStart
	}
	value := anyone
	if len(u.Line) > 0 {
		value = sshchange.UsersWords(safeAll(u.Line))
	}
	return screen.SSHUsersChange(kind, logview.Safe(c.Name), value, safeAll(u.ShutOut))
}

// safeAll is names, each safe to show.
func safeAll(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = logview.Safe(n)
	}
	return out
}

// usersStep is the title bar of the change kind makes.
func usersStep(kind screen.SSHUsersKind) screen.WorkflowStep {
	return screen.SSHUsersChange(kind, "", "", nil).Step
}

// addUser is Add a user: the name, refused at its field as the control
// refuses its plan (a name that is no plain name, the session's user not
// in a list it would start, a name in DenyUsers, no admin able to log in
// afterwards, a change waiting for hardn confirm), a name the list has an
// empty plan; then the review, the plan from a fresh reading, the hostname
// typed, the apply.
func (r *runner) addUser(ctx context.Context, _ reading) error {
	var value string
	name := func() string { return strings.TrimSpace(value) }
	field := &form.Text{Title: screen.SSHUsersField, Value: &value, Validate: func(s string) error {
		cp := *r.cfg
		words, p, err := r.preplan(ctx, r.users(sshchange.Users{Action: sshchange.UsersAdd, Name: strings.TrimSpace(s)}, &cp), &cp)
		switch {
		case err != nil:
			return err
		case words != "":
			return nav.Refuse(words)
		case len(p.Changes) == 0:
			return nav.Warn(screen.SSHUsersHave(logview.Safe(strings.TrimSpace(s))))
		}
		return nil
	}}
	c := func() sshchange.Users { return sshchange.Users{Action: sshchange.UsersAdd, Name: name()} }
	return r.changeWith(ctx, true, usersStep(screen.SSHUsersStart), func() screen.SSHChange { return r.usersWords(ctx, c()) },
		[]form.Field{field}, func(cfg *config.Config) engine.Control { return r.users(c(), cfg) })
}

// removeUser is Remove a user, of names: the one name with no field,
// planned first and refused before asking; of several, the name chosen,
// refused at its field as the control refuses its plan (the session's
// user, the last admin able to log in). Removing the last name removes
// the line.
func (r *runner) removeUser(ctx context.Context, _ reading, names []string) error {
	if len(names) == 0 {
		return nil // not reached: the item is offered with a name to remove
	}
	gone := 0
	c := func() sshchange.Users { return sshchange.Users{Action: sshchange.UsersRemove, Name: names[gone]} }
	var fields []form.Field
	if len(names) > 1 {
		opts := make([]form.Option[int], len(names))
		for i, n := range names {
			opts[i] = form.Option[int]{Label: logview.Safe(n), Value: i}
		}
		fields = []form.Field{&form.Select[int]{Title: screen.SSHUsersRemoveField, Options: opts, Value: &gone, Validate: func(i int) error {
			cp := *r.cfg
			words, _, err := r.preplan(ctx, r.users(sshchange.Users{Action: sshchange.UsersRemove, Name: names[i]}, &cp), &cp)
			switch {
			case err != nil:
				return err
			case words != "":
				return nav.Refuse(words)
			}
			return nil
		}}}
	}
	return r.changeWith(ctx, true, usersStep(screen.SSHUsersLess), func() screen.SSHChange { return r.usersWords(ctx, c()) },
		fields, func(cfg *config.Config) engine.Control { return r.users(c(), cfg) })
}

// useFile is Use hardn.yml's list: the list made list, hardn.yml's,
// planned first and refused before asking.
func (r *runner) useFile(ctx context.Context, list []string) error {
	c := sshchange.Users{Action: sshchange.UsersSet, List: list}
	return r.changeWith(ctx, true, usersStep(screen.SSHUsersFromFile), func() screen.SSHChange { return r.usersWords(ctx, c) },
		nil, func(cfg *config.Config) engine.Control { return r.users(c, cfg) })
}
