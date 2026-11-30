package sshchange

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/users"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/pve"
	"github.com/abbott/hardn/pkg/host/sshd"
	"github.com/abbott/hardn/pkg/host/sshd/migrate"
)

// A user hardn creates, and the allowed users
// (_internal/docs/engineering/engine/design-allowed-users.md, B5): Create is User Management's
// Create, -c's and Run All's user, with the new user added to hardn's
// AllowUsers line where that line is the list in force. It is here, not in
// pkg/engine/controls/users, which this package imports.

// CreateAllowID is the prefix of the changes Create adds: /files, /reload,
// /verify and /save.
const CreateAllowID = users.ID + "/allow"

// CodeCreateNotListed is the finding of a user created while a list of
// allowed users that does not name them is in force, and stays so.
const CodeCreateNotListed = "SSH_USERS_NEW_NOT_LISTED"

// wordsCreateNotListed is CodeCreateNotListed's finding (B5's words).
const wordsCreateNotListed = "%s isn't in Allowed Users"

// Create is users.Admin planning ActionCreate, then the new user's place
// among the allowed users; with several users (users.Admin.All), every
// user the plan creates, added in one write and one save
// (_internal/docs/engineering/engine/design-users-list.md §1). Any other action is users.Admin's
// alone. Its ID, title and check are users.Admin's.
type Create struct {
	users.Admin
	// Save, when set and loaded from a file, is the configuration whose
	// sshAllowedUsers Plan adds the new user to (the key's names, then the
	// name; not sshd's list) and saves in the same plan. Where the key is
	// not valid the name is not added, and the key is left as it is. Nil, or one not loaded from a file,
	// saves nothing: the name is added to sshd alone.
	Save *config.Config
	// WarnOnly never adds the name: where a list that leaves the new user
	// out is in force, the plan says so and no more. Run All's, where
	// another row of the same plan changes sshd.
	WarnOnly bool
}

// Plan is users.Admin's. Then, for a Create that plans changes:
//
//   - where hardn's own AllowUsers line is the list in force (the line in
//     00-hardn.conf, and nothing UsersRefusal refuses) and lacks the name,
//     the name is added to it in the same plan, after the account is
//     made: the write of 00-hardn.conf, sshd's reload and the check of
//     sshd -T, none of lockout risk (steps.SSH.Widens: a name more shuts
//     no one out), and with Save the save of hardn.yml's sshAllowedUsers;
//   - where the name is not added (WarnOnly; a list hardn does not change;
//     a name the control refuses, as one in DenyUsers; hardn.yml not
//     saveable, or its sshAllowedUsers not valid) and a list that leaves it out is in force, the account's
//     change has a finding, "<name> isn't in Allowed Users"
//     (CodeCreateNotListed), and Create goes ahead;
//   - where sshd's settings are not read, nothing is added and nothing
//     said: no list is established.
//
// Create itself is never refused for the list. The error is users.Admin's,
// or ctx's.
func (c Create) Plan(ctx context.Context, sys host.System, in engine.Input) ([]engine.Change, error) {
	cs, err := c.Admin.Plan(ctx, sys, in)
	if err != nil || len(cs) == 0 || c.Action != users.ActionCreate {
		return cs, err
	}
	// sshd's settings alone (readSettings): an added name closes no way
	// in, so the session, the admins and the firewall are not read.
	r := Reading{Facts: in.Facts, Session: in.Session}
	r.readSettings(ctx, sys, in.Config)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r.EffErr != nil || r.FoundErr != nil {
		return cs, nil
	}
	created := c.created(cs)
	more, added := c.add(ctx, sys, in, r, created)
	for _, n := range created {
		if !slices.Contains(added, n.name) && r.leftOut(n.name) {
			cs[n.at].Findings = append(cs[n.at].Findings, engine.Finding{Code: CodeCreateNotListed, Detail: strings.Replace(wordsCreateNotListed, "%s", n.name, 1), Source: sshd.HardnDropIn})
		}
	}
	return append(cs, more...), nil
}

// newUser is a user cs creates: the name, and the account's change, its
// id and its place in cs.
type newUser struct {
	name, id string
	at       int
}

// created are the users cs, users.Admin's plan of Create, creates, in the
// plan's order: New, or those of All whose account is planned (one there
// as asked is left out: users.Admin.Skip).
func (c Create) created(cs []engine.Change) []newUser {
	if len(c.All) == 0 {
		return []newUser{{name: c.New.Name, id: users.ChangeCreate}}
	}
	var out []newUser
	for _, n := range c.All {
		id := users.ChangeFor(users.ChangeCreate, n.Name)
		if i := slices.IndexFunc(cs, func(ch engine.Change) bool { return ch.ID == id }); i >= 0 {
			out = append(out, newUser{name: n.Name, id: id, at: i})
		}
	}
	return out
}

// add are the changes that add the new users to hardn's list, with the
// names they add, nil where they are not planned: WarnOnly, no list of hardn's in force, a list
// hardn does not change, the name there already or refused, a plan the
// planner refuses, or a save that is refused. A name hardn's DenyUsers
// names is left out, and the others are added. Whatever is not planned is
// left to leftOut's finding: Create is not refused here.
func (c Create) add(ctx context.Context, sys host.System, in engine.Input, r Reading, created []newUser) ([]engine.Change, []string) {
	var names, ids []string
	for _, n := range created {
		if r.denied(n.name) {
			continue // sshd keeps the name out: the others are still added
		}
		names, ids = append(names, n.name), append(ids, n.id)
	}
	if c.WarnOnly || len(names) == 0 || len(r.Access().Own) == 0 || r.UsersRefusal() != nil {
		return nil, nil
	}
	if c.Save != nil && c.Save.Path() != "" {
		if _, err := c.Save.SshAllowedUsers.Resolve(); err != nil {
			return nil, nil // a key that is not valid is not written over: the name is not added
		}
	}
	u, err := r.UsersNext(ctx, sys, Users{Action: UsersInclude, List: names, Getenv: c.Getenv, Coming: names})
	if err != nil || u.Same() || len(u.Was) == 0 || slices.ContainsFunc(u.Was, func(n string) bool { return !slices.Contains(u.Line, n) }) {
		return nil, nil
	}
	cs, err := r.planSSH(ctx, sys, in, CreateAllowID, steps.SSH{Set: []migrate.Directive{{Keyword: "AllowUsers", Args: u.Line}}, Widens: true})
	if err != nil || len(cs) == 0 {
		return nil, nil
	}
	for i := range cs {
		if cs[i].ID == CreateAllowID+"/files" {
			cs[i].Title = engine.FitTitle("Allow "+strings.Join(names, ", "), "Set the allowed users")
			cs[i].After = append(cs[i].After, ids...)
			cs[i].Findings = append(cs[i].Findings, u.Warnings...)
		}
	}
	if c.Save == nil || c.Save.Path() == "" {
		return cs, names
	}
	// The key and the new names, not sshd's list: a name the key has that
	// sshd lacks stays in hardn.yml.
	was := c.Save.SshAllowedUsers
	c.Save.SshAllowedUsers = slices.Clone(was)
	for _, name := range names {
		if !slices.Contains(c.Save.SshAllowedUsers, name) {
			c.Save.SshAllowedUsers = append(c.Save.SshAllowedUsers, name)
		}
	}
	save, err := steps.PlanSave(ctx, sys, CreateAllowID+"/save", c.Save, []string{config.AllowedUsersKey}, CreateAllowID+"/verify")
	if err != nil {
		c.Save.SshAllowedUsers = was
		return nil, nil // hardn.yml can't be saved: the name is not added, and the finding says so
	}
	for i := range save {
		save[i].Stage = engine.StageVerify
	}
	return append(cs, save...), names
}

// leftOut reports whether a list of who may log in that is in force leaves
// name out: sshd -T's AllowUsers with no entry for the name, whatever the
// entry's HOST; its AllowGroups with no entry for the name's own group, a
// new user's one group; or an AllowUsers or AllowGroups of a Match block,
// which replaces the global list for the connections it matches, with no
// entry for it. False where no such list is set.
func (r Reading) leftOut(name string) bool {
	named := func(patterns []string) bool {
		var ps []string
		for _, p := range patterns {
			if i := strings.LastIndexByte(p, '@'); i >= 0 {
				p = p[:i]
			}
			ps = append(ps, p)
		}
		ok, _, _ := sshd.Listed(ps, name, consoleAddr)
		return ok
	}
	e := r.Effective
	if (len(e.AllowUsers.Values) > 0 && !named(e.AllowUsers.Values)) || (len(e.AllowGroups.Values) > 0 && !named(e.AllowGroups.Values)) {
		return true
	}
	for _, l := range r.Access().Elsewhere {
		if l.Match != nil && (l.Keyword == "allowusers" || l.Keyword == "allowgroups") && !named(l.Args) {
			return true
		}
	}
	return false
}

// LoginUsers is Run All's root login off and its allowed users as one
// change of 00-hardn.conf (_internal/docs/engineering/engine/design-allowed-users.md, B4): the
// engine refuses two controls that each write that file (both back it up,
// and both claim sshd: engine.ErrConflict), and one write can hold both
// lines (steps.SSH.Set). Its ID, title and check are SSH Login's; its
// changes are ssh.login's /files, /reload and /verify, of lockout risk.
// Run All plans it where it would plan Disallow and Users both.
type LoginUsers struct {
	Disallow
	// Users is the change of the allowed users, UsersInclude: names
	// added, none removed. Its Save is not used: Run All saves nothing.
	Users Users
}

// Plan reads the host once and refuses as each change alone does, the
// list first (UsersNext), then root login off (rootRefusal) with the
// login-path proof run on the list as it will be, not sshd's now: an admin
// must be in the new list, log in and become root. A user the same plan
// creates is not counted: the proof reads the host as it is, as root login
// off alone does. Where the list stays as it is, the plan is Disallow's;
// where root login is already as asked, the list's alone. Else one write
// sets AllowUsers and PermitRootLogin (prohibit-password on Proxmox VE),
// with one reload and one check of sshd -T.
func (c LoginUsers) Plan(ctx context.Context, sys host.System, in engine.Input) ([]engine.Change, error) {
	r, err := Read(ctx, sys, in.Facts, in.Config, in.Session, c.Getenv)
	if err != nil {
		return nil, err
	}
	u, err := r.UsersNext(ctx, sys, c.Users)
	if err != nil {
		return nil, err
	}
	if u.Same() {
		return c.Disallow.Plan(ctx, sys, in)
	}
	if len(u.Line) == 0 {
		return nil, fmt.Errorf("sshchange: Run All never removes the allowed users list: %w", fs.ErrInvalid)
	}
	if err := c.valid(); err != nil {
		return nil, err
	}
	want, err := r.withAllow(u.Line).disallow(ctx, sys, c.Want)
	if err != nil {
		return nil, err
	}
	set := []migrate.Directive{{Keyword: "AllowUsers", Args: u.Line}}
	title := usersTitle(c.Users, u)
	if want != "" {
		set = append(set, directive("PermitRootLogin", want))
		words := rootTitles[want]
		title = engine.FitTitle(title+", "+words, "Set allowed users, "+words)
	}
	cs, err := r.planSSH(ctx, sys, in, c.ID(), steps.SSH{Set: set})
	if err != nil {
		return nil, err
	}
	for i := range cs {
		if cs[i].ID == c.ID()+"/files" {
			cs[i].Title = engine.FitTitle(title, "Set the allowed users")
			cs[i].Findings = append(cs[i].Findings, u.Warnings...)
		}
	}
	return cs, nil
}

// rootTitles are what a PermitRootLogin value written with the allowed
// users adds to the change's title, each short enough for
// engine.TitleMax after "Set allowed users, ".
var rootTitles = map[string]string{"no": "root login off", pve.RootLogin: "root key-only", ForcedCommandsOnly: "root forced commands"}

// disallow is what Disallow, asked want, would set PermitRootLogin to on
// r: "" where there is nothing to change (root login off already, or
// already what Disallow leaves alone for want, tight; on Proxmox VE root
// key-only already), the value asked, or on Proxmox VE prohibit-password;
// and why it refuses (rootRefusal), as Disallow's Plan.
func (r Reading) disallow(ctx context.Context, sys host.System, want string) (string, error) {
	if r.PVE {
		want = pve.RootLogin
	}
	if r.common(false) == nil && (r.tight(want) || r.RootValue() == want) {
		return "", nil
	}
	switch err := r.rootRefusal(ctx, sys, want); {
	case errors.Is(err, ErrPVEKeyOnly):
		return "", nil
	case err != nil:
		return "", err
	}
	return want, nil
}
