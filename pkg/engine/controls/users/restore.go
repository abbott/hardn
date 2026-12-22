package users

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/accounts"
	"github.com/abbott/hardn/pkg/host/authkeys"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/sudoers"
)

// A backup run's files of User Management put back
// (pkg/engine/controls/restore): hardn's grants and ~/.ssh/authorized_keys.

// Restore plans fs, files of a run: a user's grant by the planner every
// grant goes through (grantChange: visudo or doas checks it before and after
// it is written), as the run's copy gives it (sudoers.PolicyOf); a user's
// keys with the owner the account has now, 0600, ~/.ssh made where it is
// gone, or the file deleted. A file that is neither, or whose user is not
// one Read lists, is not planned: left are those paths. It refuses, before
// anything is written, what takes the last way in: admin rights that are the
// session user's own, or the last admin's (lastWay), where no other rule
// makes the user an admin (StillAdmin), a password asked of a user with
// none, and the session user's last key. The other admins are counted as all
// of fs leaves them, so that two grants gone are not each the other's way
// in; after is the host read that way (host.WithPlanned), for SSH's proofs.
func Restore(ctx context.Context, sys host.System, in engine.Input, fs []steps.Restored, getenv func(string) string) (cs []engine.Change, left []string, after host.System, err error) {
	r, err := read(ctx, sys, in.Facts, getenv, false, true)
	if err != nil {
		return nil, nil, nil, err
	}
	files := map[string]host.PlannedFile{}
	for _, f := range fs {
		e := f.Diff.Entry
		switch u, grant, ok := r.owner(e.Path); {
		case !ok:
		case e.File == nil:
			files[e.Path] = host.PlannedFile{Gone: true}
		case grant:
			files[e.Path] = host.PlannedFile{Data: f.Diff.Copy, Mode: sudoers.SudoMode}
		default:
			files[e.Path] = host.PlannedFile{Data: f.Diff.Copy, Mode: 0o600, UID: u.UID, GID: u.GID}
		}
	}
	after = host.WithPlanned(sys, files)
	then, err := read(ctx, after, in.Facts, getenv, false, true)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, f := range fs {
		var c *engine.Change
		u, grant, ok := r.owner(f.Diff.Entry.Path)
		switch {
		case !ok:
			left = append(left, f.Diff.Entry.Path)
			continue
		case grant:
			c, err = r.restoreGrant(ctx, sys, then, u, f)
		default:
			c, err = r.restoreKeys(u, f)
		}
		if err != nil {
			return nil, nil, nil, err
		}
		if c != nil {
			cs = append(cs, *c)
		}
	}
	return cs, left, after, nil
}

// owner is the user whose grant (grant) or keys file name is.
func (r Reading) owner(name string) (u User, grant, ok bool) {
	for _, u := range r.Users {
		if n, err := sudoers.FileNames(r.Choice.Tool, u.Name); err == nil && n.Grant == name {
			return u, true, true
		}
		if authkeys.Path(authkeys.Planned, u.User) == name {
			return u, false, true
		}
	}
	return User{}, false, false
}

// restoreGrant is u's grant as f's run has it; after, the users as the whole
// restore leaves them.
func (r Reading) restoreGrant(ctx context.Context, sys host.System, after Reading, u User, f steps.Restored) (*engine.Change, error) {
	name := f.Diff.Entry.Path
	if err := r.ToolRefusal(); err != nil {
		return nil, err
	}
	switch {
	case errors.Is(u.PolicyErr, sudoers.ErrEdited):
		return nil, refuse(codeGrantEdited, ErrGrantEdited, u.PolicyErr, name+" holds a rule hardn didn't write", "change it there, then try again")
	case u.PolicyErr != nil:
		return nil, u.PolicyErr
	}
	n, err := sudoers.FileNames(r.Choice.Tool, u.Name)
	if err != nil {
		return nil, err
	}
	then, err := sudoers.PolicyOf(sudoers.State{Choice: r.Choice, Files: map[string]sudoers.File{
		n.Grant: {Path: n.Grant, Exists: f.Diff.Entry.File != nil, Data: f.Diff.Copy}, n.Env: {Path: n.Env}}}, u.Name)
	if err != nil {
		return nil, err
	}
	switch then.Grant {
	case sudoers.GrantNone:
		if still := StillAdmin(ctx, sys, r, u.Name); still.Unknown != "" || len(still.By) == 0 {
			if err := after.lastWay(u); err != nil {
				return nil, err
			}
		}
	case sudoers.GrantPassword:
		if u.Admin == detect.Yes && u.Password != accounts.PasswordSet {
			return nil, refuse(codeNoPasswordToAsk, ErrNoPasswordToAsk, nil,
				fmt.Sprintf("%s has no password, so %s couldn't ask for one", u.Name, r.toolWord()), "set one with passwd "+u.Name+", then try again")
		}
	}
	c, err := grantChange(ctx, sys, r, u.Name, then.Grant, "Restore "+name)
	if err != nil || c == nil {
		return nil, err
	}
	gone := then.Grant == sudoers.GrantNone
	if gone {
		c.Summary = "Delete " + name
	}
	if then.Grant == sudoers.GrantPassword && u.Admin == detect.No {
		c.Risk = engine.RiskPlain // as Grant's: it takes no way to root away
	}
	c.ID, c.Title, c.ListedFor = ChangeFor(ChangeGrant, u.Name), steps.RestoreTitle(name, gone), ID
	return c, nil
}

// restoreKeys is u's keys as f's run has them. It is a lockout risk where it
// takes a key away that keyRisk would count: the session user's, anyone's
// with the session user not known, or the last key a user can log in with.
func (r Reading) restoreKeys(u User, f steps.Restored) (*engine.Change, error) {
	if err := r.KeysRefusal(); err != nil {
		return nil, err
	}
	name := f.Diff.Entry.Path
	files := slices.Clone(u.Files)
	for i := range files {
		if files[i].Path == name {
			files[i].Keys = authkeys.Parse(string(f.Diff.Copy))
		}
	}
	after := authkeys.Keys(files)
	last := open(u.Keys) > 0 && open(after) == 0
	if last && u.Name == r.Invoker {
		return nil, lastKeyRefusal(u.Name)
	}
	var c engine.Change
	if gone := f.Diff.Entry.File == nil; gone {
		f.Control, f.Stage = "accounts", engine.StageAccounts
		c = steps.RestoreFile(f)
	} else {
		var mkdir []string
		if !u.KeyDir {
			mkdir = authkeys.MakeDir(u.User)
		}
		c = keysChange(u.Name, authkeys.Plan{Path: name, Before: f.Diff.Before(), After: string(f.Diff.Copy)}, mkdir, "Restore "+name)
		c.Title = steps.RestoreTitle(name, gone)
	}
	c.ID, c.ListedFor = ChangeFor(ChangeKeys, u.Name), ID
	removes := slices.ContainsFunc(u.Keys, func(k authkeys.Key) bool { return !slices.ContainsFunc(after, k.Same) })
	if removes && (r.Invoker == "" || u.Name == r.Invoker || last) {
		c.Risk = engine.RiskLockout
	}
	return &c, nil
}

// open is how many of ks a user can log in with whatever they run: the ones
// not Restricted, as lastKey counts them.
func open(ks []authkeys.Key) int {
	n := 0
	for _, k := range ks {
		if !k.Restricted() {
			n++
		}
	}
	return n
}
