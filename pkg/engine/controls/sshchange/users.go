package sshchange

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/ssh"
	"github.com/abbott/hardn/pkg/engine/controls/users"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/accounts"
	"github.com/abbott/hardn/pkg/host/authkeys"
	"github.com/abbott/hardn/pkg/host/sshd"
	"github.com/abbott/hardn/pkg/host/sshd/migrate"
)

// Allowed Users, set from the menu (_internal/docs/engineering/engine/design-allowed-users.md,
// adopted 2026-11-28: §4b, then §4a, then §4): hardn's one AllowUsers line
// in 00-hardn.conf, added to, taken from, set and removed by Users, whose
// plan is steps.PlanSSH's, of lockout risk, then the save of hardn.yml's
// sshAllowedUsers. Everything that refuses does so here, before anything
// is written.

// UsersID is Users' ID, and its changes' prefix.
const UsersID = "ssh.users"

// rootName is the account Proxmox VE's nodes log in to each other as.
const rootName = "root"

// The decided words of the refusals (design-allowed-users.md §3, the
// mocks', and decision 10), each split into a Why and a Fix as refuse
// splits them.
const (
	wordsUsersElsewhere = "%s is set in %s. hardn changes its own file alone: edit that file, or move the line into 00-hardn.conf."
	wordsUsersMatch     = "%s is set in a Match block in %s. hardn changes its own file alone: edit that file."
	wordsUsersGroups    = "%s is set in %s. hardn doesn't change allowed users there."
	wordsUsersUnfound   = "sshd -T shows %s %s, which hardn can't find in sshd's files. Allowed users can't change until it can."
	wordsUsersInclude   = "%s has %q, a file hardn doesn't read. Allowed users can't change until that line is gone."
	wordsUsersPattern   = "AllowUsers in 00-hardn.conf has %s, which is no plain name. hardn sets plain names alone: edit that line."
	wordsUsersName      = "%q is no plain account name. Use a name with no space, comma, *, ?, ! or @."
	wordsUsersDenied    = "%s is in DenyUsers. Take %s out of it first."
	wordsUsersYouAdd    = "You're logged in as %s. Add %s first."
	wordsUsersYouFile   = "You're logged in as %s. Add %s to hardn.yml's sshAllowedUsers first."
	wordsUsersYouRemove = "You're logged in as %s over SSH. Removing %s would close the way you came in."
	wordsUsersPVERoot   = "root stays in the list on Proxmox VE: the cluster's nodes log in to each other as root by key."
)

// The warnings a review of the change shows (design-allowed-users.md R5
// and decision 5), each a finding of the write of 00-hardn.conf.
const (
	wordsUsersKeysOut   = "Not in the list, and has SSH keys: %s"
	wordsUsersNoAccount = "%s has no local account"
	wordsUsersRootOut   = "root can no longer log in over SSH"
	wordsUsersRootOff   = "root is in the list, but root login is off"
	wordsUsersUsername  = "%s is in hardn.yml's users: Run All adds %s again"
)

// The findings' codes, the registry's (pkg/output).
const (
	CodeUsersKeysOut   = "SSH_USERS_KEYS_NOT_LISTED"
	CodeUsersNoAccount = "SSH_USERS_NO_ACCOUNT"
	CodeUsersRootOut   = "SSH_USERS_ROOT_LEFT_OUT"
	CodeUsersRootOff   = "SSH_USERS_ROOT_LOGIN_OFF"
	// CodeUsersUsername: the name removed is one of hardn.yml's users that
	// Run All adds to the list (B3; design-users-list.md, decision 5 (a)).
	CodeUsersUsername = "SSH_USERS_USERNAME_RETURNS"
)

// Errors of the refusals, testable with errors.Is, each the Err of a
// *steps.Refusal in the decided words.
var (
	// ErrUsersElsewhere: AllowUsers or DenyUsers is set in sshd_config,
	// another drop-in or a Match block, so hardn's line is not the list
	// in force.
	ErrUsersElsewhere = errors.New("AllowUsers or DenyUsers is set outside hardn's own lines")
	// ErrUsersGroups: AllowGroups or DenyGroups is set.
	ErrUsersGroups = errors.New("AllowGroups or DenyGroups is set, so hardn does not change the allowed users")
	// ErrUsersPattern: hardn's AllowUsers line holds an entry that is no
	// plain name.
	ErrUsersPattern = errors.New("AllowUsers in 00-hardn.conf holds a pattern")
	// ErrUsersName: a name asked for is no plain account name.
	ErrUsersName = errors.New("not a plain account name")
	// ErrUserDenied: a name asked for is in DenyUsers.
	ErrUserDenied = errors.New("the user is in DenyUsers")
	// ErrUsersSession: the session's user would be left out of the list.
	ErrUsersSession = errors.New("the session's user would be left out of the allowed users")
	// ErrPVERootKept: on Proxmox VE, root stays in the list.
	ErrPVERootKept = errors.New("root stays in the allowed users on Proxmox VE")
)

// The refusals' codes, the registry's for the errors they wrap.
const (
	codeUsersElsewhere = "SSH_USERS_SET_ELSEWHERE"
	codeUsersGroups    = "SSH_USERS_GROUPS_SET"
	codeUsersPattern   = "SSH_USERS_PATTERN"
	codeUsersName      = "SSH_USERS_NAME"
	codeUserDenied     = "SSH_USER_DENIED"
	codeUsersSession   = "SSH_USERS_SESSION_LEFT_OUT"
	codePVERootKept    = "SSH_PVE_ROOT_KEPT"
)

// UsersAction is what Users' Plan does.
type UsersAction uint8

// The actions.
const (
	// UsersNone is the zero value's: Plan is engine.ErrNotMigrated.
	UsersNone UsersAction = iota
	// UsersAdd adds Name to the list; the first name starts it.
	UsersAdd
	// UsersRemove takes Name from the list; the last name out removes the
	// AllowUsers line, and anyone logs in again.
	UsersRemove
	// UsersSet makes the list List: the SSH screen's "Use hardn.yml's
	// list". An empty List is refused (fs.ErrInvalid): only UsersRemove
	// removes the line.
	UsersSet
	// UsersInclude adds every name of List the list lacks and removes
	// none: Run All's (R4). With no list, List starts it. An empty List
	// is refused, as UsersSet's.
	UsersInclude
)

// Users changes who sshd lets log in: hardn's one AllowUsers line in
// 00-hardn.conf, under "# Set by hardn:". Its check is SSH Login's; its ID
// is UsersID. Its zero value plans nothing (engine.ErrNotMigrated).
type Users struct {
	ssh.Login
	Action UsersAction
	// Name is the account UsersAdd adds and UsersRemove takes away.
	Name string
	// List are the names UsersSet makes the list and UsersInclude adds,
	// each a plain name.
	List []string
	// Coming are accounts another change of the same plan creates (Run
	// All's user): one of them the list adds is not warned of as having
	// no local account.
	Coming []string
	// Getenv looks up hardn's environment for the session user
	// (users.Read).
	Getenv func(string) string
	// Save, when set, is the configuration whose sshAllowedUsers Plan sets
	// to the names the change leaves (none: the key empty, "[]" where the
	// file has it, as config.Edit removes no key) and saves to
	// its file after the change's check (steps.PlanSave): the copy of
	// hardn.yml the engine plans with (screenkit's edited), so that it
	// holds what was saved once the change has applied. Plan writes that
	// one field of it and nothing else. Nil saves nothing.
	Save *config.Config
}

// ID is UsersID.
func (Users) ID() string { return UsersID }

// Title is the screen's name.
func (Users) Title() string { return "Allowed Users" }

// UsersChange is what a change of the allowed users would leave, read from
// a Reading, with nothing planned.
type UsersChange struct {
	// Names are hardn's names after the change: hardn.yml's
	// sshAllowedUsers. On Proxmox VE root is not one of them.
	Names []string
	// Line are AllowUsers' entries after the change: Names, and on Proxmox
	// VE root, which hardn keeps. Nil removes the line: anyone logs in.
	Line []string
	// Was are the line's entries now, nil with no line.
	Was []string
	// ShutOut are the accounts, root apart, with a key in a file sshd
	// reads that Line leaves out, in /etc/passwd's order; nil with no
	// Line.
	ShutOut []string
	// Warnings are what the review says and does not refuse for.
	Warnings []engine.Finding
}

// Same reports whether the change leaves the line as it is.
func (u UsersChange) Same() bool {
	return sameNames(u.Line, u.Was) && (len(u.Line) == 0) == (len(u.Was) == 0)
}

// sameNames reports whether a and b hold the same names, in any order.
func sameNames(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

// Access is where sshd's files set AllowUsers, DenyUsers, AllowGroups and
// DenyGroups (sshd.ReadAccess over the files Read found).
func (r Reading) Access() sshd.Access { return sshd.ReadAccess(r.Found.Main, r.Found.DropIns) }

// UsersNames are hardn's names now: the entries of its AllowUsers line, on
// Proxmox VE without root, which hardn keeps there and hardn.yml does not
// hold. Nil with no line.
func (r Reading) UsersNames() []string {
	var out []string
	for _, n := range r.Access().Own {
		if !r.PVE || n != rootName {
			out = append(out, n)
		}
	}
	return out
}

// UsersRefusal is why no change of the allowed users can be planned here,
// whatever is asked, nil when one can: the common refusals (sshd not read,
// hardn's old files, an Include not first); an Include line besides the
// stock one, whose files hardn does not read; AllowUsers or DenyUsers in
// sshd_config, another drop-in or any Match block, read from the files
// (R2), then AllowGroups or DenyGroups anywhere (R3), each naming its
// file; a list sshd -T shows that the files read do not give, as one set
// in a file another Include reads; and an entry of hardn's own line that
// is no plain name (R1), named.
func (r Reading) UsersRefusal() error {
	if err := r.common(false); err != nil {
		return err
	}
	if inc := sshd.OtherIncludes(r.Found.Main, r.Found.DropIns); len(inc) > 0 {
		return refuse(codeNotRead, ErrNotRead, nil, fmt.Sprintf(wordsUsersInclude, path.Base(inc[0].File), inc[0].Text))
	}
	acc := r.Access()
	var group *sshd.Line
	for i, l := range acc.Elsewhere {
		switch l.Keyword {
		case "allowusers", "denyusers":
			words := wordsUsersElsewhere
			if l.Match != nil {
				words = wordsUsersMatch
			}
			return refuseWhole(codeUsersElsewhere, ErrUsersElsewhere, fmt.Sprintf(words, sshd.AccessWord(l.Keyword), path.Base(l.File)))
		default:
			if group == nil {
				group = &acc.Elsewhere[i]
			}
		}
	}
	if group != nil {
		return refuseWhole(codeUsersGroups, ErrUsersGroups, fmt.Sprintf(wordsUsersGroups, sshd.AccessWord(group.Keyword), path.Base(group.File)))
	}
	e := r.Effective
	for _, c := range []struct {
		word  string
		shown sshd.Set
		files []string
	}{{"AllowUsers", e.AllowUsers, acc.Own}, {"DenyUsers", e.DenyUsers, acc.OwnDeny}, {"AllowGroups", e.AllowGroups, nil}, {"DenyGroups", e.DenyGroups, nil}} {
		if !c.shown.Known || !sameNames(c.shown.Values, c.files) {
			return refuse(codeNotRead, ErrNotRead, nil, fmt.Sprintf(wordsUsersUnfound, c.word, strings.Join(c.shown.Values, " ")))
		}
	}
	for _, n := range acc.Own {
		if !config.PlainUser(n) {
			return refuseWhole(codeUsersPattern, ErrUsersPattern, fmt.Sprintf(wordsUsersPattern, n))
		}
	}
	return nil
}

// refuseWhole is a refusal whose words are its Why whole, with no Fix: the
// words whose last sentence starts with "hardn", which a Fix would
// capitalise (screenkit.RefusalWords).
func refuseWhole(code string, sentinel error, words string) error {
	return &steps.Refusal{Code: code, Why: strings.TrimSuffix(words, "."), Err: sentinel}
}

// withAllow is r with the login-path proof reading list as AllowUsers, in
// place of sshd's: the list as a change would leave it.
func (r Reading) withAllow(list []string) Reading {
	r.allow, r.allowSet = slices.Clone(list), true
	return r
}

// badName refuses a name that is no plain account name.
func badName(name string) error {
	if config.PlainUser(name) {
		return nil
	}
	return refuse(codeUsersName, ErrUsersName, nil, fmt.Sprintf(wordsUsersName, name))
}

// UsersNext is what c would leave, and why it refuses, in the mock's
// order, reading the accounts and their keys and running the login-path
// proof (sshd -T -C), writing nothing:
//
//   - a name, or an entry of List, that is no plain name; an empty List;
//   - UsersRefusal's;
//   - on Proxmox VE, root named for removal: hardn keeps it;
//   - nothing where UsersAdd, UsersSet or UsersInclude would leave no
//     name of hardn's (on Proxmox VE, root alone named): the line stays as
//     it is, and only UsersRemove ever removes it;
//   - nothing more where the line stays as it is (Same), or goes: with no
//     line anyone logs in, so nothing is shut out;
//   - a name the change adds that DenyUsers names;
//   - then, but where the change only adds names to a list that exists,
//     which shuts no one out: the session's line not in sshd's log; the
//     session's user left out of the list, but root's where an admin in the
//     list can log in by key and become root (B2); and no such admin
//     (LoginPaths on the list as it would be, key-only; on Proxmox VE
//     root's own key, RootPath). From a console the admin proof alone.
//
// The warnings: the accounts with a key sshd reads that the list leaves
// out (R5); a name added that /etc/passwd does not have; root left out
// while root can log in now; root added while root login is off.
func (r Reading) UsersNext(ctx context.Context, sys host.System, c Users) (UsersChange, error) {
	var u UsersChange
	switch c.Action {
	case UsersAdd, UsersRemove:
		if err := badName(c.Name); err != nil {
			return u, err
		}
	case UsersSet, UsersInclude:
		if len(c.List) == 0 {
			return u, fmt.Errorf("sshchange: an empty list of allowed users: %w", fs.ErrInvalid)
		}
		for _, n := range c.List {
			if err := badName(n); err != nil {
				return u, err
			}
		}
	default:
		return u, fmt.Errorf("sshchange: users action %d: %w", c.Action, fs.ErrInvalid)
	}
	if err := r.UsersRefusal(); err != nil {
		return u, err
	}
	u.Was = r.Access().Own
	names := r.UsersNames()
	switch c.Action {
	case UsersAdd:
		if !slices.Contains(names, c.Name) && (!r.PVE || c.Name != rootName) {
			names = append(names, c.Name)
		}
	case UsersRemove:
		if r.PVE && c.Name == rootName {
			return u, refuse(codePVERootKept, ErrPVERootKept, nil, wordsUsersPVERoot)
		}
		names = slices.DeleteFunc(names, func(n string) bool { return n == c.Name })
	case UsersSet, UsersInclude:
		if c.Action == UsersSet {
			names = nil
		}
		for _, n := range c.List {
			if !slices.Contains(names, n) && (!r.PVE || n != rootName) {
				names = append(names, n)
			}
		}
	}
	if c.Action != UsersRemove && len(names) == 0 {
		// Nothing to add: on Proxmox VE, root alone named, which hardn
		// keeps and does not hold. The line stays as it is. Only
		// UsersRemove removes it.
		u.Line = slices.Clone(u.Was)
		return u, nil
	}
	u.Names = names
	if len(names) > 0 {
		u.Line = slices.Clone(names)
		if r.PVE {
			u.Line = append(u.Line, rootName)
		}
	}
	if u.Same() || len(u.Line) == 0 {
		return u, nil
	}
	var added []string
	for _, n := range u.Line {
		if !slices.Contains(u.Was, n) {
			added = append(added, n)
		}
	}
	for _, n := range added {
		if r.denied(n) {
			return u, refuse(codeUserDenied, ErrUserDenied, nil, fmt.Sprintf(wordsUsersDenied, n, n))
		}
	}
	widens := len(u.Was) > 0 && !slices.ContainsFunc(u.Was, func(n string) bool { return !slices.Contains(u.Line, n) })
	if !widens {
		if err := r.usersProof(ctx, sys, c, u.Line); err != nil {
			return u, err
		}
	}
	r.usersWarnings(ctx, sys, &u, slices.DeleteFunc(slices.Clone(added), func(n string) bool { return slices.Contains(c.Coming, n) }), added)
	return u, nil
}

// denied reports whether hardn's own DenyUsers line names name. sshd
// checks DenyUsers first: a name it names stays out, whatever AllowUsers
// says. Its patterns are matched by name alone, whatever their HOST.
func (r Reading) denied(name string) bool {
	var deny []string
	for _, p := range r.Access().OwnDeny {
		if i := strings.LastIndexByte(p, '@'); i >= 0 {
			p = p[:i]
		}
		deny = append(deny, p)
	}
	ok, _, _ := sshd.Listed(deny, name, consoleAddr)
	return ok
}

// usersProof is why a change that leaves the list line, having taken
// someone out or started the list, refuses: the session, then the admin.
func (r Reading) usersProof(ctx context.Context, sys host.System, c Users, line []string) error {
	if err := r.session(false); err != nil {
		return err
	}
	if you := r.Login.User; !r.Console() && you != rootName && !slices.Contains(line, you) {
		words := wordsUsersYouAdd
		switch c.Action {
		case UsersRemove:
			words = wordsUsersYouRemove
		case UsersInclude:
			words = wordsUsersYouFile
		}
		return refuse(codeUsersSession, ErrUsersSession, nil, fmt.Sprintf(words, you, you))
	}
	next := r.withAllow(line)
	if r.PVE { // root by key is the way in kept, as rootRefusal weighs it
		if a := next.RootPath(ctx, sys); !a.Key {
			return refuse(codePVENoRootKey, ErrPVENoRootKey, nil, fmt.Sprintf(wordsPVENoKey, a.Why))
		}
		return nil
	}
	return noAdmin(next.LoginPaths(ctx, sys, true), true)
}

// usersWarnings fills u's ShutOut and Warnings for the line it leaves;
// added are the names the change adds, here the ones to look up in
// /etc/passwd.
func (r Reading) usersWarnings(ctx context.Context, sys host.System, u *UsersChange, here, added []string) {
	warn := func(code, detail string) {
		u.Warnings = append(u.Warnings, engine.Finding{Code: code, Detail: detail, Source: sshd.HardnDropIn})
	}
	if as, err := authkeys.ReadAccounts(ctx, sys, r.Effective.AuthorizedKeysFile); err == nil {
		for _, a := range as {
			if a.User.Name == rootName || slices.Contains(u.Line, a.User.Name) {
				continue
			}
			if slices.ContainsFunc(a.Files, func(f authkeys.File) bool { return len(f.Keys) > 0 }) {
				u.ShutOut = append(u.ShutOut, a.User.Name)
			}
		}
	}
	if len(u.ShutOut) > 0 {
		warn(CodeUsersKeysOut, fmt.Sprintf(wordsUsersKeysOut, strings.Join(u.ShutOut, ", ")))
	}
	if users, err := accounts.ReadPasswd(ctx, sys); err == nil {
		for _, n := range here {
			if !slices.ContainsFunc(users, func(a accounts.User) bool { return a.Name == n }) {
				warn(CodeUsersNoAccount, fmt.Sprintf(wordsUsersNoAccount, n))
			}
		}
	}
	rootIn := slices.Contains(u.Line, rootName)
	rootWas := len(u.Was) == 0 || slices.Contains(u.Was, rootName)
	switch {
	case !rootIn && rootWas && r.RootValue() != "no" && !r.RootLocked:
		warn(CodeUsersRootOut, wordsUsersRootOut)
	case rootIn && slices.Contains(added, rootName) && r.RootValue() == "no":
		warn(CodeUsersRootOff, wordsUsersRootOff)
	}
}

// Plan reads the host (Read, with in.Session), refuses as UsersNext does,
// and plans the line through steps.PlanSSH: AllowUsers set to the names
// the change leaves, on Proxmox VE with root; the line removed where it
// leaves none, so that no AllowUsers line with no name is ever written.
// Every change is of lockout risk: typed, and confirmed from a new
// connection or reverted. Nothing where the line is already so. The
// write's findings are the warnings, and, where the name removed is
// one of hardn.yml's users Run All adds (listedUsers) and names stay, that
// Run All adds it again. Then, with Save, hardn.yml's
// sshAllowedUsers saved after the check (steps.PlanSave, its refusals the
// save's: no file loaded, a file changed since it was read), backed up and
// rolled back with the rest.
func (c Users) Plan(ctx context.Context, sys host.System, in engine.Input) ([]engine.Change, error) {
	if c.Action == UsersNone {
		return nil, engine.ErrNotMigrated
	}
	r, err := Read(ctx, sys, in.Facts, in.Config, in.Session, c.Getenv)
	if err != nil {
		return nil, err
	}
	u, err := r.UsersNext(ctx, sys, c)
	if err != nil || u.Same() {
		return nil, err
	}
	s := steps.SSH{Unset: []string{"AllowUsers"}}
	if len(u.Line) > 0 {
		s = steps.SSH{Set: []migrate.Directive{{Keyword: "AllowUsers", Args: u.Line}}}
	}
	cs, err := r.planSSH(ctx, sys, in, c.ID(), s)
	if err != nil || len(cs) == 0 {
		return nil, err
	}
	for i := range cs {
		if cs[i].ID == c.ID()+"/files" {
			cs[i].Title = engine.FitTitle(usersTitle(c, u), "Set the allowed users")
			cs[i].Findings = append(cs[i].Findings, u.Warnings...)
			if cfg := cmp.Or(c.Save, in.Config); c.Action == UsersRemove && len(u.Names) > 0 && slices.Contains(r.listedUsers(ctx, sys, cfg, true), c.Name) {
				// Run All's list is the key's names and the listed users
				// it creates or finds as asked (B3).
				cs[i].Findings = append(cs[i].Findings, engine.Finding{Code: CodeUsersUsername, Detail: fmt.Sprintf(wordsUsersUsername, c.Name, c.Name), Source: sshd.HardnDropIn})
			}
		}
	}
	if c.Save == nil {
		return cs, nil
	}
	c.Save.SshAllowedUsers = config.AllowedUsers(slices.Clone(u.Names))
	save, err := steps.PlanSave(ctx, sys, c.ID()+"/save", c.Save, []string{config.AllowedUsersKey}, c.ID()+"/verify")
	if err != nil {
		return nil, err
	}
	for i := range save { // after sshd -T has shown the list, not before the reload
		save[i].Stage = engine.StageVerify
	}
	return append(cs, save...), nil
}

// listedUsers are the users cfg, hardn.yml, lists that Run All adds to the
// allowed users (_internal/docs/engineering/engine/design-users-list.md, decision 5 (a)): those
// r finds as asked, an admin with every listed key, and with create those
// with no account, which Run All creates first. One left to User
// Management is not among them: that account may be someone else's. The
// deprecated username is, whatever the host has of it, where it is a
// plain name, as before users (config.OldUser). None where users is not valid or the accounts are not
// read.
func (r Reading) listedUsers(ctx context.Context, sys host.System, cfg *config.Config, create bool) []string {
	names, _ := r.listed(ctx, sys, cfg, create)
	return names
}

// listed is listedUsers, with why there are none: users not valid
// (config.ErrUsers), or the accounts not read.
func (r Reading) listed(ctx context.Context, sys host.System, cfg *config.Config, create bool) ([]string, error) {
	asked, err := cfg.UsersAsked()
	if err != nil || len(asked) == 0 {
		return nil, err
	}
	if old := cfg.OldUser(); old != "" {
		if !config.PlainUser(old) {
			return nil, nil
		}
		return []string{old}, nil
	}
	if r.UsersErr != nil {
		return nil, r.UsersErr
	}
	all := make([]users.New, len(asked))
	for i, u := range asked {
		all[i] = users.New{Name: u.Name, Admin: true, Keys: u.SshKeys}
	}
	s, err := r.Users.Sort(ctx, sys, all)
	if err != nil {
		return nil, err
	}
	out := s.AsAsked
	if create {
		for _, n := range s.Create {
			out = append(out, n.Name)
		}
	}
	return out, nil
}

// FileList is the list hardn.yml itself asks for, as the SSH screen's
// "Use hardn.yml's list" sets it and Run All does: sshAllowedUsers' names
// (config.AllowedUsers.Resolve), then the listed users r finds as asked
// (listedUsers) who are not among them. Nil where sshAllowedUsers names
// none: users alone asks for no list. The error is Resolve's, users' where
// it is not valid, or the accounts': no list is made without the listed
// admins.
func (r Reading) FileList(ctx context.Context, sys host.System, cfg *config.Config) ([]string, error) {
	if cfg == nil {
		return nil, nil
	}
	names, err := cfg.SshAllowedUsers.Resolve()
	if err != nil || len(names) == 0 {
		return nil, err
	}
	more, err := r.listed(ctx, sys, cfg, false)
	if err != nil {
		return nil, err
	}
	for _, n := range more {
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	return names, nil
}

// usersTitle is the write's title: what the change does to the list.
func usersTitle(c Users, u UsersChange) string {
	switch {
	case len(u.Line) == 0:
		return "Let every account log in"
	case c.Action == UsersRemove:
		return "Stop allowing " + c.Name
	case c.Action == UsersAdd && len(u.Was) > 0:
		return "Allow " + c.Name
	case c.Action == UsersInclude && len(u.Was) > 0:
		var added []string
		for _, n := range u.Line {
			if !slices.Contains(u.Was, n) {
				added = append(added, n)
			}
		}
		return "Allow " + strings.Join(added, ", ")
	}
	return "Allow " + UsersWords(u.Line)
}

// UsersWords is a list of allowed users as a row says it: "george alone",
// "george, alice"; "" for none.
func UsersWords(line []string) string {
	if len(line) == 1 {
		return line[0] + " alone"
	}
	return strings.Join(line, ", ")
}
