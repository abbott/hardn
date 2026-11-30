package config

import (
	"errors"
	"fmt"
	"slices"

	"go.yaml.in/yaml/v3"
)

// User is one entry of hardn.yml's users: an admin Run All and -c create,
// with their own keys (_internal/docs/engineering/engine/design-users-list.md, decisions 1 and 2).
type User struct {
	Name string `yaml:"name"`
	// AdminNoPassword: this user's admin rights ask no password (sudo's
	// NOPASSWD, doas's nopass). False, the default, they ask the user's.
	AdminNoPassword bool `yaml:"adminNoPassword,omitempty"`
	// SshKeys are the user's public keys, every one added.
	SshKeys []string `yaml:"sshKeys,omitempty"`
}

// Users is hardn.yml's users.
type Users []User

// UsersKey is the key's name in hardn.yml.
const UsersKey = "users"

// The keys users replaces, deprecated: one user, as three loose keys.
const (
	sshKeysKey         = "sshKeys"
	adminNoPasswordKey = "adminNoPassword"
)

// rootUser is the account no entry names: Run All and -c create no root.
const rootUser = "root"

// ErrUsers: users names an entry that is no plain account name, root, or
// one twice.
var ErrUsers = errors.New("hardn.yml's users is not valid")

// Resolve checks users and returns its entries in order; nil, with no
// error, where it has none. An entry whose name is no plain name
// (PlainUser), root, or a name given twice, is ErrUsers, saying which, as
// AllowedUsers.Resolve does: hardn.yml loads all the same, and nothing is
// created from a list that is not valid.
func (u Users) Resolve() ([]User, error) {
	var out []User
	for i, e := range u {
		switch {
		case !PlainUser(e.Name):
			return nil, fmt.Errorf("%w: entry %d is not a plain account name", ErrUsers, i+1)
		case e.Name == rootUser:
			return nil, fmt.Errorf("%w: entry %d is root", ErrUsers, i+1)
		case slices.ContainsFunc(out, func(o User) bool { return o.Name == e.Name }):
			return nil, fmt.Errorf("%w: %s is named twice", ErrUsers, e.Name)
		}
		out = append(out, e)
	}
	return out, nil
}

// UserList is the users hardn.yml lists, unchecked: users' entries, or,
// where it has none, the deprecated username, sshKeys and adminNoPassword
// as one entry (decision 1 (a)); nil where the file names no user. Nothing
// else reads the three old keys.
func (c *Config) UserList() Users {
	switch {
	case c == nil:
		return nil
	case len(c.Users) > 0:
		return slices.Clone(c.Users)
	case c.Username == "":
		return nil
	}
	return Users{{Name: c.Username, AdminNoPassword: c.AdminNoPassword, SshKeys: append([]string(nil), c.SshKeys...)}}
}

// OldUser is the deprecated username, where users has no entry and it is
// read as the one user (UserList); "" otherwise. It is used as it was
// before users (_internal/docs/engineering/engine/design-users-list.md §5): not checked by
// Resolve, and the allowed users take it whatever the host has of it,
// where it is a plain name (PlainUser).
func (c *Config) OldUser() string {
	if c == nil || len(c.Users) > 0 {
		return ""
	}
	return c.Username
}

// UsersAsked are the users hardn.yml asks for, the ones Run All and -c
// create: users' entries, checked (Users.Resolve), the error Resolve's; or
// the deprecated username's entry as written, never an error (OldUser):
// Create refuses a name it does not take, as before users.
func (c *Config) UsersAsked() ([]User, error) {
	if c.OldUser() != "" {
		return c.UserList(), nil
	}
	return c.UserList().Resolve()
}

// readOldUser warns of username, sshKeys and adminNoPassword, deprecated
// for users (_internal/docs/engineering/engine/design-users-list.md, decision 1 (a)), once the
// fields are read from m, hardn.yml's top-level mapping: each one the file
// gives a value that names a user, a key or true gets a Deprecation to
// write users; where the file's users has an entry, that key is used and
// the Deprecation says so. An empty value says nothing.
func (c *Config) readOldUser(m *yaml.Node) {
	for _, k := range []struct {
		key string
		set bool
	}{{usernameKey, c.Username != ""}, {sshKeysKey, len(c.SshKeys) > 0}, {adminNoPasswordKey, c.AdminNoPassword}} {
		if !k.set {
			continue
		}
		at := lookup(m, k.key, true, map[*yaml.Node]bool{})
		if at == nil {
			continue // not the file's
		}
		line := at.Line
		for i := 0; i+1 < len(m.Content); i += 2 {
			if m.Content[i].Value == k.key {
				line = m.Content[i].Line // the key's line: a list's value starts on the next
			}
		}
		c.loaded.deprecations = append(c.loaded.deprecations, Deprecation{Key: k.key, Line: line, Use: UsersKey, List: true, Shadowed: len(c.Users) > 0})
	}
}
