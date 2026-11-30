package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// AllowedUsers is hardn.yml's sshAllowedUsers: the accounts sshd lets log
// in, hardn's one AllowUsers line in 00-hardn.conf
// (docs/engine/design-allowed-users.md, B1 and R1). The key was retired
// from slice 6 until 2026-11-28, and is used again. None, the default: no
// line, anyone. Not written when unset.
type AllowedUsers []string

// AllowedUsersKey is the key's name in hardn.yml.
const AllowedUsersKey = "sshAllowedUsers"

// ErrAllowedUsers: sshAllowedUsers names an entry that is no plain account
// name, or one twice.
var ErrAllowedUsers = errors.New("hardn.yml's sshAllowedUsers is not valid")

// notPlain are the characters no entry holds: white space and a comma,
// which split a list; sshd's pattern characters, "*", "?", "!" and the "@"
// of USER@HOST; and what 00-hardn.conf's line would need quoted.
const notPlain = " \t\r\n,*?!@\"'#=\\"

// PlainUser reports whether name is a plain account name, as an entry of
// sshAllowedUsers is: not empty, and holding no white space, comma, "*",
// "?", "!", "@", quote, "#", "=", backslash or control character. A dot or
// a capital is fine: an existing account may have one. A pattern
// (deploy*, alice@10.0.0.0/8) is not a plain name: hardn writes none.
func PlainUser(name string) bool {
	return name != "" && !strings.ContainsAny(name, notPlain) &&
		!strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// notList is the one entry of a sshAllowedUsers that is no list in the
// file (UnmarshalYAML): no plain name, so nothing uses it.
const notList = "not a list"

// UnmarshalYAML reads the key so that no value of it stops hardn.yml
// loading: the key was retired, when any value loaded. A list is its
// entries, one that is no scalar read as "", no plain name. Any other
// value, as one name alone or a mapping, is not valid (Resolve: "it is
// not a list"): nothing is guessed from it.
func (a *AllowedUsers) UnmarshalYAML(n *yaml.Node) error {
	for n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	switch {
	case n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null":
		*a = nil
		return nil
	case n.Kind != yaml.SequenceNode:
		*a = AllowedUsers{notList}
		return nil
	}
	out := make(AllowedUsers, 0, len(n.Content))
	for _, e := range n.Content {
		for e.Kind == yaml.AliasNode && e.Alias != nil {
			e = e.Alias
		}
		if e.Kind != yaml.ScalarNode || e.ShortTag() == "!!null" {
			out = append(out, "")
			continue
		}
		out = append(out, e.Value)
	}
	*a = out
	return nil
}

// Resolve checks sshAllowedUsers and returns its names in order; nil, with
// no error, where it names none. An entry that is no plain name
// (PlainUser), a name given twice, or a value that was no list in the
// file, is ErrAllowedUsers, saying which:
// the names go into sshd's AllowUsers line, so nothing is trimmed or
// guessed.
func (a AllowedUsers) Resolve() ([]string, error) {
	if len(a) == 0 {
		return nil, nil
	}
	if len(a) == 1 && a[0] == notList {
		return nil, fmt.Errorf("%w: it is not a list", ErrAllowedUsers)
	}
	var out []string
	for i, name := range a {
		switch {
		case !PlainUser(name):
			return nil, fmt.Errorf("%w: entry %d is not a plain account name", ErrAllowedUsers, i+1)
		case slices.Contains(out, name):
			return nil, fmt.Errorf("%w: entry %d is named twice", ErrAllowedUsers, i+1)
		}
		out = append(out, name)
	}
	return out, nil
}

// AllowedUsersAsked is the list of allowed users Run All sets
// (docs/engine/design-allowed-users.md, B3): sshAllowedUsers' names
// (Resolve), then the user Run All creates, Username (hardn.yml's
// username, or -u's), where it is set, a plain name and not among them.
// Nil where sshAllowedUsers names none: username alone asks for no list.
// The error is Resolve's.
func (c *Config) AllowedUsersAsked() ([]string, error) {
	if c == nil {
		return nil, nil
	}
	return c.allowedWith(c.Username)
}

// AllowedUsersFile is the list hardn.yml itself asks for, as the SSH
// screen's "Use hardn.yml's list" offers it: AllowedUsersAsked with
// username as the file gave it (FileUsername), never -u's.
func (c *Config) AllowedUsersFile() ([]string, error) {
	if c == nil {
		return nil, nil
	}
	return c.allowedWith(c.FileUsername())
}

// allowedWith is sshAllowedUsers' names, then username.
func (c *Config) allowedWith(username string) ([]string, error) {
	names, err := c.SshAllowedUsers.Resolve()
	if err != nil || len(names) == 0 {
		return nil, err
	}
	if u := username; u != "" && PlainUser(u) && !slices.Contains(names, u) {
		names = append(names, u)
	}
	return names, nil
}
