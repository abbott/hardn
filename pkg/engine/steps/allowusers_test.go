package steps

import (
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/host/sshd"
	"github.com/abbott/hardn/pkg/host/sshd/migrate"
)

// Allowed Users in 00-hardn.conf (_internal/docs/engineering/engine/design-allowed-users.md,
// decision 7 and §6): the line set, taken over and removed, never written
// with no name; and the check after the reload, the list as a set.

func TestSetDirectivesAllowUsers(t *testing.T) {
	allow := func(names ...string) []migrate.Directive {
		return []migrate.Directive{{Keyword: "AllowUsers", Args: names}}
	}
	const head = dropInHeader + setMarker + "\n"
	for _, tc := range []struct {
		name  string
		old   string
		set   []migrate.Directive
		unset []string
		want  string
		err   bool
	}{
		{name: "the first name", old: head + "PermitRootLogin no\n", set: allow("george"), want: head + "AllowUsers george\nPermitRootLogin no\n"},
		{name: "a new file", set: allow("george", "alice"), want: head + "AllowUsers george alice\n"},
		{name: "the line replaced, never added to", old: head + "AllowUsers george\nPermitRootLogin no\n", set: allow("george", "alice"),
			want: head + "AllowUsers george alice\nPermitRootLogin no\n"},
		{name: "a carried line is taken over: one line, under hardn's label",
			old:  "# Managed by hardn.\n# From /etc/ssh/sshd_config.d/hardn.conf:\nallowusers george\nMaxAuthTries 4\nAllowUsers alice\n",
			set:  allow("george", "alice", "bob"),
			want: "# Managed by hardn.\n" + setMarker + "\nAllowUsers george alice bob\n# From /etc/ssh/sshd_config.d/hardn.conf:\nMaxAuthTries 4\n"},
		{name: "the last name removed: the line goes, the rest stays", old: head + "PermitRootLogin no\nAllowUsers george\n", unset: []string{"AllowUsers"},
			want: head + "PermitRootLogin no\n"},
		{name: "removed from under another label, every line of it", old: "# Managed by hardn.\n# From hardn.conf:\nAllowUsers george\nMaxAuthTries 4\nallowusers=alice\n",
			unset: []string{"AllowUsers"}, want: "# Managed by hardn.\n# From hardn.conf:\nMaxAuthTries 4\n"},
		{name: "nothing to remove: the file as it is", old: head + "PermitRootLogin no\n", unset: []string{"AllowUsers"}, want: head + "PermitRootLogin no\n"},
		{name: "no file, nothing to remove: no file", unset: []string{"AllowUsers"}, want: ""},
		{name: "removed while another is set", old: head + "AllowUsers george\n", set: []migrate.Directive{{Keyword: "PermitRootLogin", Args: []string{"no"}}},
			unset: []string{"AllowUsers"}, want: head + "PermitRootLogin no\n"},
		{name: "no name: never written", old: head, set: allow(), err: true},
		{name: "an empty name: never written", old: head, set: allow(""), err: true},
		{name: "set and removed at once", old: head, set: allow("george"), unset: []string{"allowusers"}, err: true},
		{name: "a Match block is not edited", old: "AllowUsers george\nMatch User alice\n  PasswordAuthentication yes\n", unset: []string{"AllowUsers"}, err: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var old []byte
			if tc.old != "" {
				old = []byte(tc.old)
			}
			got, err := setDirectives(old, tc.set, tc.unset...)
			switch {
			case tc.err && !errors.Is(err, fs.ErrInvalid):
				t.Fatalf("got %q, %v; want fs.ErrInvalid", got, err)
			case !tc.err && err != nil:
				t.Fatalf("error %v", err)
			case !tc.err && string(got) != tc.want:
				t.Errorf("got\n%s\nwant\n%s", got, tc.want)
			}
			for _, l := range strings.Split(string(got), "\n") {
				if f := strings.Fields(l); len(f) == 1 && strings.EqualFold(f[0], "AllowUsers") {
					t.Errorf("an AllowUsers line with no name:\n%s", got)
				}
			}
		})
	}
}

// TestWantedAllowUsers: after the reload sshd -T's list must be the list
// asked for, as a set: a name more (another file's line, which sshd adds
// up) or less fails, as does a list not read; and a removed line must
// leave none.
func TestWantedAllowUsers(t *testing.T) {
	shows := func(known bool, names ...string) sshd.Effective {
		return sshd.Effective{AllowUsers: sshd.Set{Values: names, Known: known}}
	}
	allow := func(names ...string) []migrate.Directive {
		return []migrate.Directive{{Keyword: "AllowUsers", Args: names}}
	}
	for _, tc := range []struct {
		name  string
		after sshd.Effective
		set   []migrate.Directive
		unset []string
		ok    bool
	}{
		{"the list", shows(true, "george", "alice"), allow("george", "alice"), nil, true},
		{"in another order", shows(true, "alice", "george"), allow("george", "alice"), nil, true},
		{"a name more: another file's line", shows(true, "george", "alice", "deploy"), allow("george", "alice"), nil, false},
		{"a name less", shows(true, "george"), allow("george", "alice"), nil, false},
		{"no list", shows(true), allow("george"), nil, false},
		{"another case is another name", shows(true, "George"), allow("george"), nil, false},
		{"not read is not a pass", shows(false, "george"), allow("george"), nil, false},
		{"removed: none shown", shows(true), nil, []string{"AllowUsers"}, true},
		{"removed: another file still sets one", shows(true, "deploy"), nil, []string{"AllowUsers"}, false},
		{"removed: not read is not a pass", shows(false), nil, []string{"AllowUsers"}, false},
		{"a removed keyword hardn does not check", shows(true), nil, []string{"MaxAuthTries"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := wanted(tc.after, tc.set, tc.unset, nil)
			if (err == nil) != tc.ok || err != nil && !errors.Is(err, ErrNotInEffect) {
				t.Errorf("wanted: %v, want ok %v", err, tc.ok)
			}
		})
	}
}
