package screen

import (
	"strings"
	"testing"

	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"

	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/term"
)

// TestSSHUsers: the Allowed Users screen's items and words
// (_internal/docs/engineering/engine/design-allowed-users.md §3 and decision 10): what Remove a
// user names, hardn.yml's list only where given, nothing offered under a
// note; each change's question and review row; item 7's description.
func TestSSHUsers(t *testing.T) {
	c := component.NewCtx(term.Fixed(80, colorprofile.NoTTY, false, true))
	draw := func(s SSHUsers) string { return ansi.Strip(s.SubMenu().Render(c)) }
	rows := []component.KeyValue{{Key: "george", Value: SSHUsersYou}, {Key: "alice", Value: SSHUsersAdmin}}
	for _, tt := range []struct {
		name string
		s    SSHUsers
		has  []string
		not  []string
	}{
		{"no list", SSHUsers{Rows: []component.KeyValue{{Key: SSHUsersAnyone}}}, []string{"-  Anyone\n", "1) Add a user           Let one more account log in"},
			[]string{"Remove a user", "hardn.yml"}},
		{"two names", SSHUsers{Rows: rows, Remove: []string{"george", "alice"}}, []string{"-  george               You", "-  alice                Admin", "2) Remove a user        george or alice"}, []string{"3)"}},
		{"three names", SSHUsers{Rows: rows, Remove: []string{"george", "alice", "bob"}}, []string{"2) Remove a user        george, alice or bob"}, nil},
		{"more names are counted", SSHUsers{Rows: rows, Remove: []string{"a", "b", "c", "d"}}, []string{"2) Remove a user        4 users"}, nil},
		{"hardn.yml's list", SSHUsers{Rows: rows, Remove: []string{"george"}, File: []string{"george", "alice"}},
			[]string{"2) Remove a user        george\n", "3) Use hardn.yml's list george, alice"}, nil},
		{"a note: nothing offered", SSHUsers{Rows: rows, Note: "AllowGroups is set in 10-site.conf.", Remove: []string{"george"}, File: []string{"george"}},
			[]string{"# Note\n# AllowGroups is set in 10-site.conf.", "0) Return"}, []string{"Add a user", "Remove a user", "hardn.yml"}},
	} {
		out := draw(tt.s)
		for _, w := range tt.has {
			if !strings.Contains(out, w) {
				t.Errorf("%s: no %q in:\n%s", tt.name, w, out)
			}
		}
		for _, w := range tt.not {
			if strings.Contains(out, w) {
				t.Errorf("%s: %q in:\n%s", tt.name, w, out)
			}
		}
	}
	for _, tt := range []struct {
		kind     SSHUsersKind
		name     string
		value    string
		shut     []string
		question string
	}{
		{SSHUsersStart, "george", "george alone", nil, "Allow george alone?"},
		{SSHUsersStart, "george", "george alone", []string{"alice"}, "Allow george alone? alice can't log in."},
		{SSHUsersStart, "george", "george alone", []string{"alice", "deploy"}, "Allow george alone? alice and 1 more account can't log in."},
		{SSHUsersStart, "george", "george alone", []string{"alice", "deploy", "backup"}, "Allow george alone? alice and 2 more accounts can't log in."},
		{SSHUsersMore, "bob", "george, bob", []string{"alice"}, "Let bob log in over SSH?"},
		{SSHUsersLess, "alice", "george alone", []string{"alice"}, "Stop alice logging in over SSH?"},
		{SSHUsersNone, "george", SSHUsersAnyone, nil, "Let every account log in over SSH?"},
		{SSHUsersFromFile, "", "george, alice", []string{"deploy"}, "Allow george, alice? deploy can't log in."},
	} {
		ch := SSHUsersChange(tt.kind, tt.name, tt.value, tt.shut)
		if ch.Question != tt.question || len(ch.Review.Items) != 1 || ch.Review.Items[0] != (component.KeyValue{Key: SSHUsersKey, Value: tt.value}) || ch.Review.Title != sshSection {
			t.Errorf("kind %d: question %q, review %+v; want %q, %s %s", tt.kind, ch.Question, ch.Review, tt.question, SSHUsersKey, tt.value)
		}
	}
	for _, tt := range []struct {
		value string
		name  bool
		want  string
	}{{"Anyone", false, "Now anyone"}, {"Group ssh-users", false, "Now group ssh-users"}, {"Anyone but bob", false, "Now anyone but bob"},
		{"george, alice", true, "Now george, alice"}, {"George", true, "Now George"}} {
		if got := SSHUsersNow(tt.value, tt.name); got != tt.want {
			t.Errorf("SSHUsersNow(%q) = %q, want %q", tt.value, got, tt.want)
		}
	}
	// Item 7 is offered only with a description, after SSH keys.
	if out := ansi.Strip((SSH{Users: "Now anyone", Keys: "3 keys"}).SubMenu().Render(c)); !strings.Contains(out, "6) SSH keys             3 keys\n   7) Allowed users        Now anyone\n") {
		t.Errorf("item 7:\n%s", out)
	}
	if out := ansi.Strip((SSH{Users: "Now anyone", Listen: SSHListenNow(SSHListenAll)}).SubMenu().Render(c)); !strings.Contains(out, "7) Allowed users        Now anyone\n   8) Listen address       Now all\n") {
		t.Errorf("the SSH screen's item 8:\n%s", out)
	}
	if out := ansi.Strip((SSH{}).SubMenu().Render(c)); strings.Contains(out, "Listen address") {
		t.Errorf("no description, and the Listen address item is shown:\n%s", out)
	}
	if out := ansi.Strip((SSH{}).SubMenu().Render(c)); strings.Contains(out, "Allowed users") {
		t.Errorf("item 7 with no description:\n%s", out)
	}
}
