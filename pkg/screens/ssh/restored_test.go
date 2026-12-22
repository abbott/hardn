package ssh_test

import (
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/host/sshd"
	sshscreen "github.com/abbott/hardn/pkg/screens/ssh"
)

// TestRestored: the settings that differ alone, in the SSH screen's words, as
// after leaves them.
func TestRestored(t *testing.T) {
	eff := func(root, pass string, users ...string) sshd.Effective {
		return sshd.Effective{PermitRootLogin: sshd.Setting{Value: root, Known: true}, PasswordAuthentication: sshd.Setting{Value: pass, Known: true},
			AllowUsers: sshd.Set{Values: users, Known: true}}
	}
	for _, tt := range []struct {
		before, after sshd.Effective
		want          string
	}{
		{eff("no", "no"), eff("no", "no"), ""},
		{eff("no", "no"), eff("without-password", "no"), "Root SSH Login=Key only"},
		{eff("without-password", "no"), eff("prohibit-password", "no"), ""},
		{eff("no", "no"), eff("yes", "yes"), "Root SSH Login=Allowed|Password Login=On"},
		{eff("yes", "yes"), eff("forced-commands-only", "no"), "Root SSH Login=Commands only|Password Login=Off"},
		{eff("yes", "no", "george"), eff("no", "no"), "Root SSH Login=Disallowed|Allowed Users=Anyone"},
		{eff("no", "no"), eff("no", "no", "george", "alice"), "Allowed Users=george, alice"},
	} {
		var got []string
		for _, r := range sshscreen.Restored(tt.before, tt.after) {
			got = append(got, r.Key+"="+r.Value)
		}
		if strings.Join(got, "|") != tt.want {
			t.Errorf("%q, want %q", got, tt.want)
		}
	}
}
