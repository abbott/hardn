package drift

import (
	"testing"

	"github.com/abbott/hardn/pkg/host/sshd"
)

// TestAllowUsersFact: the baseline's "SSH allowed users" is sshd -T's
// AllowUsers, sorted, "" with no list, whatever its order in hardn's line:
// unchanged by Allowed Users set from the menu
// (_internal/docs/engineering/engine/design-allowed-users.md, decision 9), whose change shows as
// drift until hardn check --accept.
func TestAllowUsersFact(t *testing.T) {
	fact := func(known bool, names ...string) Fact {
		fs := readSSH(sshd.Effective{AllowUsers: sshd.Set{Values: names, Known: known}}, nil)
		return fs[len(fs)-1]
	}
	if f := fact(true, "george", "alice"); f.ID != AllowUsers || !f.Known || f.Value != "alice, george" {
		t.Errorf("a list: %+v", f)
	}
	if f := fact(true); !f.Known || f.Value != "" {
		t.Errorf("no list: %+v", f)
	}
	if f := fact(false, "george"); f.Known {
		t.Errorf("not read: %+v", f)
	}
	a, b := fact(true, "george", "alice"), fact(true, "alice", "george")
	if a.Value != b.Value {
		t.Errorf("the order of the line changes the fact: %q, %q", a.Value, b.Value)
	}
}
