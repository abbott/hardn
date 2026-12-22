package runall_test

import (
	"errors"
	"testing"

	"github.com/abbott/hardn/pkg/engine/controls/firewall"
	"github.com/abbott/hardn/pkg/engine/controls/ssh"
	"github.com/abbott/hardn/pkg/engine/controls/sshchange"
	"github.com/abbott/hardn/pkg/engine/controls/users"
	"github.com/abbott/hardn/pkg/engine/runall"
	"github.com/abbott/hardn/pkg/host/revert"
	"github.com/abbott/hardn/pkg/host/sshd"
)

// nobody is the session of a run nobody is logged in to: a first boot, a
// service, cron.
var nobody = revert.Session{Remote: true, Source: revert.SourceNoLogin}

// TestNoLogin: with nobody logged in, whatever hardn.yml asks, no
// lockout-risk change is planned, since one would refuse the whole run off
// a terminal: the rows someone has to confirm are skipped with
// revert.ErrNoLogin, and the rest is planned. A row that has nothing to
// change is as asked, not skipped, so that a host in its asked state is
// never short of anything.
func TestNoLogin(t *testing.T) {
	const carol = "users:\n  - name: carol\n"
	listed := func(h *sshHost) *sshHost {
		return h.sshFile(sshd.HardnDropIn, "# Managed by hardn\nAllowUsers george\n", 0o644)
	}
	for _, tc := range []struct {
		name string
		host func() *sshHost
		yml  string
		want map[string]runall.Kind
	}{
		{"root login and the firewall already as asked", func() *sshHost {
			return vm(debian13()).sshFile(sshd.HardnDropIn, "# Managed by hardn\nPermitRootLogin no\n", 0o644)
		}, "permitRootLogin: \"no\"\nenableUfwSshPolicy: true\n" + carol,
			map[string]runall.Kind{ssh.Login{}.ID(): runall.AsAsked, firewall.ID: runall.AsAsked}},
		{"root login to turn off", func() *sshHost { return vm(debian13()) }, "permitRootLogin: \"no\"\n" + carol,
			map[string]runall.Kind{ssh.Login{}.ID(): runall.Refused}},
		{"a name added to hardn's list, ssh.service", func() *sshHost { return listed(vm(debian13())) }, "sshAllowedUsers: [george, alice]\n" + carol,
			map[string]runall.Kind{sshchange.UsersID: runall.Refused}},
		{"a name added to hardn's list, ssh.socket", func() *sshHost { return listed(vm(ubuntu2604())) }, "sshAllowedUsers: [george, alice]\n" + carol,
			map[string]runall.Kind{sshchange.UsersID: runall.Refused}},
		{"a user created where hardn's list is in force", func() *sshHost { return listed(vm(ubuntu2604())) }, carol,
			map[string]runall.Kind{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := withYML(t, tc.host(), tc.yml)
			h.sess, h.env = nobody, nil
			r := h.read(t, tc.name)
			tc.want[users.ID] = runall.Planned
			for id, kind := range tc.want {
				rw, ok := r.Row(id)
				if !ok || rw.Kind != kind || (kind == runall.Refused) != errors.Is(rw.Err, revert.ErrNoLogin) {
					t.Errorf("%s: %v (%q, %v), want %v", id, rw.Kind, rw.Refusal, rw.Err, kind)
				}
			}
			// carol, created in every case, is the rest
			if r.Refusal != "" || r.Plan == nil || r.Lockout() {
				t.Errorf("refusal %q, plan %v, lockout risk %t; want a plan with none", r.Refusal, r.Plan != nil, r.Lockout())
			}
		})
	}
}
