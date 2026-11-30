package sshchange_test

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/sshchange"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/host/sshd"
	"github.com/abbott/hardn/pkg/output"
)

// PermitRootLogin by sshd's values (_internal/docs/engineering/engine/design-root-login-key.md,
// decisions 4 and 5, and §7's two gaps), on the control alone; Run All's
// rows are pkg/engine/runall's.

// rootYes is the Debian 13 VM with root login open, by a site drop-in.
func rootYes(t *testing.T) *vm {
	return debianVM(t).file(sshd.DropInDir+"/50-site.conf", "PermitRootLogin yes\n")
}

// rootBy makes v's session root's own SSH login, by method.
func rootBy(v *vm, method string) *vm {
	v.log = ""
	v.logIn(method, "root", "192.0.2.10")
	return v
}

// writes reports whether p's changes write PermitRootLogin value.
func writes(p *engine.Plan, value string) bool {
	for _, c := range p.Changes {
		if strings.Contains(c.Diff, "+PermitRootLogin "+value+"\n") {
			return true
		}
	}
	return false
}

// TestRootWant: Root takes "no", "prohibit-password" and
// "forced-commands-only"; any other value is refused before the host is
// read, "yes" too: hardn never opens root login to a password.
func TestRootWant(t *testing.T) {
	for _, want := range []string{"no", "prohibit-password", "forced-commands-only"} {
		for _, c := range []engine.Control{sshchange.Root{Want: want, Getenv: sudoGeorge}, sshchange.Disallow{Root: sshchange.Root{Want: want, Getenv: sudoGeorge}}} {
			_, p := planOn(t, rootYes(t), c)
			if p.Err() != nil || !writes(p, want) {
				t.Errorf("%T %s: %v, writes it %v", c, want, p.Err(), writes(p, want))
			}
		}
	}
	for _, want := range []string{"yes", "without-password", "sometimes"} {
		for _, c := range []engine.Control{sshchange.Root{Want: want}, sshchange.Disallow{Root: sshchange.Root{Want: want}}} {
			v := rootYes(t)
			n := len(v.f.Calls())
			cs, err := c.Plan(context.Background(), v.sys(), engine.Input{Facts: v.facts, Session: v.session})
			if !errors.Is(err, fs.ErrInvalid) || cs != nil || len(v.f.Calls()) != n {
				t.Errorf("%T %s: %v, %v, %d calls; want fs.ErrInvalid", c, want, cs, err, len(v.f.Calls())-n)
			}
		}
	}
}

// TestDisallowOnlyTightens is decision 4 (a)'s table on the control:
// Disallow plans "no" from any other value, and each middle value from
// yes alone; Root, the screen's, sets the value asked.
func TestDisallowOnlyTightens(t *testing.T) {
	for _, tt := range []struct {
		want, has string
		planned   bool
	}{
		{"no", "yes", true}, {"no", "prohibit-password", true}, {"no", "forced-commands-only", true}, {"no", "no", false},
		{"prohibit-password", "yes", true}, {"prohibit-password", "no", false}, {"prohibit-password", "forced-commands-only", false},
		{"prohibit-password", "prohibit-password", false},
		{"forced-commands-only", "yes", true}, {"forced-commands-only", "no", false}, {"forced-commands-only", "prohibit-password", false},
		{"forced-commands-only", "forced-commands-only", false},
	} {
		v := debianVM(t).file(sshd.DropInDir+"/50-site.conf", "PermitRootLogin "+tt.has+"\n")
		_, p := planOn(t, v, sshchange.Disallow{Root: sshchange.Root{Want: tt.want, Getenv: sudoGeorge}})
		if p.Err() != nil || writes(p, tt.want) != tt.planned || p.Empty() == tt.planned {
			t.Errorf("%s on a host at %s: %v, %d changes; want planned %v", tt.want, tt.has, p.Err(), len(p.Changes), tt.planned)
		}
	}
}

// TestRootKeyOnlyChecks is §7's first gap: prohibit-password off Proxmox
// VE keeps root's key, so a root session by key is planned and one by
// password refused, in its own code; "no" and "forced-commands-only",
// which close root's shell login, refuse any root session.
func TestRootKeyOnlyChecks(t *testing.T) {
	_, p := planOn(t, rootBy(rootYes(t), "publickey"), sshchange.Root{Want: "prohibit-password"})
	if p.Err() != nil || !writes(p, "prohibit-password") {
		t.Errorf("root by key, prohibit-password: %v", p.Err())
	}
	_, p = planOn(t, rootBy(rootYes(t).shadowOf("root", hashSet), "password"), sshchange.Root{Want: "prohibit-password"})
	if rf := refusalOf(t, p); rf.Code != "SSH_ROOT_PASSWORD_SESSION" || !errors.Is(rf.Err, sshchange.ErrRootPasswordSession) || output.CodeOf(rf) != rf.Code ||
		rf.Why != "You logged in as root with a password. Making root key-only would close the way you came in" {
		t.Errorf("root by password, prohibit-password: %s %q (%v)", rf.Code, rf.Why, rf.Err)
	}
	for _, want := range []string{"no", "forced-commands-only"} {
		_, p = planOn(t, rootBy(rootYes(t), "publickey"), sshchange.Root{Want: want})
		if rf := refusalOf(t, p); rf.Code != "SSH_ROOT_SESSION" || !errors.Is(rf.Err, sshchange.ErrRootSession) {
			t.Errorf("root by key, %s: %s (%v), want SSH_ROOT_SESSION", want, rf.Code, rf.Err)
		}
	}
}

// TestRootKeyOnlyNotByKeyAlone: a root session whose last step was a key
// but that sshd let in by more than the key (AuthenticationMethods
// "password,publickey") refuses root key-only off Proxmox VE: root could
// not log in again, whoever else could.
func TestRootKeyOnlyNotByKeyAlone(t *testing.T) {
	v := rootBy(rootYes(t).shadowOf("root", hashSet), "publickey").
		file(sshd.DropInDir+"/90-root.conf", "Match User root\n  AuthenticationMethods password,publickey\n")
	_, p := planOn(t, v, sshchange.Root{Want: "prohibit-password"})
	if rf := refusalOf(t, p); rf.Code != "SSH_ROOT_PASSWORD_SESSION" || !errors.Is(rf.Err, sshchange.ErrRootPasswordSession) || !strings.HasPrefix(rf.Why, "You logged in as root, and root can't log in by key alone: ") {
		t.Errorf("root by password then key, prohibit-password: %s %q (%v), want SSH_ROOT_PASSWORD_SESSION", rf.Code, rf.Why, rf.Err)
	}
}

// TestRootMatchValueAsked is §7's second gap: a Match block's
// PermitRootLogin refuses where it lets in more than the value asked.
func TestRootMatchValueAsked(t *testing.T) {
	site := func(t *testing.T, match string) *vm {
		return rootYes(t).file(sshd.DropInDir+"/20-site.conf", "Match Address 198.51.100.0/24\n    PermitRootLogin "+match+"\n")
	}
	_, p := planOn(t, site(t, "prohibit-password"), sshchange.Root{Want: "prohibit-password", Getenv: sudoGeorge})
	if p.Err() != nil || !writes(p, "prohibit-password") {
		t.Errorf("prohibit-password, Match the same: %v", p.Err())
	}
	for _, tt := range []struct{ want, match string }{{"no", "prohibit-password"}, {"prohibit-password", "yes"}, {"forced-commands-only", "prohibit-password"}} {
		_, p = planOn(t, site(t, tt.match), sshchange.Root{Want: tt.want, Getenv: sudoGeorge})
		if rf := refusalOf(t, p); rf.Code != "SSH_MATCH_LETS_MORE" || !errors.Is(rf.Err, sshchange.ErrMatchMore) {
			t.Errorf("%s, Match %s: %s (%v), want SSH_MATCH_LETS_MORE", tt.want, tt.match, rf.Code, rf.Err)
		}
	}
	// On Proxmox VE the block is compared with prohibit-password, the
	// value written, whatever Want is. A block's no or
	// forced-commands-only is refused by Proxmox VE's own rule.
	pveSite := func(match string) *vm {
		return pveVM(t).file(sshd.DropInDir+"/20-site.conf", "Match Address 198.51.100.0/24\n    PermitRootLogin "+match+"\n")
	}
	for _, want := range []string{"no", "prohibit-password", "forced-commands-only"} {
		if _, p := planOn(t, pveSite("prohibit-password"), sshchange.Root{Want: want}); p.Err() != nil || !writes(p, "prohibit-password") {
			t.Errorf("Proxmox VE, %s, Match prohibit-password: %v, want prohibit-password planned", want, p.Err())
		}
		_, p := planOn(t, pveSite("yes"), sshchange.Root{Want: want})
		if rf := refusalOf(t, p); rf.Code != "SSH_MATCH_LETS_MORE" || !errors.Is(rf.Err, sshchange.ErrMatchMore) {
			t.Errorf("Proxmox VE, %s, Match yes: %s (%v), want SSH_MATCH_LETS_MORE", want, rf.Code, rf.Err)
		}
		for _, match := range []string{"no", "forced-commands-only"} {
			if _, p := planOn(t, pveSite(match), sshchange.Root{Want: want}); !errors.Is(p.Err(), steps.ErrProxmoxRoot) {
				t.Errorf("Proxmox VE, %s, Match %s: %v, want ErrProxmoxRoot", want, match, p.Err())
			}
		}
	}
}

// TestDisallowMatchNoChange: -d's control (Want "no") on a host with root
// login off and a Match block that lets root in plans nothing and refuses
// nothing, as before Run All's row read the block
// (runall's TestRootLoginMatchNoChange); on Proxmox VE too.
func TestDisallowMatchNoChange(t *testing.T) {
	const block = "PermitRootLogin no\nMatch Address 10.0.0.0/24\n    PermitRootLogin yes\n"
	for name, v := range map[string]*vm{"Debian": debianVM(t), "Proxmox VE": pveVM(t)} {
		_, p := planOn(t, v.file(sshd.DropInDir+"/20-site.conf", block), sshchange.Disallow{Root: sshchange.Root{Want: "no", Getenv: sudoGeorge}})
		if p.Err() != nil || !p.Empty() {
			t.Errorf("%s: %v, %d changes; want nothing to change", name, p.Err(), len(p.Changes))
		}
	}
}
