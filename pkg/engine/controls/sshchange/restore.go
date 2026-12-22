package sshchange

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/sshd"
)

// A backup run's 00-hardn.conf put back (pkg/engine/controls/restore): the
// run's file goes through what a change of each setting it alters goes
// through, so that a restore closes no way in that the SSH screen would
// refuse to close.

// The words of the refusals that are the restore's own (approved by the
// maintainer, 2026-12-21); every other is the setting's.
const (
	wordsRestorePort   = "This backup has SSH on %s, and it's on %s now. Change the port in SSH first, then try again."
	wordsRestoreListen = "This backup has SSH listening on %s, and it listens on %s now. Change it in SSH first, then try again."
	wordsRestoreOther  = "This backup also changes %s in 00-hardn.conf. Change it there by hand first, then try again."
	wordsRestoreMatch  = "a Match block"
	wordsRestoreBad    = "sshd refuses this copy of 00-hardn.conf: %s."
)

const (
	codeRestoreListeners = "BACKUP_SSH_LISTENS_ELSEWHERE"
	codeRestoreOther     = "BACKUP_SSH_OTHER_SETTINGS"
	codeRestoreRejected  = "SSHD_CONFIG_INVALID" // sshd.ErrConfig's
)

// Restore plans f, the run's 00-hardn.conf, put back under prefix
// (steps.PlanSSHRestore), and returns sshd's settings before and after for
// the review. It refuses, before anything is written: what any SSH change is
// refused for (common); a copy sshd refuses; one that listens on another
// port or address; one that differs in a setting hardn does not write, or in
// a Match block, which none of the proofs here weighs; then, for each setting
// the copy tightens, what that setting's own change refuses: the allowed users (usersProof, for a list
// that leaves out a name let in now), root's login (rootRefusal) and
// passwords off (passwordRefusal), each proof run on the allowed users and
// the passwords as the copy leaves them; and passwords on where openssh
// lacks CVE-2026-123158's fix (passwordsUnfixed). The proofs read after, the
// host as the rest of the restore leaves it (users.Restore), so that a key or
// a grant it takes away lets nobody in. getenv is Root.Getenv.
func Restore(ctx context.Context, sys, after host.System, in engine.Input, prefix string, f steps.Restored, getenv func(string) string) ([]engine.Change, steps.SSHRestore, error) {
	r, err := Read(ctx, after, in.Facts, in.Session, getenv)
	if err != nil {
		return nil, steps.SSHRestore{}, err
	}
	if err := r.common(false); err != nil {
		return nil, steps.SSHRestore{}, err
	}
	cs, s, err := steps.PlanSSHRestore(ctx, sys, in, prefix, f)
	if err != nil {
		return nil, s, restoreWords(err)
	}
	if err := r.restoreRefusal(ctx, after, s.After); err != nil {
		return nil, s, err
	}
	return cs, s, nil
}

// restoreRefusal is why sshd's settings may not become then's, a copy sshd
// accepts that listens where sshd listens now.
func (r Reading) restoreRefusal(ctx context.Context, sys host.System, then sshd.Effective) error {
	after := r
	after.Effective = then
	was, list := r.Effective.AllowUsers.Values, then.AllowUsers.Values
	proof := r
	if !sameNames(was, list) {
		proof = r.withAllow(list)
		out := slices.ContainsFunc(was, func(n string) bool { return !slices.Contains(list, n) })
		if len(list) > 0 && (len(was) == 0 || out) {
			if err := r.usersProof(ctx, sys, Users{Action: UsersSet}, list); err != nil {
				return err
			}
		}
	}
	if want := after.RootValue(); want != r.RootValue() && want != "yes" {
		p := proof
		p.Effective.PasswordAuthentication, p.Effective.KbdInteractiveAuthentication = then.PasswordAuthentication, then.KbdInteractiveAuthentication
		if err := p.rootRefusal(ctx, sys, want); err != nil {
			return err
		}
	}
	switch on := after.PasswordsOn(); {
	case r.PasswordsOn() && !on:
		return proof.passwordRefusal(ctx, sys)
	case on && !r.PasswordsOn():
		return passwordsUnfixed(ctx, sys, r.Facts)
	}
	return nil
}

// restoreWords is the planner's refusal of a run's file in the restore's
// words, where it has them.
func restoreWords(err error) error {
	var l *steps.ListenersError
	var o *steps.OtherSettingsError
	var c *sshd.ConfigError
	switch {
	case errors.As(err, &o):
		what := o.Keyword
		if what == "" {
			what = wordsRestoreMatch
		}
		return refuse(codeRestoreOther, err, nil, fmt.Sprintf(wordsRestoreOther, what))
	case errors.As(err, &l):
		if now, then := portsOf(l.Now), portsOf(l.Then); now != then {
			return refuse(codeRestoreListeners, err, nil, fmt.Sprintf(wordsRestorePort, portWord(then), now))
		}
		return refuse(codeRestoreListeners, err, nil, fmt.Sprintf(wordsRestoreListen, listens(l.Then), listens(l.Now)))
	case errors.As(err, &c):
		why := "sshd -t failed"
		if len(c.Problems) > 0 {
			why = fmt.Sprintf("line %d: %s", c.Problems[0].Line, strings.TrimSuffix(c.Problems[0].Message, "."))
			if f := path.Base(c.Problems[0].File); f != path.Base(sshd.HardnDropIn) {
				why = f + " " + why
			}
		}
		return refuseWhole(codeRestoreRejected, err, fmt.Sprintf(wordsRestoreBad, why))
	}
	return err
}

// listens is where ls listen as the refusal says it: ListenWords of their
// addresses.
func listens(ls []sshd.Listener) string {
	return ListenWords(Reading{Effective: sshd.Effective{Listeners: sshd.Listeners{SSHD: ls}}}.ListenNow())
}

// portWord is "port 22", "ports 22 and 2020".
func portWord(ports string) string {
	if strings.Contains(ports, " ") {
		return "ports " + ports
	}
	return "port " + ports
}

// portsOf are ls's ports as the refusal says them: "22", "22 and 2020".
func portsOf(ls []sshd.Listener) string {
	var ps []string
	for _, p := range (sshd.Listeners{All: ls}).Ports() {
		ps = append(ps, strconv.Itoa(int(p)))
	}
	return strings.Join(ps, " and ")
}
