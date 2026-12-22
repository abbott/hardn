package steps

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/backup"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/pve"
	"github.com/abbott/hardn/pkg/host/reload"
	"github.com/abbott/hardn/pkg/host/revert"
	"github.com/abbott/hardn/pkg/host/sshd"
)

// The changes that put a backup run's files back
// (pkg/engine/controls/restore; _internal/docs/engineering/engine/control-restore.md):
// one file as the run has it (RestoreFile), which every area shares, and
// sshd's, which is validated, reloaded and read back as any change of its
// settings is (PlanSSHRestore).

// ErrRestoreListeners: the run's sshd settings listen on another port or
// address than sshd's now (ListenersError). A run holds files alone, not the
// firewall's rules nor SELinux's labels a port needs, so the port is changed
// by the change that plans them (SSH.Port, SSH.Listen).
var ErrRestoreListeners = errors.New("the backup's sshd settings listen on another port or address")

// ListenersError is ErrRestoreListeners with both sides: what sshd listens
// on now, and what it would with the run's file.
type ListenersError struct {
	Now, Then []sshd.Listener
}

func (e *ListenersError) Error() string {
	return fmt.Sprintf("sshd listens on %v, and would on %v: %v", e.Now, e.Then, ErrRestoreListeners)
}

// Unwrap returns ErrRestoreListeners.
func (e *ListenersError) Unwrap() error { return ErrRestoreListeners }

// ErrRestoreOther: the run's 00-hardn.conf differs from the one there now in
// more than the settings hardn writes (OtherSettingsError).
var ErrRestoreOther = errors.New("the backup's sshd settings differ in one hardn doesn't set")

// OtherSettingsError is ErrRestoreOther with the first such setting.
type OtherSettingsError struct {
	Keyword string // as the file writes it; "" for a line of a Match block
}

func (e *OtherSettingsError) Error() string {
	if e.Keyword == "" {
		return ErrRestoreOther.Error() + ": a Match block"
	}
	return ErrRestoreOther.Error() + ": " + e.Keyword
}

// Unwrap returns ErrRestoreOther.
func (e *OtherSettingsError) Unwrap() error { return ErrRestoreOther }

// Restored is one file of a run to put back.
type Restored struct {
	// ID and Control are the change's id and the resource it names; ListedFor
	// the control the files list names for the file.
	ID, Control, ListedFor string
	Stage                  engine.Stage
	// Run is the run, whose directory holds the copy.
	Run backup.Manifest
	// Diff is the file as the run has it and as it is now (backup.Compare).
	Diff backup.Difference
	// Undo is what a rollback runs once the file is back, such as sshd's
	// reload.
	Undo engine.Undo
}

// RestoreTitle is the title of a restore of the file at name: "Restore
// resolv.conf", or, where the run found no file there, "Delete
// 00-hardn.conf". "" where it does not fit (engine.TitleMax): the plan then
// shows the Summary, which has the path.
func RestoreTitle(name string, gone bool) string {
	return engine.FitTitle(restoreVerb(gone)+path.Base(name), "")
}

func restoreVerb(gone bool) string {
	if gone {
		return "Delete "
	}
	return "Restore "
}

// RestoreFile puts one file back as the run has it (backup.Restore: its
// content, mode and owner, or no file), after the engine has backed it up,
// and only while that backup shows it as planned (ErrChanged). A directory
// the file needs that is not there any more is made first, root's, 0755, and
// a rollback removes it.
func RestoreFile(r Restored) engine.Change {
	name, gone := r.Diff.Entry.Path, r.Diff.Entry.File == nil
	c := engine.Change{ID: r.ID, Summary: restoreVerb(gone) + name, Title: RestoreTitle(name, gone), Target: name,
		Diff: engine.FileDiff(name, r.Diff.Before(), r.Diff.After()), Stage: r.Stage, Backups: []string{name},
		Resources: []string{r.Control}, ListedFor: r.ListedFor, Rollback: r.Undo}
	c.Apply = func(ctx context.Context, sys host.System, run engine.Run) (engine.Ran, error) {
		if e, ok := run.Backups[name]; !ok || !r.Diff.Still(e) {
			return engine.Ran{Rollback: &engine.Undo{}}, fmt.Errorf("%s: %w", name, ErrChanged)
		}
		ran := engine.Ran{}
		if dir := path.Dir(name); !gone {
			if _, err := sys.Lstat(ctx, dir); errors.Is(err, fs.ErrNotExist) {
				if err := sys.MkdirAll(ctx, dir, 0o755); err != nil {
					return ran, err
				}
				ran.Rollback = &engine.Undo{Reloads: r.Undo.Reloads, Steps: append(slices.Clone(r.Undo.Steps), revert.Step{Op: revert.OpRemoveDir, Path: dir, Why: r.Control})}
			}
		}
		one := r.Run
		one.Entries = []backup.Entry{r.Diff.Entry}
		did, err := backup.Restore(ctx, sys, one)
		if err != nil {
			return ran, &Failure{Text: "Restoring " + name + " failed", Err: err}
		}
		ran.Detail = path.Base(name) + ": " + did[0].Action.String()
		return ran, nil
	}
	return c
}

// SSHRestore is what PlanSSHRestore found: sshd's settings now, and as the
// run's file leaves them, both sshd -T's.
type SSHRestore struct {
	Before, After sshd.Effective
}

// PlanSSHRestore plans 00-hardn.conf put back as r's run has it, on a host
// PlanSSH would change (the stock Include first, no legacy file). The
// candidate, the file or its absence, is validated in context
// (sshd.Validate over a copy in in.RunDir: an *sshd.ConfigError where sshd
// refuses it), on Proxmox VE checked for the cluster's root login too
// (ErrProxmoxRoot), and compared with sshd -T now. One that listens on
// another port or address is refused (ListenersError), and so is one that
// differs in a line hardn does not write, any of a Match block among them
// (OtherSettingsError): sshd -T does not show what a Match block does, and no
// check here says who such a line would let in. Otherwise its
// changes are PlanSSH's, all of lockout risk: the file, the reload of the
// keywords that differ, and the check that sshd -T then shows each of them as
// the candidate did. Where no keyword differs, as for a comment, the file
// alone, plain: sshd reads the same settings either way.
func PlanSSHRestore(ctx context.Context, sys host.System, in engine.Input, prefix string, r Restored) ([]engine.Change, SSHRestore, error) {
	var out SSHRestore
	st, err := readSSH(ctx, sys, in)
	if err != nil {
		return nil, out, err
	}
	if err := checkInclude(ctx, sys); err != nil {
		return nil, out, err
	}
	if err := st.noArtifacts(); err != nil {
		return nil, out, err
	}
	if err := otherSettings(r.Diff.Current, r.Diff.Copy); err != nil {
		return nil, out, err
	}
	gone := r.Diff.Entry.File == nil
	e := &edit{data: r.Diff.Copy, remove: gone}
	if st.pve {
		if e.groups, err = pve.RootGroups(ctx, sys); err != nil {
			return nil, out, err
		}
	}
	rep, err := sshd.Validate(ctx, sys, sshd.Request{Changes: []sshd.Change{{Path: sshd.HardnDropIn, Data: r.Diff.Copy, Remove: gone}},
		RunDir: in.RunDir, Platform: in.Facts.Platform, Binary: st.binary})
	if err != nil {
		return nil, out, noRunDir(in.Facts.SSH, fmt.Errorf("validation in context: %w", err))
	}
	if err := sshLabels(ctx, sys, in.Facts, rep); err != nil {
		return nil, out, err
	}
	e.cand, _ = sshd.Evaluate(sshd.EffectiveInputs{Effective: rep.Effective})
	out = SSHRestore{Before: st.before, After: e.cand}
	changed := changedKeywords(st.before, e.cand)
	if slices.ContainsFunc(changed, func(k string) bool { return slices.Contains(listenerKeywords, k) }) {
		return nil, out, &ListenersError{Now: st.before.Listeners.SSHD, Then: e.cand.Listeners.SSHD}
	}
	if st.pve {
		if err := st.checkPVECandidate(ctx, sys, e, rep); err != nil {
			return nil, out, err
		}
	}
	r.ID, r.Stage = prefix+"/files", engine.StageFiles
	if len(changed) == 0 {
		file := RestoreFile(r)
		file.Findings = sshdFindings(rep.Findings)
		return claim([]engine.Change{file}), out, nil
	}
	drops, err := st.socketDropIns(ctx, sys)
	if err != nil {
		return nil, out, err
	}
	rp, err := reload.PlanFor(reload.Input{SSH: in.Facts.SSH, DropIns: drops,
		Change: reload.Change{Keywords: changed, Before: st.before.Listeners, After: e.cand.Listeners.SSHD}})
	if err != nil {
		return nil, out, err
	}
	if err := st.listenerChecks(ctx, sys, rp, st.before.Listeners); err != nil {
		return nil, out, err
	}
	undo := sshReload(changed, st.before.Listeners.SSHD, nil)
	r.Undo = engine.Undo{Reloads: []revert.Reload{undo}}
	file := RestoreFile(r)
	file.Risk, file.Findings = engine.RiskLockout, sshdFindings(rep.Findings)
	verify := st.verifyChange(prefix, "sshd -T shows the restored settings", func(ctx context.Context, sys host.System, after sshd.Effective) error {
		var bad []string
		for _, k := range changed {
			if !slices.Equal(after.Keywords[k], e.cand.Keywords[k]) {
				bad = append(bad, fmt.Sprintf("%s %q, want %q", k, after.Keywords[k], e.cand.Keywords[k]))
			}
		}
		if len(bad) > 0 {
			return fmt.Errorf("sshd -T after the reload: %s: %w", strings.Join(bad, "; "), ErrNotInEffect)
		}
		if !st.pve {
			return nil
		}
		return st.checkPVE(ctx, sys, after, e.groups)
	})
	return claim([]engine.Change{file, reloadChange(prefix, undo, rp, nil), verify}), out, nil
}

// hardnKeywords are the settings hardn's changes write to 00-hardn.conf.
var hardnKeywords = []string{"permitrootlogin", "passwordauthentication", "kbdinteractiveauthentication", "allowusers", "port", "listenaddress"}

// otherSettings is the OtherSettingsError of now and then, two contents of
// 00-hardn.conf, whose lines differ beyond hardnKeywords outside a Match
// block; nil where they do not. A comment is no line.
func otherSettings(now, then []byte) error {
	lines := func(data []byte) (ls []sshd.Line, ids []string) {
		for _, l := range sshd.ReadOrder([]byte(sshd.IncludeLine+"\n"), []sshd.File{{Path: sshd.HardnDropIn, Data: data}}) {
			match := ""
			if l.Match != nil {
				match = l.Match.Text
			} else if slices.Contains(hardnKeywords, l.Keyword) {
				continue
			}
			ls, ids = append(ls, l), append(ids, fmt.Sprintf("%q %q %q", match, l.Keyword, l.Args))
		}
		return ls, ids
	}
	a, was := lines(now)
	b, will := lines(then)
	if slices.Equal(was, will) {
		return nil
	}
	// The first line one side alone has; the first of all where their order
	// is what differs.
	ids := slices.Concat(was, will)
	i := max(0, slices.IndexFunc(ids, func(id string) bool { return !slices.Contains(was, id) || !slices.Contains(will, id) }))
	l := slices.Concat(a, b)[i]
	if l.Match != nil {
		return &OtherSettingsError{}
	}
	return &OtherSettingsError{Keyword: firstWord(l.Text)}
}

// listenerKeywords are sshd -T's keywords that say where sshd listens.
var listenerKeywords = []string{"port", "listenaddress", "addressfamily"}

// changedKeywords are the keywords whose values sshd -T prints otherwise for
// a than for b, in order.
func changedKeywords(a, b sshd.Effective) []string {
	var out []string
	for k, v := range a.Keywords {
		if !slices.Equal(v, b.Keywords[k]) {
			out = append(out, k)
		}
	}
	for k := range b.Keywords {
		if _, ok := a.Keywords[k]; !ok {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// RestartRestored restarts a service whose settings files the changes after
// put back (RestartService), by the init system that booted the host: unit
// under systemd, service under OpenRC. A host where neither names it is
// NotRunning's refusal, in words.
func RestartRestored(control, id, words string, f detect.Facts, unit, service string, after []string) (engine.Change, error) {
	argv, ok := ServiceArgv(f, unit, service, "restart")
	if !ok || len(after) == 0 {
		return engine.Change{}, NotRunning(words)
	}
	name := unit
	if f.Init.Kind == detect.OpenRC {
		name = service
	}
	c := RestartService(control, id, "Restart "+words, name, argv, after[0])
	c.After = after
	return c, nil
}

// CodeRestoreStopped is NotRunning's code.
const CodeRestoreStopped = "BACKUP_SERVICE_STOPPED"

// ErrRestoreStopped: the service whose settings a run holds is not running,
// or not the one the host uses, so that nothing would read the files put
// back, nor check them.
var ErrRestoreStopped = errors.New("the service the backup's files are for is not running")

// NotRunning is the refusal of a restore of service's files while it does
// not run (approved by the maintainer, 2026-12-21).
func NotRunning(service string) error {
	return Refuse(CodeRestoreStopped, ErrRestoreStopped, nil, service+" isn't running", "start it, then try again")
}
