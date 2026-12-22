// Package restore holds the control that puts a backup run's files back
// (docs/backup.md; the screens and words approved by the maintainer on
// 2026-12-21; _internal/docs/engineering/engine/control-restore.md).
//
// A run holds copies of the files a change was about to write
// (pkg/host/backup), and nothing of the commands it ran. So a restore puts
// back files, and makes the service that reads each read it again: each area
// plans its own (sshchange.Restore, users.Restore, kernelsettings.Restore,
// dns.Restore, timesync.Restore, logforward.Restore), with the checks and the
// refusals its own changes have. An area whose changes are more than files,
// the firewall's rules and automatic updates' packages and services, is left
// as it is, and Found says so.
//
// The restore is a change like any other: the engine backs up what it
// replaces, so that the run it leaves can be restored in turn, journals each
// step, and rolls all of it back on the first failure; a plan that could lock
// the user out waits for hardn confirm.
package restore

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	backupctl "github.com/abbott/hardn/pkg/engine/controls/backup"
	"github.com/abbott/hardn/pkg/engine/controls/dns"
	"github.com/abbott/hardn/pkg/engine/controls/kernelsettings"
	"github.com/abbott/hardn/pkg/engine/controls/logforward"
	"github.com/abbott/hardn/pkg/engine/controls/sshchange"
	"github.com/abbott/hardn/pkg/engine/controls/timesync"
	"github.com/abbott/hardn/pkg/engine/controls/updates"
	"github.com/abbott/hardn/pkg/engine/controls/users"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/backup"
	"github.com/abbott/hardn/pkg/host/detect"
)

// ID is the control's ID, stable once released.
const ID = "backup.restore"

// The ids' parts under ID that are this package's own.
const (
	changeYML = ID + "/save"
	prefixSSH = ID + "/ssh"
)

// CodeLater is the finding of a restore that undoes later changes too.
const CodeLater = "BACKUP_UNDOES_LATER"

// The words of the findings and refusals (approved by the maintainer,
// 2026-12-21).
const (
	wordsLater    = "Also undoes %d later changes to these files"
	wordsLaterOne = "Also undoes 1 later change to these files"

	wordsGone     = "This backup isn't there any more"
	wordsDamaged  = "The copy of %s in this backup is damaged, so nothing in it can be restored"
	wordsLink     = "%s was a link to %s and isn't now"
	fixLink       = "put the link back, then try again"
	wordsLinkNow  = "%s is a link to %s now, and wasn't in this backup, so it can't be restored"
	wordsFirewall = "Firewall isn't restored from a backup: its rules aren't in it"
	fixFirewall   = "change them in Firewall"
	wordsUpdates  = "Auto Updates isn't restored from a backup"
	fixUpdates    = "turn it on or off in Auto Updates"
	wordsOld      = "SSH isn't restored from this backup: it holds SSH files from an older version"
	wordsOther    = "%s isn't restored from a backup"
	wordsNoRecord = "hardn.yml isn't restored from this backup: it doesn't say which settings changed"
)

// Errors of the refusals, testable with errors.Is. A damaged copy's is
// backup.ErrCorrupt, and a symlink's that is not as the run has it
// backup.ErrChanged.
var (
	// ErrGone: the run is not under the backup path any more.
	ErrGone = errors.New("the backup run is not there")
	// ErrNotRestored: the run holds only files hardn does not restore.
	ErrNotRestored = errors.New("the backup holds only what is not restored from one")
)

// The refusals' codes, the registry's for the errors they wrap (pkg/output).
const (
	codeGone        = "BACKUP_RUN_GONE"
	codeNotRestored = "BACKUP_NOT_RESTORED"
	codeLink        = "BACKUP_CHANGED"
	codeDamaged     = "BACKUP_CORRUPT"
)

// Found is what Plan found of a run, for the review: Plan fills it.
type Found struct {
	// SSH is sshd's settings before and after, where the restore changes
	// sshd's file; nil otherwise.
	SSH *steps.SSHRestore
	// Left are the areas of the run that stay as they are, and any file of
	// it that belongs to none.
	Left []string
}

// Files puts run Run, under the backup path Dir, back. The configuration the
// engine plans with (engine.Input.Config) must be the caller's own copy of
// hardn.yml as loaded (screenkit's edited): Plan gives it the settings the
// run's change set as the run has them, and saves them from it.
type Files struct {
	Dir, Run string
	// Getenv looks up hardn's environment for the session user
	// (users.Read).
	Getenv func(string) string
	// Found, where set, is filled by Plan.
	Found *Found
}

var _ engine.BackupsSaver = Files{}

// ID returns ID.
func (Files) ID() string { return ID }

// Title is the control's name.
func (Files) Title() string { return "Restore" }

// Applies is true on every host.
func (Files) Applies(detect.Facts) (bool, string) { return true, "" }

// Check is not used: a restore is an action, not a state.
func (Files) Check(context.Context, host.System, detect.Facts) (engine.Status, error) {
	return engine.Status{State: engine.NotApplicable}, nil
}

// SavedBackups is the backup settings the plan saves, which a run of a
// change of them gives back: the restore is backed up under them, as that
// change was.
func (Files) SavedBackups(in engine.Input) backup.Settings { return in.Config.BackupSettings() }

// Plan reads the runs, compares each of the run's files with the one now
// there, and plans each that differs through its area. A run whose files are
// all as they were plans nothing. It refuses, before anything is written, a
// run that is gone or holds only what is not restored, a damaged copy, a
// symlink that is not as the run has it, and what each area refuses.
func (c Files) Plan(ctx context.Context, sys host.System, in engine.Input) ([]engine.Change, error) {
	runs, err := backup.Runs(ctx, sys, c.Dir) // an unread run beside the ones read is not this one's concern
	at := slices.IndexFunc(runs, func(m backup.Manifest) bool { return path.Base(m.Dir) == c.Run })
	if at < 0 {
		return nil, steps.Refuse(codeGone, ErrGone, err, wordsGone, "")
	}
	m := runs[at]
	byArea := map[Area][]steps.Restored{}
	var yml *backup.Difference
	left, now := []string(nil), map[string]backup.Entry{} // the run's files as they are now
	leave := func(name string) {
		if !slices.Contains(left, name) {
			left = append(left, name)
		}
	}
	old := partial(m)
	for _, e := range m.First() {
		switch a := areaOf(e.Path); {
		case Own(e.Path):
		case a == noArea:
			leave(e.Path)
		case slices.Contains(never, a), a == SSH && old:
			leave(string(a))
		case a == HardnYML && e.Path != in.Config.Path():
			leave(e.Path)
		default:
			d, err := backup.Compare(ctx, sys, m, e)
			if err != nil {
				return nil, words(e.Path, err)
			}
			if d.Same() {
				continue
			}
			now[e.Path] = d.Now
			switch {
			case a != HardnYML:
				byArea[a] = append(byArea[a], steps.Restored{Run: m, Diff: d})
			case len(m.Settings(e.Path)) == 0:
				leave(string(a))
			default:
				yml = &d
			}
		}
	}
	var cs []engine.Change
	var keys []string
	if yml != nil {
		if cs, keys, err = planYML(ctx, sys, *yml, m.Settings(yml.Entry.Path), in.Config, slices.Contains(left, string(Updates))); err != nil {
			return nil, err
		}
	}
	more, gone, s, err := c.planAreas(ctx, sys, in, byArea)
	if err != nil {
		return nil, err
	}
	cs = append(cs, more...)
	for _, name := range gone {
		leave(string(areaOf(name)))
	}
	if len(cs) == 0 && len(left) > 0 {
		return nil, notRestored(left, old) // not "as they were": what is left may not be
	}
	if c.Found != nil {
		*c.Found = Found{SSH: s, Left: sorted(left)}
	}
	if len(cs) == 0 {
		return nil, nil
	}
	for _, name := range gone {
		delete(now, name)
	}
	if len(keys) == 0 {
		delete(now, in.Config.Path())
	}
	if n := later(runs[:at], now, in.Config.Path(), keys); n > 0 {
		f := engine.Finding{Code: CodeLater, Detail: wordsLaterOne, Source: m.Dir}
		if n > 1 {
			f.Detail = fmt.Sprintf(wordsLater, n)
		}
		cs[0].Findings = append(cs[0].Findings, f)
	}
	return cs, nil
}

// planAreas is each area's plan of its files, SSH's last, its proofs read on
// the host as the users' files leave it; gone are the files users.Restore
// left.
func (c Files) planAreas(ctx context.Context, sys host.System, in engine.Input, by map[Area][]steps.Restored) (cs []engine.Change, gone []string, s *steps.SSHRestore, err error) {
	add := func(more []engine.Change, perr error) {
		cs, err = append(cs, more...), perr
	}
	after := sys
	for _, a := range []Area{User, Kernel, DNS, NTP, Syslog, SSH} {
		fs := by[a]
		if len(fs) == 0 {
			continue
		}
		switch a {
		case User:
			var more []engine.Change
			more, gone, after, err = users.Restore(ctx, sys, in, fs, c.Getenv)
			add(more, err)
		case Kernel:
			add(kernelsettings.Restore(ctx, sys, in, fs[0]))
		case DNS:
			add(dns.Restore(ctx, sys, in, fs))
		case NTP:
			add(timesync.Restore(ctx, sys, in, fs))
		case Syslog:
			add(logforward.Restore(ctx, sys, in, fs[0]))
		case SSH:
			fs[0].ListedFor = sshchange.Root{}.ID()
			more, found, perr := sshchange.Restore(ctx, sys, after, in, prefixSSH, fs[0], c.Getenv)
			add(more, perr)
			s = &found
		}
		if err != nil {
			return nil, nil, nil, err
		}
	}
	return cs, gone, s, nil
}

// planYML is hardn.yml saved from cfg with settings, the ones the run's change
// set in it (backup.Run.Sets), as d's copy of the file has them, and which of
// them that changes. hardn.yml is every screen's, so the rest of it stays as
// it is now: a setting a later change of another area saved agrees with the
// host, as that area's files make it. Where the run's automatic updates stay
// as they are (updatesLeft), so does their setting.
func planYML(ctx context.Context, sys host.System, d backup.Difference, settings []string, cfg *config.Config, updatesLeft bool) ([]engine.Change, []string, error) {
	name := d.Entry.Path
	then, err := config.Parse(d.Copy)
	if err != nil {
		return nil, nil, steps.Refuse(codeDamaged, backup.ErrCorrupt, err, fmt.Sprintf(wordsDamaged, name), "")
	}
	now, err := config.Parse(d.Current)
	if err != nil {
		return nil, nil, steps.Changed(name, err)
	}
	keys, err := config.Changed(then, now)
	if err != nil {
		return nil, nil, err
	}
	keys = slices.DeleteFunc(keys, func(k string) bool {
		return !slices.Contains(settings, k) || updatesLeft && k == updates.Setting
	})
	if len(keys) == 0 {
		return nil, nil, nil
	}
	if err := cfg.Take(then, keys...); err != nil {
		return nil, nil, err
	}
	if slices.Contains(keys, backupctl.SettingPath) {
		if err := takesBackups(ctx, sys, cfg); err != nil {
			return nil, nil, err
		}
	}
	cs, err := steps.PlanSave(ctx, sys, changeYML, cfg, keys)
	if err != nil {
		return nil, nil, err
	}
	for i := range cs {
		cs[i].Summary, cs[i].Title = "Restore "+name, steps.RestoreTitle(name, false)
	}
	return cs, keys, nil
}

// takesBackups refuses a backup path given back that no backup can go in, the
// restore's own first, in the words a change to it has.
func takesBackups(ctx context.Context, sys host.System, cfg *config.Config) error {
	r := backupctl.Read(ctx, sys, cfg)
	if r.Err == nil {
		return nil
	}
	if rf := backupctl.Refusal(r.Settings.Path, r.Err); rf != nil {
		rf.Fix = "" // it names the item that changes the path: this path is the run's
		return rf
	}
	return r.Err
}

// later is how many of newer, the runs after the one restored, newest first,
// are of a change the restore undoes too: one that left a file of now, the
// restored files as they are now, other than it found it (one rolled back
// did not), and, for hardn.yml (yml), that set one of keys.
func later(newer []backup.Manifest, now map[string]backup.Entry, yml string, keys []string) int {
	n, next := 0, maps.Clone(now) // each file as the run after has it
	for _, m := range newer {
		undone := false
		for _, e := range m.First() {
			after, ok := next[e.Path]
			if !ok {
				continue
			}
			next[e.Path] = e
			if e.Alike(after) || e.Path == yml && !slices.ContainsFunc(m.Settings(yml), func(k string) bool { return slices.Contains(keys, k) }) {
				continue
			}
			undone = true
		}
		if undone {
			n++
		}
	}
	return n
}

// words is backup.Compare's refusal of the file at name in the user's words,
// where it has them.
func words(name string, err error) error {
	var l *backup.LinkError
	switch {
	case errors.Is(err, backup.ErrCorrupt):
		return steps.Refuse(codeDamaged, backup.ErrCorrupt, err, fmt.Sprintf(wordsDamaged, name), "")
	case errors.As(err, &l) && l.Was != "":
		return steps.Refuse(codeLink, backup.ErrChanged, err, fmt.Sprintf(wordsLink, name, l.Was), fixLink)
	case errors.As(err, &l):
		return steps.Refuse(codeLink, backup.ErrChanged, err, fmt.Sprintf(wordsLinkNow, name, l.Now), "")
	}
	return err
}

// notRestored is the refusal of a run that holds nothing restored from one;
// old, SSH files from an older hardn.
func notRestored(left []string, old bool) error {
	why, fix := fmt.Sprintf(wordsOther, strings.Join(left, ", ")), ""
	switch {
	case slices.Contains(left, string(Firewall)):
		why, fix = wordsFirewall, fixFirewall
	case slices.Contains(left, string(Updates)):
		why, fix = wordsUpdates, fixUpdates
	case old:
		why = wordsOld
	case slices.Contains(left, string(HardnYML)):
		why = wordsNoRecord
	}
	return steps.Refuse(codeNotRestored, ErrNotRestored, nil, why, fix)
}

// sorted is left with the areas in the main menu's order, then any file.
func sorted(left []string) []string {
	var out []string
	for _, a := range order {
		if slices.Contains(left, string(a)) {
			out = append(out, string(a))
		}
	}
	for _, name := range left {
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}
