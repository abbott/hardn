package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/backup"
	"github.com/abbott/hardn/pkg/host/revert"
)

// The files list (revert.FileList; _internal/docs/engineering/engine/files-ledger.md):
// after an apply's last change, and before Done or MarkApplied, the engine
// lists each file the run's changes created or edited, by the control that
// wrote it, with its SHA-256 now. What the run wrote is read from its backup
// run: each change's entries, the engine's for Change.Backups and the ones a
// unit took itself in Run.Store, the first entry of a path saying what was
// there before the run. hardn's own files, and a change's NotListed, are left
// out.
//
// It is best effort: nothing acts on the list, so no failure of it fails or
// rolls back a change. A list that cannot be read, a file that cannot be read,
// a backup, journal or write that fails: each is logged, and the apply goes on.
// A list written is backed up and journalled first, so every rollback of the
// change puts the old list back, or removes a new one.

// The logs hardn writes, which the files list leaves out: pkg/output's
// LegacyLogPath, with its rotated copies, and AuditPath's directory. They
// are here because pkg/output imports this package; its tests hold them
// equal.
const (
	OwnLegacyLog = "/var/log/hardn.log"
	OwnAuditDir  = "/var/log/hardn"
)

// span is one applied change's entries in the backup run, [from, to).
type span struct {
	control   string
	from, to  int
	notListed []string
}

// touch is one entry a change took of a file, and the file now: sum is its
// SHA-256, "" for no file.
type touch struct {
	control string
	entry   backup.Entry
	sum     string
}

// files updates the files list for the changes applied (spans). It never
// fails the apply: each failure, a panic too, is logged.
func (a *applier) files(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			a.e.logf("change %s: files list not updated: panic: %v", a.p.ID, r)
		}
	}()
	if err := a.updateFiles(ctx); err != nil {
		a.e.logf("change %s: files list not updated: %v", a.p.ID, err)
	}
}

// updateFiles reads the list, works out the new one and, where it differs,
// backs the old one up, journals the backup and writes the new one.
func (a *applier) updateFiles(ctx context.Context) error {
	if len(a.spans) == 0 {
		return nil
	}
	if err := a.window(); err != nil {
		return err
	}
	// The step ends at a lockout-risk plan's cutoff, as a change's Apply
	// does, so a slow disk here cannot run the plan past it.
	ctx, cancel := a.stepContext(ctx)
	defer cancel()
	prev, err := revert.ReadFiles(ctx, a.e.sys, a.ro)
	if err != nil {
		return fmt.Errorf("left as it is: %w", err)
	}
	own := a.e.ownFile(a.p)
	m := a.run.Manifest()
	var touched []touch
	sums := map[string]string{}
	bad := map[string]bool{}
	for _, s := range a.spans {
		if !revert.ValidControl(s.control) {
			a.e.logf("change %s: files list: control %q left out: not a name the list takes", a.p.ID, s.control)
			continue
		}
		for _, e := range m.Entries[s.from:min(s.to, len(m.Entries))] {
			if own(e.Path) || slices.Contains(s.notListed, e.Path) || bad[e.Path] {
				continue
			}
			sum, ok := sums[e.Path]
			if !ok {
				if sum, err = fileSum(ctx, a.e.sys, e.Path); err != nil {
					a.e.logf("change %s: files list: %s left out: %v", a.p.ID, e.Path, err)
					bad[e.Path] = true
					continue
				}
				sums[e.Path] = sum
			}
			touched = append(touched, touch{control: s.control, entry: e, sum: sum})
		}
	}
	next := listFiles(prev, touched, a.e.now(), a.p.ID)
	if reflect.DeepEqual(prev, next) {
		return nil
	}
	name, data, err := revert.EncodeFiles(a.ro, next)
	if err != nil {
		return err
	}
	r, err := a.run.Backup(ctx, name, backup.RollbackRequired)
	if err != nil {
		return err
	}
	a.seqs = append(a.seqs, r.Entry.Seq)
	rctx, rcancel := context.WithTimeout(ctx, a.e.opts.JournalTimeout)
	err = a.record(rctx)
	rcancel()
	if err != nil {
		a.seqs = a.seqs[:len(a.seqs)-1]
		return err
	}
	if err := a.e.sys.WriteFileAtomic(ctx, name, data, 0o600, 0, 0); err != nil {
		return err
	}
	a.e.logf("change %s: files list: %d files", a.p.ID, len(next.Files))
	return nil
}

// fileSum is the SHA-256 of the file at path now, in lower-case hex; for a
// symlink, of the file it points to; "" for no file, or a symlink to
// nothing.
func fileSum(ctx context.Context, sys host.System, path string) (string, error) {
	data, _, err := sys.ReadFileNoFollow(ctx, path)
	if err != nil && errors.Is(err, host.ErrSymlink) && !errors.Is(err, host.ErrSymlinkParent) {
		var resolved string
		if _, resolved, err = sys.ResolveSymlink(ctx, path); err == nil {
			data, _, err = sys.ReadFileNoFollow(ctx, resolved)
		}
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", nil
	case err != nil:
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// listFiles is prev with the run's touches applied, the run being id at
// now: for each path, the first touch's entry says what was there before
// the run, and the sum is the file now. The control that wrote it is the
// last whose touch changed the path: its entry differs from the next
// touch's entry, or, for the last touch, from the file now. A touch that
// only backed the path up is not credited with another's change.
//
//   - Nothing before and a file now: created (a row that said edited says
//     created again).
//   - A file before, another file now: edited, Before the file before,
//     unless the path has a row already, whose How and Before stay; back
//     to the row's Before, it is put back (Removed).
//   - The same file before and now: nothing changes.
//   - No file now: a row that is not Removed is, unless there was no file
//     before the run either; with no row, nothing.
//
// A row written takes the run's control, time and id. The result is
// sorted by path; prev is not changed.
func listFiles(prev revert.FileList, touched []touch, now time.Time, id string) revert.FileList {
	now = now.UTC().Truncate(time.Second)
	rows := map[string]revert.FileRow{}
	for _, r := range prev.Files {
		rows[r.Path] = r
	}
	var order []string
	paths := map[string][]touch{}
	for _, t := range touched {
		if _, ok := paths[t.entry.Path]; !ok {
			order = append(order, t.entry.Path)
		}
		paths[t.entry.Path] = append(paths[t.entry.Path], t)
	}
	for _, p := range order {
		ts := paths[p]
		r, had := rows[p]
		writer := writerOf(ts)
		wrote := func() {
			r.Path, r.Control, r.Time, r.PlanID = p, writer, now, id
		}
		before, sum := ts[0].entry.File, ts[len(ts)-1].sum
		switch {
		case sum == "":
			if !had || r.Removed || before == nil {
				continue
			}
			wrote()
			r.SHA256, r.Removed = "", true
		case before == nil:
			wrote()
			r.How, r.Before, r.SHA256, r.Removed = revert.HowCreated, "", sum, false
		case before.SHA256 == sum:
			continue
		case !had:
			wrote()
			r.How, r.Before, r.SHA256 = revert.HowEdited, before.SHA256, sum
		case r.How == revert.HowEdited && sum == r.Before:
			wrote()
			r.SHA256, r.Removed = "", true
		default:
			wrote()
			r.SHA256, r.Removed = sum, false
		}
		rows[p] = r
	}
	out := revert.FileList{SchemaVersion: revert.FilesVersion, Files: make([]revert.FileRow, 0, len(rows))}
	for _, r := range rows {
		out.Files = append(out.Files, r)
	}
	slices.SortFunc(out.Files, func(a, b revert.FileRow) int { return strings.Compare(a.Path, b.Path) })
	return out
}

// writerOf is the control of the last touch that changed its path: whose
// entry differs from the next touch's, or, for the last, from the file now.
// With none, the last touch's.
func writerOf(ts []touch) string {
	state := func(e backup.Entry) string {
		if e.File == nil {
			return ""
		}
		return e.File.SHA256
	}
	for i := len(ts) - 1; i >= 0; i-- {
		after := ts[i].sum
		if i+1 < len(ts) {
			after = state(ts[i+1].entry)
		}
		if state(ts[i].entry) != after {
			return ts[i].control
		}
	}
	return ts[len(ts)-1].control
}

// ownFile reports whether a path is hardn's own, which the files list leaves
// out, for plan p: hardn.yml, where p's configuration was loaded from, and
// /etc/hardn; the journal's directory, /var/lib/hardn, the files list and
// the controls' records among it; the run directory, /run/hardn; the
// backups, under p's backupPath and Options'; hardn's logs; the boot unit
// and its enable link.
func (e *Engine) ownFile(p *Plan) func(string) bool {
	dirs := []string{"/etc/hardn", e.journalDir(), e.runRoot(), e.opts.Backups.Path, p.Backups.Path, OwnAuditDir}
	if p.cfg != nil && p.cfg.Path() != "" {
		dirs = append(dirs, p.cfg.Path())
	}
	boot := map[string]bool{}
	for _, d := range []string{revert.SystemdUnitDir, revert.SystemdWants} {
		boot[filepath.Join(d, revert.BootUnitName+".service")] = true
	}
	for _, d := range []string{revert.OpenRCInitDir, revert.OpenRCDefault} {
		boot[filepath.Join(d, revert.BootUnitName)] = true
	}
	return func(path string) bool {
		if boot[path] || strings.HasPrefix(path, OwnLegacyLog) {
			return true
		}
		return slices.ContainsFunc(dirs, func(d string) bool {
			return d != "" && (path == d || strings.HasPrefix(path, strings.TrimSuffix(d, "/")+"/"))
		})
	}
}
