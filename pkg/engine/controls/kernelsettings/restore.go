package kernelsettings

import (
	"context"
	"slices"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/host"
	khost "github.com/abbott/hardn/pkg/host/sysctl"
)

// Restore plans f, hardn's kernel settings file as a backup run has it, put
// back (pkg/engine/controls/restore), then each key that the file now there
// or the run's sets, set to what the run's gives it, or, where the run's
// does not name it, to the value it had before hardn: as Apply settings and
// Remove settings set them, one by one and read back, with a rollback that
// sets each to what it reads now. A key that a file read after hardn's sets
// otherwise stays as it is: it would be that file's again at the next boot.
// It refuses where hardn sets no kernel
// settings (usable), and a copy hardn did not write.
func Restore(ctx context.Context, sys host.System, in engine.Input, f steps.Restored) ([]engine.Change, error) {
	r := Read(ctx, sys, in.Facts)
	if err := usable(r); err != nil {
		return nil, err
	}
	var then khost.Own
	if f.Diff.Entry.File != nil {
		o, err := khost.ParseOwn(f.Diff.Copy)
		if err != nil {
			return nil, steps.Refuse(codeNotRead, ErrNotRead, err, "hardn can't read the backup's "+khost.File+": "+hostWords(err), "")
		}
		then = o
	}
	f.ID, f.Control, f.ListedFor, f.Stage = ChangeFile, ID, ID, engine.StageFiles
	cs := []engine.Change{steps.RestoreFile(f)}
	var set1, undo [][]string
	var want []khost.KV
	for _, kv := range restored(r, then) {
		if n, ok := r.After(kv.Key); ok && n != kv.N {
			continue
		}
		if now, ok := r.Current(kv.Key); ok && now != kv.N {
			set1, want = append(set1, set(kv)), append(want, kv)
			undo = append(undo, set(khost.KV{Key: kv.Key, N: now}))
		}
	}
	if len(set1) == 0 {
		return cs, nil
	}
	return append(cs, values(ChangeRestore, "Set the earlier values", r.Tool == khost.Busybox, set1, undo, want, []string{ChangeFile}, "kernel settings: earlier values set")), nil
}

// restored are the values of the keys hardn's file sets, as the one r read has
// them and as then does: then's where it sets the key, a line for every
// interface each one there is now, else the value the key had before hardn,
// as the file now records it (Own.Restore).
func restored(r khost.Reading, then khost.Own) []khost.KV {
	var out []khost.KV
	if r.Own != nil {
		out = r.Own.Restore()
	}
	for _, e := range then.Entries {
		for _, key := range r.KeysOf(e.Key) {
			if i := slices.IndexFunc(out, func(kv khost.KV) bool { return kv.Key == key }); i >= 0 {
				out[i].N = e.N
				continue
			}
			out = append(out, khost.KV{Key: key, N: e.N})
		}
	}
	return out
}
