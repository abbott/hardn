package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"

	"github.com/abbott/hardn/pkg/host"
)

// LinkError is a path that is a symlink in the run and is not one now, or
// links elsewhere, or the reverse: ErrChanged, which Restore refuses too. It
// names both sides, so that a caller can say it in its own words.
type LinkError struct {
	Path string
	Was  string // the symlink's target in the run; "" for no symlink
	Now  string // its target now; "" for no symlink
}

func (e *LinkError) Error() string {
	words := func(target string) string {
		if target == "" {
			return "no symlink"
		}
		return "a symlink to " + target
	}
	return fmt.Sprintf("backup: %s: %s in the run, %s now: %s", e.Path, words(e.Was), words(e.Now), ErrChanged)
}

// Unwrap returns ErrChanged.
func (e *LinkError) Unwrap() error { return ErrChanged }

// CopyError is a copy of Path that cannot be restored: it is not there, or
// is not what the manifest says (ErrCorrupt).
type CopyError struct {
	Path string
	Err  error
}

func (e *CopyError) Error() string { return fmt.Sprintf("backup: the copy of %s: %v", e.Path, e.Err) }

// Unwrap returns ErrCorrupt, and the read's error if any.
func (e *CopyError) Unwrap() error { return e.Err }

// Difference is one path of a run: as the run has it, and as it is now.
type Difference struct {
	// Entry is the run's.
	Entry Entry
	// Now is the path now, as Backup would record it; its Seq is 0.
	Now Entry
	// Copy is the run's content, Current the path's now; nil for no file.
	Copy, Current []byte
}

// Same reports whether the path holds what the run has: the same content,
// or no file on either side. A mode or an owner that differs alone is not a
// difference: hardn keeps a file's own when it writes one.
func (d Difference) Same() bool {
	return (d.Entry.File == nil) == (d.Now.File == nil) && string(d.Copy) == string(d.Current)
}

// Before and After are the path now and as the run has it, for a diff; nil
// for no file.
func (d Difference) Before() *string { return text(d.Now, d.Current) }

// After is Before's other side.
func (d Difference) After() *string { return text(d.Entry, d.Copy) }

func text(e Entry, data []byte) *string {
	if e.File == nil {
		return nil
	}
	s := string(data)
	return &s
}

// Still reports whether e, a backup of the path taken since, shows it as d
// read it: the same kind, link and content.
func (d Difference) Still(e Entry) bool { return e.Alike(d.Now) }

// Alike reports whether e and o record the same kind, link and content.
func (e Entry) Alike(o Entry) bool {
	if e.Kind != o.Kind || e.SymlinkResolved != o.SymlinkResolved || (e.File == nil) != (o.File == nil) {
		return false
	}
	return e.File == nil || e.File.SHA256 == o.File.SHA256
}

// Settings are the settings the run's change set in the file at path
// (Run.Sets), each once; none where it recorded none.
func (m Manifest) Settings(path string) []string {
	var out []string
	for _, e := range m.Entries {
		if e.Path == path {
			out = append(out, e.Settings...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// First is the run's first entry of each path, in the order taken: what
// Restore leaves a path backed up twice as.
func (m Manifest) First() []Entry {
	var out []Entry
	seen := map[string]bool{}
	for _, e := range m.Entries {
		if !seen[e.Path] {
			seen[e.Path] = true
			out = append(out, e)
		}
	}
	return out
}

// Compare reads the run's copy of e and e's path as it is now, changing
// nothing, for a caller that shows a restore before it asks for one. It
// refuses what Restore would: a copy that is not there or not what the
// manifest says (CopyError, ErrCorrupt), and a path whose symlink is not the
// run's (LinkError, ErrChanged); a path Backup would refuse is refused as
// Backup refuses it.
func Compare(ctx context.Context, sys host.System, m Manifest, e Entry) (Difference, error) {
	d := Difference{Entry: e}
	if err := e.check(); err != nil {
		return d, fmt.Errorf("backup: %w", err)
	}
	if e.File != nil {
		data, _, err := sys.ReadFileNoFollow(ctx, filepath.Join(m.Dir, e.File.Backup))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return d, &CopyError{Path: e.Path, Err: fmt.Errorf("%w: %w", ErrCorrupt, err)}
		case err != nil:
			return d, fmt.Errorf("backup: %w", err)
		}
		if s := sha256.Sum256(data); hex.EncodeToString(s[:]) != e.File.SHA256 || int64(len(data)) != e.File.Size {
			return d, &CopyError{Path: e.Path, Err: ErrCorrupt}
		}
		d.Copy = data
	}
	now, data, err := inspect(ctx, sys, e.Path)
	if err != nil {
		return d, fmt.Errorf("backup: %w", err)
	}
	d.Now, d.Current = now, data
	if e.SymlinkTarget != now.SymlinkTarget || e.SymlinkResolved != now.SymlinkResolved {
		return d, &LinkError{Path: e.Path, Was: e.SymlinkTarget, Now: now.SymlinkTarget}
	}
	return d, nil
}
