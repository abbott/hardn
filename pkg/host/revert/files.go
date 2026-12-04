package revert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"time"

	"github.com/abbott/hardn/pkg/host"
)

// The files list (_internal/docs/engineering/engine/files-ledger.md): every
// file hardn created or edited on the host, by path, with the control that
// last wrote it and the file's SHA-256 then. It is
// <Options.Dir>/files.json, root's, 0600, under the journal's trust checks.
// revert never writes it: the engine does, once per apply, after the last
// change and before Done or MarkApplied, with the file backed up and
// journalled first, so that a rollback puts the old list back or removes it.
// Nothing acts on it: it is what Configuration's Changed Files shows.

// FilesName is the files list's name in the state directory.
const FilesName = "files.json"

// FilesVersion is the files list's format version; another is refused.
const FilesVersion = 1

// ErrFiles is a files list that cannot be read: not JSON, a field this
// version does not know, another schemaVersion, or a value out of form.
var ErrFiles = errors.New("files list not valid")

// How a row's file came to be hardn's.
const (
	HowCreated = "created" // nothing was there before hardn wrote it
	HowEdited  = "edited"  // a file was there, and hardn changed it
)

// FileList is the files list: one row per path, sorted by path.
type FileList struct {
	SchemaVersion int       `json:"schemaVersion"`
	Files         []FileRow `json:"files"`
}

// FileRow is one file hardn created or edited.
type FileRow struct {
	Path    string `json:"path"`
	Control string `json:"control"` // the control that last wrote it
	How     string `json:"how"`     // HowCreated or HowEdited
	// Time is when the control last wrote it, in UTC, to the second.
	Time time.Time `json:"time"`
	// SHA256 is the file's content then, in lower-case hex; "" once
	// Removed.
	SHA256 string `json:"sha256"`
	// Before is an edited file's SHA-256 before hardn first edited it; ""
	// for a created file.
	Before string `json:"sha256Before,omitempty"`
	// PlanID is the apply that last wrote it: its journal's and its backup
	// run's id.
	PlanID string `json:"planId"`
	// Removed: a created file hardn removed since, or an edited one it put
	// back as it was. The row stays, so that a later write keeps Before.
	Removed bool `json:"removed,omitempty"`
}

// FilesPath is the files list under opts' state directory.
func FilesPath(opts Options) string { return filepath.Join(opts.dir(), FilesName) }

// Check refuses a list EncodeFiles would not write or ReadFiles would not
// return (ErrFiles): another schemaVersion; rows not sorted by path, or a
// path twice; a path not clean and absolute; a control that is not a
// control id; another how; no time; a hash not SHA-256's form; a file not
// removed with no hash, or a removed one with one; an edited file with no
// hash before, or a created one with one; a plan id that is not a change id.
func (l FileList) Check() error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("revert: files list: %s: %w", fmt.Sprintf(format, a...), ErrFiles)
	}
	if l.SchemaVersion != FilesVersion {
		return bad("schemaVersion %d", l.SchemaVersion)
	}
	for i, f := range l.Files {
		switch {
		case !clean(f.Path):
			return bad("row %d: path %q", i+1, f.Path)
		case i > 0 && l.Files[i-1].Path >= f.Path:
			return bad("row %d: %s not after %s", i+1, f.Path, l.Files[i-1].Path)
		case !validControl(f.Control):
			return bad("%s: control %q", f.Path, f.Control)
		case f.How != HowCreated && f.How != HowEdited:
			return bad("%s: how %q", f.Path, f.How)
		case f.Time.IsZero():
			return bad("%s: no time", f.Path)
		case !sha256Hex(f.SHA256) || !sha256Hex(f.Before):
			return bad("%s: a hash", f.Path)
		case f.Removed != (f.SHA256 == ""):
			return bad("%s: removed %v with hash %q", f.Path, f.Removed, f.SHA256)
		case (f.How == HowEdited) != (f.Before != ""):
			return bad("%s: %s with hash before %q", f.Path, f.How, f.Before)
		case !ValidID(f.PlanID):
			return bad("%s: plan id %q", f.Path, f.PlanID)
		}
	}
	return nil
}

// EncodeFiles returns the files list's path and l's bytes, checked (Check)
// and indented as the journal is.
func EncodeFiles(opts Options, l FileList) (string, []byte, error) {
	if err := l.Check(); err != nil {
		return "", nil, err
	}
	data, err := encode(l)
	if err != nil {
		return "", nil, fmt.Errorf("revert: files list: %w", err)
	}
	return FilesPath(opts), data, nil
}

// ReadFiles reads the files list: an empty one when there is none (no file,
// or no directory). The directory and every one above it must be root's
// alone, and the file root's and writable by root alone, read without
// following a link (ErrUnsafe); it is decoded strictly, an unknown field,
// data after the document or another schemaVersion refusing (ErrFiles).
func ReadFiles(ctx context.Context, sys host.System, opts Options) (FileList, error) {
	empty := FileList{SchemaVersion: FilesVersion, Files: []FileRow{}}
	name := FilesPath(opts)
	if err := stateDir(ctx, sys, filepath.Dir(name), false); errors.Is(err, fs.ErrNotExist) {
		return empty, nil
	} else if err != nil {
		return FileList{}, err
	}
	data, err := readState(ctx, sys, name)
	if err != nil {
		return FileList{}, err
	}
	if data == nil {
		return empty, nil
	}
	l, err := decodeFiles(data)
	if err != nil {
		return FileList{}, fmt.Errorf("%s: %w", name, err)
	}
	return l, nil
}

func decodeFiles(data []byte) (FileList, error) {
	var l FileList
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&l); err != nil {
		return FileList{}, fmt.Errorf("revert: files list: %w: %w", ErrFiles, err)
	}
	if dec.More() {
		return FileList{}, fmt.Errorf("revert: files list: data after the document: %w", ErrFiles)
	}
	if l.Files == nil {
		l.Files = []FileRow{}
	}
	return l, l.Check()
}

// ValidControl reports whether id is a control name a files list row takes:
// the rule of the controls' records.
func ValidControl(id string) bool { return validControl(id) }
