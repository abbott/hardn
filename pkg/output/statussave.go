package output

// hardn status --save (_internal/docs/engineering/engine/design-status.md
// §3.3, unit 3): the status document kept on the host in one fixed file,
// for a program that reads it over SSH as a member of one group, with no
// root at read time. hardn starts no timer: the operator schedules it.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/abbott/hardn/pkg/host"
)

// StatusPath is the file hardn status --save writes. Not under
// /var/lib/hardn, which is root's alone and holds the journal: a directory
// of its own, which one group may read.
const StatusPath = "/var/lib/hardn-status/status.json"

// The saved status's modes: root's, and its group's to read (hardn.yml's
// statusGroup; root's group where it names none), never others'. The file
// lists what the host lacks.
const (
	StatusDirMode  = 0o750
	StatusFileMode = 0o640
)

// ErrStatusDir: the saved status's directory, or one above it, is not a
// directory root alone can change, so nothing is written to it.
var ErrStatusDir = errors.New("the status file's directory is not root's alone")

// SaveStatus writes d to path (StatusPath in production) through sys, as
// WriteJSON prints it, owned by root and group gid. Every directory above
// path's must be a directory, not a symlink, root's and writable by
// neither its group nor others, as the journal's (revert's stateDir); so
// must path's own, which is made when missing. That one is then set
// StatusDirMode, root and gid, its mode first, so that it is never open
// to others while its group changes; the file is written by rename
// (sys.WriteFileAtomic: a temporary file of root's alone, given gid and
// StatusFileMode before it is renamed), so a reader sees the old document
// or the new, never a mix, and never others. A symlink or anything that
// is not a regular file at path is refused, never replaced. On an error
// the old file is as it was.
func SaveStatus(ctx context.Context, sys host.System, path string, d Document, gid int) error {
	data, err := marshal(d, "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	for p := filepath.Dir(dir); ; p = filepath.Dir(p) {
		if err := rootsAlone(ctx, sys, p); err != nil {
			return err
		}
		if p == "/" {
			break
		}
	}
	if _, err := sys.Lstat(ctx, dir); errors.Is(err, fs.ErrNotExist) {
		if err := sys.MkdirAll(ctx, dir, StatusDirMode); err != nil {
			return fmt.Errorf("output: status file: %w", err)
		}
	}
	if err := rootsAlone(ctx, sys, dir); err != nil {
		return err
	}
	if err := sys.Chmod(ctx, dir, StatusDirMode); err != nil {
		return fmt.Errorf("output: status file: %w", err)
	}
	if err := sys.Chown(ctx, dir, 0, gid); err != nil {
		return fmt.Errorf("output: status file: %w", err)
	}
	if err := sys.WriteFileAtomic(ctx, path, data, StatusFileMode, 0, gid); err != nil {
		return fmt.Errorf("output: status file: %w", err)
	}
	return nil
}

// rootsAlone checks that dir is a directory, not a symlink, owned by root
// and writable by neither its group nor others: ErrStatusDir otherwise.
func rootsAlone(ctx context.Context, sys host.System, dir string) error {
	fi, err := sys.Lstat(ctx, dir)
	if err != nil {
		return fmt.Errorf("output: status file: %w", err)
	}
	if uid, _, ok := host.Owner(fi); !fi.IsDir() || !ok || uid != 0 || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("output: status file %s: %w", dir, ErrStatusDir)
	}
	return nil
}
