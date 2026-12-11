package output_test

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"testing"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/output"
)

// statusDir is output.StatusPath's directory.
const statusDir = "/var/lib/hardn-status"

// TestSaveStatus: the file is the document as WriteJSON prints it, 0640,
// root's and the group's; the directory is made 0750, root's and the
// group's. A second save with another group gives both that group, and
// puts back a directory mode that was changed in between.
func TestSaveStatus(t *testing.T) {
	ctx := context.Background()
	sys := hostfake.New(host.Options{})
	sys.AddDir("/var/lib", 0o755, 0, 0)
	d := output.Build(fixtures()[0].run)
	var want bytes.Buffer
	if err := output.WriteJSON(&want, d); err != nil {
		t.Fatal(err)
	}
	for _, gid := range []int{4242, 0} {
		if err := output.SaveStatus(ctx, sys, output.StatusPath, d, gid); err != nil {
			t.Fatal(err)
		}
		dir, _ := sys.Entry(statusDir)
		file, _ := sys.Entry(output.StatusPath)
		if !dir.Mode.IsDir() || dir.Mode.Perm() != output.StatusDirMode || dir.UID != 0 || dir.GID != gid {
			t.Errorf("gid %d: directory %v, %d:%d", gid, dir.Mode, dir.UID, dir.GID)
		}
		if !file.Mode.IsRegular() || file.Mode.Perm() != output.StatusFileMode || file.UID != 0 || file.GID != gid {
			t.Errorf("gid %d: file %v, %d:%d", gid, file.Mode, file.UID, file.GID)
		}
		if !bytes.Equal(file.Data, want.Bytes()) {
			t.Errorf("gid %d: the file is not WriteJSON's document:\n%s", gid, file.Data)
		}
		if err := sys.Chmod(ctx, statusDir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// TestSaveStatusRefuses: a symlink or a file at the directory's path, a
// directory another user owns or can write, a directory above it others
// can write, and a symlink at the file's path are refused, and nothing is
// written.
func TestSaveStatusRefuses(t *testing.T) {
	ctx := context.Background()
	d := output.Build(fixtures()[0].run)
	for _, tc := range []struct {
		name  string
		setup func(*hostfake.System)
		want  error
	}{
		{"a symlink at the directory", func(s *hostfake.System) {
			s.AddDir("/tmp/elsewhere", 0o777, 1000, 1000)
			s.AddSymlink(statusDir, "/tmp/elsewhere")
		}, output.ErrStatusDir},
		{"a file at the directory", func(s *hostfake.System) { s.AddFile(statusDir, nil, 0o640, 0, 0) }, output.ErrStatusDir},
		{"another user's", func(s *hostfake.System) { s.AddDir(statusDir, 0o750, 1000, 1000) }, output.ErrStatusDir},
		{"writable by its group", func(s *hostfake.System) { s.AddDir(statusDir, 0o770, 0, 0) }, output.ErrStatusDir},
		{"a parent writable by others", func(s *hostfake.System) { s.AddDir("/var/lib", 0o777, 0, 0) }, output.ErrStatusDir},
		{"a symlink at the file", func(s *hostfake.System) {
			s.AddDir(statusDir, 0o750, 0, 0)
			s.AddFile("/etc/shadow", []byte("root:x\n"), 0o640, 0, 42)
			s.AddSymlink(output.StatusPath, "/etc/shadow")
		}, host.ErrSymlink},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sys := hostfake.New(host.Options{})
			sys.AddDir("/var/lib", 0o755, 0, 0)
			tc.setup(sys)
			if err := output.SaveStatus(ctx, sys, output.StatusPath, d, 4242); !errors.Is(err, tc.want) {
				t.Errorf("SaveStatus = %v, want %v", err, tc.want)
			}
			if e, ok := sys.Entry("/etc/shadow"); ok && (string(e.Data) != "root:x\n" || e.GID != 42) {
				t.Errorf("written through the link: %q, gid %d", e.Data, e.GID)
			}
			for _, c := range sys.Calls() {
				if c.Op == "write-atomic" && c.Path == output.StatusPath && !errors.Is(tc.want, host.ErrSymlink) || c.Op == "mkdir" {
					t.Errorf("%v", c)
				}
			}
			if e, ok := sys.Entry(output.StatusPath); ok && e.Mode.Type() != fs.ModeSymlink {
				t.Errorf("a file was written: %v", e.Mode)
			}
		})
	}
}
