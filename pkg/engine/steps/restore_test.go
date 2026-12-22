package steps_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/backup"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/revert"
)

// TestRestoreFile: a file back in a directory that is gone, made 0755 and
// removed by a rollback, whose own undo is kept; one that changed since the
// plan is left alone, with nothing to undo.
func TestRestoreFile(t *testing.T) {
	ctx := context.Background()
	const name = "/etc/example.d/a.conf"
	f := hostfake.New(host.Options{})
	f.AddDir("/var/backups", 0o755, 0, 0)
	f.AddDir("/etc", 0o755, 0, 0)
	f.AddFile(name, []byte("one\n"), 0o640, 0, 42)
	r, err := backup.Open(f, backup.Settings{Path: backup.DefaultPath}, "run-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Backup(ctx, name, backup.RollbackRequired); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveAll(ctx, "/etc/example.d"); err != nil {
		t.Fatal(err)
	}
	m := r.Manifest()
	d, err := backup.Compare(ctx, f, m, m.First()[0])
	if err != nil {
		t.Fatal(err)
	}
	reload := revert.Reload{Service: revert.ReloadSSH, Keywords: []string{"port"}}
	c := steps.RestoreFile(steps.Restored{ID: "example/a", Control: "example", Run: m, Diff: d, Stage: engine.StageFiles, Undo: engine.Undo{Reloads: []revert.Reload{reload}}})
	if c.Heading() != "Restore a.conf" || len(c.Rollback.Reloads) != 1 {
		t.Errorf("%q, undo %+v", c.Heading(), c.Rollback)
	}
	ran, err := c.Apply(ctx, f, engine.Run{Backups: map[string]backup.Entry{name: d.Now}})
	if err != nil {
		t.Fatal(err)
	}
	if u := ran.Rollback; u == nil || len(u.Reloads) != 1 || len(u.Steps) != 1 || u.Steps[0].Op != revert.OpRemoveDir || u.Steps[0].Path != "/etc/example.d" {
		t.Errorf("undo %+v", ran.Rollback)
	}
	if e, _ := f.Entry(name); string(e.Data) != "one\n" || e.Mode.Perm() != 0o640 || e.GID != 42 {
		t.Errorf("%q, %v, group %d", e.Data, e.Mode, e.GID)
	}
	f.AddFile(name, []byte("two\n"), 0o640, 0, 42)
	ran, err = c.Apply(ctx, f, engine.Run{Backups: map[string]backup.Entry{name: {Path: name, Kind: backup.KindFile, File: &backup.Content{SHA256: "x"}}}})
	if e, _ := f.Entry(name); !errors.Is(err, steps.ErrChanged) || ran.Rollback == nil || len(ran.Rollback.Reloads) != 0 || string(e.Data) != "two\n" {
		t.Errorf("changed since the plan: %v, undo %+v, %q", err, ran.Rollback, e.Data)
	}
	if long := steps.RestoreTitle("/etc/"+strings.Repeat("a", engine.TitleMax), false); long != "" {
		t.Errorf("a name too long for a step's line: %q", long)
	}
}
