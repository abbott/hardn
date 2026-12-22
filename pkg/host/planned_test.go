package host_test

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"testing"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

// TestWithPlanned: a file changed, made or gone reads as planned, in its
// directory's list too; every other reads as it is, and the host is not
// written.
func TestWithPlanned(t *testing.T) {
	ctx := context.Background()
	f := hostfake.New(host.Options{})
	f.AddDir("/etc/a.d", 0o755, 0, 0)
	for _, n := range []string{"/etc/a.d/changed", "/etc/a.d/gone", "/etc/a.d/kept"} {
		f.AddFile(n, []byte("old\n"), 0o644, 0, 0)
	}
	sys := host.WithPlanned(f, map[string]host.PlannedFile{
		"/etc/a.d/changed": {Data: []byte("new\n"), Mode: 0o600, UID: 7, GID: 8},
		"/etc/a.d/made":    {Data: []byte("made\n"), Mode: 0o440},
		"/etc/a.d/gone":    {Gone: true},
	})
	for name, want := range map[string]string{"changed": "new\n", "made": "made\n", "kept": "old\n"} {
		a, err := sys.ReadFile(ctx, "/etc/a.d/"+name)
		b, fi, err2 := sys.ReadFileNoFollow(ctx, "/etc/a.d/"+name)
		if err != nil || err2 != nil || string(a) != want || string(b) != want || fi.Size() != int64(len(want)) || fi.Name() != name {
			t.Errorf("%s: %q %q, %v %v", name, a, b, err, err2)
		}
	}
	for op, stat := range map[string]func(context.Context, string) (fs.FileInfo, error){"stat": sys.Stat, "lstat": sys.Lstat} {
		fi, err := stat(ctx, "/etc/a.d/changed")
		if err != nil {
			t.Fatal(err)
		}
		if uid, gid, ok := host.Owner(fi); !ok || uid != 7 || gid != 8 || fi.Mode() != 0o600 {
			t.Errorf("%s: %v %d:%d", op, fi.Mode(), uid, gid)
		}
		if _, err := stat(ctx, "/etc/a.d/gone"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s of a file gone: %v", op, err)
		}
		if _, err := stat(ctx, "/etc/a.d/kept"); err != nil {
			t.Error(err)
		}
	}
	if _, err := sys.ReadFile(ctx, "/etc/a.d/gone"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a file gone reads: %v", err)
	}
	es, err := sys.ReadDir(ctx, "/etc/a.d")
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	if err != nil || !slices.Equal(names, []string{"changed", "kept", "made"}) {
		t.Errorf("listed %q, %v", names, err)
	}
	if e, _ := f.Entry("/etc/a.d/changed"); string(e.Data) != "old\n" {
		t.Error("the host was written")
	}
	if host.Unplanned(host.WithPlanned(sys, map[string]host.PlannedFile{"/x": {Gone: true}})) != host.System(f) || host.Unplanned(f) != host.System(f) {
		t.Error("Unplanned isn't the host")
	}
	if host.WithPlanned(f, nil) != host.System(f) {
		t.Error("nothing planned is not the host itself")
	}
}
