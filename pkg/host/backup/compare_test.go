package backup

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"testing"
)

// TestCompare: a run's file against the path now, on real files and on the
// fake: the same, another content, no file on either side, a symlink's
// content; a mode that differs alone is no difference.
func TestCompare(t *testing.T) {
	str := func(s string) *string { return &s }
	for _, tt := range []struct {
		name          string
		then, now     func(w world)
		same          bool
		before, after *string // the diff's sides: now, then the run's
	}{
		{"as it was", func(w world) { w.file("etc/a", "one\n", 0o644) }, nil, true, str("one\n"), str("one\n")},
		{"another mode alone", func(w world) { w.file("etc/a", "one\n", 0o644) }, func(w world) { w.file("etc/a", "one\n", 0o600) }, true, str("one\n"), str("one\n")},
		{"changed", func(w world) { w.file("etc/a", "one\n", 0o644) }, func(w world) { w.file("etc/a", "two\n", 0o644) }, false, str("two\n"), str("one\n")},
		{"emptied", func(w world) { w.file("etc/a", "one\n", 0o644) }, func(w world) { w.file("etc/a", "", 0o644) }, false, str(""), str("one\n")},
		{"made since", nil, func(w world) { w.file("etc/a", "", 0o644) }, false, str(""), nil},
		{"never there", nil, nil, true, nil, nil},
		{"through a link", func(w world) { w.file("etc/b", "one\n", 0o644); w.symlink("etc/a", "b") }, func(w world) { w.file("etc/b", "two\n", 0o644) }, false, str("two\n"), str("one\n")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			eachWorld(t, func(t *testing.T, w world) {
				w.dir("etc", 0o755)
				m := taken(t, w, tt.then)
				if tt.now != nil {
					tt.now(w)
				}
				d, err := Compare(context.Background(), w.sys, m, m.First()[0])
				if err != nil {
					t.Fatal(err)
				}
				if d.Same() != tt.same || !equal(d.Before(), tt.before) || !equal(d.After(), tt.after) {
					t.Errorf("same %t, before %q, after %q", d.Same(), show(d.Before()), show(d.After()))
				}
				if !d.Still(d.Now) || !tt.same && d.Still(d.Entry) {
					t.Error("Still does not tell the path as read from the run's")
				}
			})
		})
	}
}

// taken is the manifest of a run of etc/a as then leaves it.
func taken(t *testing.T, w world, then func(world)) Manifest {
	t.Helper()
	w.dir("backups", 0o755)
	if then != nil {
		then(w)
	}
	r, err := Open(w.sys, Settings{Path: w.path("backups/hardn"), Enabled: true}, "run-1")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // twice: First is the first
		if _, err := r.Backup(context.Background(), w.path("etc/a"), RollbackRequired); err != nil {
			t.Fatal(err)
		}
	}
	m, err := Load(context.Background(), w.sys, r.Dir())
	if err != nil {
		t.Fatal(err)
	}
	if f := m.First(); len(f) != 1 || f[0].Seq != 1 {
		t.Fatalf("First: %+v", f)
	}
	return m
}

func equal(a, b *string) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }

func show(s *string) string {
	if s == nil {
		return "no file"
	}
	return *s
}

// TestCompareRefusals: a copy changed or gone, and a symlink on one side
// alone or to another target, each with both sides named.
func TestCompareRefusals(t *testing.T) {
	ctx := context.Background()
	file := func(w world) { w.file("etc/a", "one\n", 0o644) }
	link := func(w world) { w.file("etc/b", "one\n", 0o644); w.symlink("etc/a", "b") }
	remove := func(t *testing.T, w world, rel string) {
		t.Helper()
		if err := w.sys.Remove(ctx, w.path(rel)); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		name    string
		then    func(world)
		now     func(*testing.T, world)
		want    error
		was, is string
	}{
		{"the copy changed", file, func(_ *testing.T, w world) { w.file("backups/hardn/run-1/0001-a", "two\n", 0o600) }, ErrCorrupt, "", ""},
		{"the copy gone", file, func(t *testing.T, w world) { remove(t, w, "backups/hardn/run-1/0001-a") }, ErrCorrupt, "", ""},
		{"a link now", file, func(t *testing.T, w world) { remove(t, w, "etc/a"); link(w) }, ErrChanged, "", "b"},
		{"no link now", link, func(t *testing.T, w world) { remove(t, w, "etc/a"); file(w) }, ErrChanged, "b", ""},
		{"nothing there now", link, func(t *testing.T, w world) { remove(t, w, "etc/a") }, ErrChanged, "b", ""},
		{"another target", link, func(t *testing.T, w world) {
			remove(t, w, "etc/a")
			w.file("etc/c", "", 0o644)
			w.symlink("etc/a", "c")
		}, ErrChanged, "b", "c"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			eachWorld(t, func(t *testing.T, w world) {
				w.dir("etc", 0o755)
				m := taken(t, w, tt.then)
				tt.now(t, w)
				_, err := Compare(ctx, w.sys, m, m.First()[0])
				if !errors.Is(err, tt.want) {
					t.Fatalf("Compare: %v, want %v", err, tt.want)
				}
				var l *LinkError
				var c *CopyError
				switch {
				case tt.want == ErrChanged && (!errors.As(err, &l) || l.Was != tt.was || l.Now != tt.is || l.Path != w.path("etc/a")):
					t.Errorf("%+v", l)
				case tt.want == ErrCorrupt && (!errors.As(err, &c) || c.Path != w.path("etc/a")):
					t.Errorf("%+v", c)
				}
			})
		})
	}
}

// TestSets: the settings a run records for a file are in its manifest, each
// once, and in Manifest's own copy; a file the run did not back up has none
// to record.
func TestSets(t *testing.T) {
	eachWorld(t, func(t *testing.T, w world) {
		ctx := context.Background()
		w.dir("etc", 0o755)
		w.dir("backups", 0o755)
		w.file("etc/a", "one\n", 0o644)
		r, err := Open(w.sys, Settings{Path: w.path("backups/hardn"), Enabled: true}, "run-1")
		if err != nil {
			t.Fatal(err)
		}
		if err := r.Sets(ctx, w.path("etc/a"), []string{"x"}); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("not backed up: %v", err)
		}
		for _, set := range [][]string{{"b", "a"}, {"a"}} {
			if _, err := r.Backup(ctx, w.path("etc/a"), RollbackRequired); err != nil {
				t.Fatal(err)
			}
			if err := r.Sets(ctx, w.path("etc/a"), set); err != nil {
				t.Fatal(err)
			}
		}
		runs, err := Runs(ctx, w.sys, w.path("backups/hardn"))
		if err != nil || len(runs) != 1 {
			t.Fatalf("%d runs, %v", len(runs), err)
		}
		for _, m := range []Manifest{r.Manifest(), runs[0]} {
			if got := m.Settings(w.path("etc/a")); !slices.Equal(got, []string{"a", "b"}) || m.Settings(w.path("etc/b")) != nil {
				t.Errorf("recorded %q", got)
			}
		}
	})
}
