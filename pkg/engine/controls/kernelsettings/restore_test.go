package kernelsettings_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	ks "github.com/abbott/hardn/pkg/engine/controls/kernelsettings"
	"github.com/abbott/hardn/pkg/engine/controls/restore"
	hostbackup "github.com/abbott/hardn/pkg/host/backup"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
	khost "github.com/abbott/hardn/pkg/host/sysctl"
)

// restoreRun plans and applies the restore of run id.
func (m *model) restoreRun(id string) (engine.Result, []string, error) {
	m.t.Helper()
	ctx := context.Background()
	e := m.engine()
	p, err := e.Plan(ctx, []engine.Control{restore.Files{Dir: hostbackup.DefaultPath, Run: id}}, &config.Config{})
	if err != nil || p.Err() != nil {
		return engine.Result{}, nil, p.Err()
	}
	var titles []string
	for _, c := range p.Changes {
		titles = append(titles, c.Heading())
	}
	res, err := e.Apply(ctx, p)
	return res, titles, err
}

// onlyRun is the one run under the backup path.
func (m *model) onlyRun() string {
	m.t.Helper()
	runs, err := hostbackup.Runs(context.Background(), m.f, hostbackup.DefaultPath)
	if err != nil || len(runs) != 1 {
		m.t.Fatalf("%d runs, %v", len(runs), err)
	}
	return runs[0].RunID
}

// TestRestore: the restore of Apply settings' run deletes the file and sets
// every value back, with procps and with busybox, as Remove settings does;
// the restore of that restore's own run puts the file and the values back; so
// does the restore of a Remove settings' run.
func TestRestore(t *testing.T) {
	for _, tt := range []struct {
		name string
		host func(*testing.T) *model
	}{
		{"procps", func(t *testing.T) *model { return newModel(t, rocky) }},
		{"busybox", func(t *testing.T) *model { return newModel(t, rocky).alpine(true) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := tt.host(t)
			before := m.snapshot()
			if _, err := m.apply(ks.ActionApply); err != nil {
				t.Fatal(err)
			}
			applied, file := m.snapshot(), m.content(khost.File)
			if k := same(before, applied); k == "" {
				t.Fatal("Apply settings changed no value")
			}
			res, titles, err := m.restoreRun(m.onlyRun())
			if err != nil {
				t.Fatal(err)
			}
			if want := []string{"Delete 90-hardn.conf", "Set the earlier values"}; !slices.Equal(titles, want) {
				t.Errorf("planned %q, want %q", titles, want)
			}
			if k := same(before, m.snapshot()); k != "" || !m.gone(khost.File) {
				t.Errorf("restored: %s is %d, was %d; the file gone: %t", k, m.snapshot()[k], before[k], m.gone(khost.File))
			}
			if _, titles, err = m.restoreRun(res.ID); err != nil || titles[0] != "Restore 90-hardn.conf" {
				t.Fatalf("the restore's own run: %q, %v", titles, err)
			}
			if k := same(applied, m.snapshot()); k != "" || m.content(khost.File) != file {
				t.Errorf("the restore undone: %s is %d, was %d; the file:\n%s", k, m.snapshot()[k], applied[k], m.content(khost.File))
			}
		})
	}
}

// TestRestoreEarlierFile: a run that found a file of hardn's gives back that
// file and its values, each key it does not name the value it had before
// hardn, and one it names again set to what it gives.
func TestRestoreEarlierFile(t *testing.T) {
	const all, one = "net.ipv4.conf.all.accept_redirects", "net.ipv4.conf.eth0.accept_redirects"
	m := newModel(t, rocky)
	first := khost.Header + "# before: " + all + " = 1\n" + all + " = 0\n"
	m.file(khost.File, first).file(khost.ProcPath(all), "0\n")
	before := m.snapshot()
	if _, err := m.apply(ks.ActionApply); err != nil {
		t.Fatal(err)
	}
	if m.content(khost.File) == first || m.value(one) != 0 {
		t.Fatalf("Apply settings changed nothing: %s is %d", one, m.value(one))
	}
	id := m.onlyRun()
	m.file(khost.ProcPath(all), "1\n") // set by hand since: the run's file names it
	if _, _, err := m.restoreRun(id); err != nil {
		t.Fatal(err)
	}
	if k := same(before, m.snapshot()); k != "" || m.content(khost.File) != first {
		t.Errorf("%s is %d, was %d; the file:\n%s", k, m.snapshot()[k], before[k], m.content(khost.File))
	}
}

// TestRestoreAtBoot: a restore sets what the files give at boot: a key a file
// read after hardn's sets otherwise stays that file's, and a line for every
// interface sets one that came since the run.
func TestRestoreAtBoot(t *testing.T) {
	const all, glob = "net.ipv4.conf.all.accept_redirects", "net.ipv4.conf.*.accept_redirects"
	m := newModel(t, rocky)
	if _, err := m.apply(ks.ActionApply); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(m.content(khost.File), glob+" = 0") {
		t.Fatalf("no line for every interface:\n%s", m.content(khost.File))
	}
	if err := m.f.RemoveAll(context.Background(), hostbackup.DefaultPath); err != nil {
		t.Fatal(err)
	}
	if _, err := m.apply(ks.ActionRemove); err != nil {
		t.Fatal(err)
	}
	if m.value(all) != 1 || m.value(khost.PtraceKey) != 0 {
		t.Fatalf("removed: %s is %d, %s is %d", all, m.value(all), khost.PtraceKey, m.value(khost.PtraceKey))
	}
	m.f.AddDir("/proc/sys/net/ipv4/conf/eth9", 0o755, 0, 0)
	m.file(khost.ProcPath("net.ipv4.conf.eth9.accept_redirects"), "1\n")
	m.file("/etc/sysctl.d/99-mine.conf", khost.PtraceKey+" = 0\n")
	if _, _, err := m.restoreRun(m.onlyRun()); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]int{all: 0, "net.ipv4.conf.eth9.accept_redirects": 0, khost.PtraceKey: 0} {
		if got := m.value(key); got != want {
			t.Errorf("%s is %d, want %d", key, got, want)
		}
	}
}

// TestRestoreFails: a value that does not take fails the restore, and every
// file and value is back as the restore found it.
func TestRestoreFails(t *testing.T) {
	m := newModel(t, rocky)
	if _, err := m.apply(ks.ActionApply); err != nil {
		t.Fatal(err)
	}
	applied, file, id := m.snapshot(), m.content(khost.File), m.onlyRun()
	handler, failed := m.f.Handler, false
	m.f.Handler = func(argv []string, in []byte) (r hostfake.Response) {
		if line := strings.Join(argv, " "); !failed && strings.HasPrefix(line, "sysctl -w "+khost.PtraceKey) {
			failed = true
			return hostfake.Response{Stderr: "sysctl: permission denied on key\n", ExitCode: 1}
		}
		return handler(argv, in)
	}
	res, _, err := m.restoreRun(id)
	if err == nil || res.Failed == nil || !failed {
		t.Fatalf("applied: %v", err)
	}
	if k := same(applied, m.snapshot()); k != "" || m.content(khost.File) != file {
		t.Errorf("rolled back: %s is %d, was %d", k, m.snapshot()[k], applied[k])
	}
}

// TestRestoreRefusals: a container's kernel is its host's.
func TestRestoreRefusals(t *testing.T) {
	m := newModel(t, rocky)
	if _, err := m.apply(ks.ActionApply); err != nil {
		t.Fatal(err)
	}
	m.facts.Container.Detected = detect.Yes
	if _, _, err := m.restoreRun(m.onlyRun()); err == nil || !strings.Contains(err.Error(), "KERNEL_CONTAINER") {
		t.Errorf("in a container: %v", err)
	}
}
