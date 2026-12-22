package logforward_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/logforward"
	"github.com/abbott/hardn/pkg/engine/controls/restore"
	hostbackup "github.com/abbott/hardn/pkg/host/backup"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/logfwd"
)

// running makes systemctl is-active rsyslog answer state.
func (m *model) running(state string, code int) *model {
	m.f.Handler = func(argv []string, in []byte) hostfake.Response {
		if strings.Join(argv, " ") == "systemctl is-active rsyslog" {
			return hostfake.Response{Stdout: state + "\n", ExitCode: code}
		}
		return m.answer(argv, in)
	}
	return m
}

// restoreRun plans and applies the restore of run id.
func (m *model) restoreRun(id string) (engine.Result, error) {
	m.t.Helper()
	ctx := context.Background()
	e := m.engine()
	p, err := e.Plan(ctx, []engine.Control{restore.Files{Dir: hostbackup.DefaultPath, Run: id}}, &config.Config{})
	if err != nil || p.Err() != nil {
		return engine.Result{}, p.Err()
	}
	return e.Apply(ctx, p)
}

func (m *model) onlyRun() string {
	m.t.Helper()
	runs, err := hostbackup.Runs(context.Background(), m.f, hostbackup.DefaultPath)
	if err != nil || len(runs) != 1 {
		m.t.Fatalf("%d runs, %v", len(runs), err)
	}
	return runs[0].RunID
}

// TestRestore: the restore of a change of servers puts the file back, checks
// it with rsyslogd -N1 where there is one, and restarts the logger; a run
// that found no file deletes it, unchecked; on Alpine syslogd's options.
func TestRestore(t *testing.T) {
	restart, check := "systemctl restart rsyslog", "rsyslogd -N1"
	for _, tt := range []struct {
		name string
		host *model
		file string
		yml  config.SyslogServers
		ran  []string
	}{
		{"another server", newModel(t, detect.DistroDebian, "rsyslog").forwards(ymlTCP), logfwd.DropIn, ymlUDP, []string{check, restart}},
		{"no file before", newModel(t, detect.DistroDebian, "rsyslog"), logfwd.DropIn, ymlTCP, []string{restart}},
		{"Alpine", newModel(t, detect.DistroAlpine), logfwd.ConfD, ymlUDP, []string{"rc-service syslog restart"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := tt.host.running("active", 0)
			m.t = t
			was, there := m.content(tt.file)
			if _, err := m.apply(logforward.ActionSet, tt.yml); err != nil {
				t.Fatal(err)
			}
			id, set, n := m.onlyRun(), "", len(m.ran())
			set, _ = m.content(tt.file)
			res, err := m.restoreRun(id)
			if err != nil {
				t.Fatal(err)
			}
			if got, ok := m.content(tt.file); got != was || ok != there {
				t.Errorf("restored %q (there %t), was %q (there %t)", got, ok, was, there)
			}
			ran := slices.DeleteFunc(m.ran()[n:], func(l string) bool { return strings.HasPrefix(l, "systemctl is-active") })
			if !slices.Equal(ran, tt.ran) {
				t.Errorf("ran %q, want %q", ran, tt.ran)
			}
			if _, err := m.restoreRun(res.ID); err != nil {
				t.Fatal(err)
			}
			if got, _ := m.content(tt.file); got != set {
				t.Errorf("the restore undone: %q, was %q", got, set)
			}
		})
	}
}

// TestRestoreChecked: a file rsyslogd refuses is put back as it was before
// the restore, and rsyslog is not restarted with it.
func TestRestoreChecked(t *testing.T) {
	m := newModel(t, detect.DistroDebian, "rsyslog").forwards(ymlTCP).running("active", 0)
	if _, err := m.apply(logforward.ActionSet, ymlUDP); err != nil {
		t.Fatal(err)
	}
	id, n := m.onlyRun(), len(m.ran())
	set, _ := m.content(logfwd.DropIn)
	m.checkBad = func() bool { got, _ := m.content(logfwd.DropIn); return got != set }
	res, err := m.restoreRun(id)
	if err == nil || res.Failed == nil || !strings.Contains(err.Error(), "SYSLOG_CHECK_FAILED") {
		t.Fatalf("applied: %v", err)
	}
	if got, _ := m.content(logfwd.DropIn); got != set || slices.Contains(m.ran()[n:], "systemctl restart rsyslog") {
		t.Errorf("after the failure %q; ran %q", got, m.ran()[n:])
	}
}

// TestRestoreRefused: rsyslog stopped, and gone.
func TestRestoreRefused(t *testing.T) {
	for _, gone := range []bool{false, true} {
		m := newModel(t, detect.DistroDebian, "rsyslog").running("active", 0)
		if _, err := m.apply(logforward.ActionSet, ymlTCP); err != nil {
			t.Fatal(err)
		}
		m.running("inactive", 3)
		if gone {
			delete(m.installed, "rsyslog")
		}
		set, _ := m.content(logfwd.DropIn)
		if _, err := m.restoreRun(m.onlyRun()); err == nil || !strings.Contains(err.Error(), "rsyslog isn't running") {
			t.Errorf("gone %t: %v", gone, err)
		}
		if got, _ := m.content(logfwd.DropIn); got != set {
			t.Errorf("gone %t: wrote %q", gone, got)
		}
	}
}

// TestRestoreOutside: a file that is not hardn's where hardn's goes is left as
// it is.
func TestRestoreOutside(t *testing.T) {
	const mine = "# mine\n*.* @192.0.2.7\n"
	m := newModel(t, detect.DistroDebian, "rsyslog").running("active", 0)
	if _, err := m.apply(logforward.ActionSet, ymlTCP); err != nil {
		t.Fatal(err)
	}
	m.f.AddFile(logfwd.DropIn, []byte(mine), 0o644, 0, 0)
	if _, err := m.restoreRun(m.onlyRun()); err == nil || !strings.Contains(err.Error(), "is not hardn's file") {
		t.Errorf("refused %v", err)
	}
	if got, _ := m.content(logfwd.DropIn); got != mine {
		t.Errorf("wrote %q", got)
	}
}
