package timesync_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/restore"
	hostbackup "github.com/abbott/hardn/pkg/host/backup"
	tshost "github.com/abbott/hardn/pkg/host/timesync"
)

// restoreRun plans and applies the restore of run id; titles are the plan's.
func (m *model) restoreRun(id string) (res engine.Result, titles []string, err error) {
	m.t.Helper()
	ctx := context.Background()
	e := m.engine()
	p, err := e.Plan(ctx, []engine.Control{restore.Files{Dir: hostbackup.DefaultPath, Run: id}}, &config.Config{})
	if err != nil || p.Err() != nil {
		return res, nil, p.Err()
	}
	for _, c := range p.Changes {
		titles = append(titles, c.Heading())
	}
	res, err = e.Apply(ctx, p)
	return res, titles, err
}

// files are the time service's files on m, by path.
func (m *model) files() map[string]string {
	out := map[string]string{}
	for _, name := range []string{tshost.ChronyConfDebian, tshost.ChronyConfEL, tshost.ChronySources, tshost.SourcesDir + "/ubuntu-ntp-pools.sources", tshost.TimesyncdDropIn, tshost.ConfD} {
		if !m.gone(name) {
			out[name] = m.content(name)
		}
	}
	return out
}

// TestRestore: the restore of Set servers' run puts every file the service
// reads back as it was, with each service, and restarts it once; the restore
// of that restore's own run puts Set servers back.
func TestRestore(t *testing.T) {
	for _, tt := range []struct {
		name    string
		host    func(*testing.T) *model
		restart string
	}{
		{"chrony, sources.d and Ubuntu's pools", ubuntu, "systemctl restart chrony"},
		{"chrony, Debian", debian, "systemctl restart chrony"},
		{"chrony, its main file alone", rocky, "systemctl restart chronyd"},
		{"systemd-timesyncd", timesyncd, "systemctl restart systemd-timesyncd"},
		{"busybox ntpd", alpineHost, "rc-service ntpd restart"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := tt.host(t)
			before := m.files()
			m.set(want)
			set := m.files()
			runs, err := hostbackup.Runs(context.Background(), m.f, hostbackup.DefaultPath)
			if err != nil || len(runs) != 1 {
				t.Fatalf("%d runs, %v", len(runs), err)
			}
			n := len(m.ran())
			res, titles, err := m.restoreRun(runs[0].RunID)
			if err != nil {
				t.Fatal(err)
			}
			if got := m.files(); !equal(got, before) {
				t.Errorf("restored:\n%q\nwas\n%q", got, before)
			}
			if got := m.ran()[n:]; !slices.Equal(got, []string{tt.restart}) {
				t.Errorf("ran %q, want %q", got, tt.restart)
			}
			if last := titles[len(titles)-1]; !strings.HasPrefix(last, "Restart ") {
				t.Errorf("planned %q", titles)
			}
			if _, _, err := m.restoreRun(res.ID); err != nil {
				t.Fatal(err)
			}
			if got := m.files(); !equal(got, set) {
				t.Errorf("the restore undone:\n%q\nwas\n%q", got, set)
			}
		})
	}
}

func equal(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// TestRestoreRefused: a service that does not run, or is not the one that
// keeps the time now, reads nothing put back: refused, nothing written.
func TestRestoreRefused(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func(*model)
	}{
		{"stopped", func(m *model) { m.sim.Stopped = true }},
		{"another service", func(m *model) {
			m.sim.Packages = map[string]bool{"systemd-timesyncd": true}
			m.sim.Service = "systemd-timesyncd"
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := ubuntu(t).set(want)
			runs, _ := hostbackup.Runs(context.Background(), m.f, hostbackup.DefaultPath)
			set, n := m.files(), len(m.writes())
			tt.edit(m)
			_, _, err := m.restoreRun(runs[0].RunID)
			if err == nil || !strings.Contains(err.Error(), "chrony isn't running") || !strings.Contains(err.Error(), "BACKUP_SERVICE_STOPPED") {
				t.Errorf("refused %v", err)
			}
			if !equal(m.files(), set) || len(m.writes()) != n {
				t.Errorf("wrote %q", m.writes()[n:])
			}
		})
	}
}

// TestRestoreOutside: a file that is not hardn's where hardn's own goes is
// left as it is.
func TestRestoreOutside(t *testing.T) {
	m := timesyncd(t).set(want)
	runs, _ := hostbackup.Runs(context.Background(), m.f, hostbackup.DefaultPath)
	m.f.AddFile(tshost.TimesyncdDropIn, []byte("# mine\n[Time]\nNTP=192.0.2.7\n"), 0o644, 0, 0)
	now := m.files()
	if _, _, err := m.restoreRun(runs[0].RunID); err == nil || !strings.Contains(err.Error(), "is not hardn's file") {
		t.Errorf("refused %v", err)
	}
	if !equal(m.files(), now) {
		t.Errorf("wrote %q", m.files())
	}
}
