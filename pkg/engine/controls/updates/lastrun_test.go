package updates_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/updates"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/revert"
)

// The Last Run row's readers (lastrun.go, lastapt.go, lastapk.go,
// lastdnf.go) on the lab hosts' lines (testdata/lastrun/README.md).

// at is the instant s, RFC 3339.
func at(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// fixture is testdata/lastrun/name.
func fixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "lastrun", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// sections are an apt fixture's "=== name" blocks.
func sections(t *testing.T, name string) map[string]string {
	t.Helper()
	out := map[string]string{}
	var cur string
	sc := bufio.NewScanner(strings.NewReader(fixture(t, name)))
	for sc.Scan() {
		if h, ok := strings.CutPrefix(sc.Text(), "=== "); ok {
			cur = h
			continue
		}
		out[cur] += sc.Text() + "\n"
	}
	return out
}

// aptFixture is m as the apt fixture name leaves it: the stamps with their
// mtimes (an absent one removed), the services' systemctl show.
func aptFixture(t *testing.T, m *model, name string) *model {
	t.Helper()
	s := sections(t, name)
	for _, p := range []string{updates.UpgradeStamp, updates.UpdateStamp, updates.UpdateSuccessStamp} {
		_ = m.f.Remove(context.Background(), p)
	}
	for line := range strings.SplitSeq(strings.TrimSpace(s["stamps"]), "\n") {
		f := strings.Fields(line)
		mtime, err := time.Parse("2006-01-02 15:04:05.999999999 -0700", f[5]+" "+f[6]+" "+f[7])
		if err != nil {
			t.Fatalf("%s: %q: %v", name, line, err)
		}
		p := "/var/lib/apt/periodic/" + f[8]
		m.f.AddFile(p, nil, 0o644, 0, 0)
		m.f.SetModTime(p, mtime)
	}
	m.shows["apt-daily-upgrade.service"] = s["apt-daily-upgrade.service"]
	m.shows["apt-daily.service"] = s["apt-daily.service"]
	return m
}

// clocked is the control on the clock now.
func clocked(now time.Time) updates.Auto {
	return updates.Auto{Records: revert.Options{Now: func() time.Time { return now }}}
}

// readRun reads m as the screen does, on sys where not nil, and checks it
// as the main menu does, on the clock now.
func readRun(t *testing.T, m *model, sys host.System, now time.Time) (updates.Reading, engine.Status) {
	t.Helper()
	if sys == nil {
		sys = m.f
	}
	r, err := clocked(now).Read(context.Background(), sys, m.facts, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := clocked(now).Check(context.Background(), sys, m.facts)
	if err != nil {
		t.Fatal(err)
	}
	return r, st
}

// lastRunCodes are st's last-run findings.
func lastRunCodes(st engine.Status) []string {
	var out []string
	for _, f := range st.Findings {
		if f.Code == updates.CodeLastRunFailed || f.Code == updates.CodeLastRunOverdue {
			out = append(out, f.Code+": "+f.Detail)
		}
	}
	return out
}

// TestLastRunApt: apt's reading on deb13's and ubuntu26's lines (§4's
// tests owed): a run that worked is upgrade-stamp's time; the lock-blocked
// run, no log line and the stamp left, failed; the same start on a day not
// due (weekly) did not; ubuntu26's failed refresh failed and its working
// one did not, nor a refresh not run (09:12); a start read from the
// journal before the first since boot; a running service keeps the
// previous start; deb13 in CET.
func TestLastRunApt(t *testing.T) {
	cet := time.FixedZone("CET", 3600)
	const daily, weekly = autoOn, "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"7\";\n"
	for _, c := range []struct {
		name, fixture string
		plat          platform
		auto          string
		now           time.Time
		tune          func(*model)
		worked        string // RFC 3339, "" none
		failed        string
		want          []string // the line's findings
		refresh       bool     // the failure is the refresh's: its source update-success-stamp
	}{
		{name: "deb13 worked", fixture: "deb13-before", plat: debian13(), auto: daily, now: at(t, "2026-11-19T20:46:20Z"),
			worked: "2026-11-19T06:47:16.116263639Z"},
		{name: "deb13 lock-blocked", fixture: "deb13-upgrade-fail", plat: debian13(), auto: daily, now: at(t, "2026-11-19T20:46:37Z"),
			worked: "2026-11-17T20:46:34.409012989Z", failed: "2026-11-19T20:46:36Z", want: []string{"UPDATES_LAST_RUN_FAILED: last run failed"}},
		{name: "deb13 lock-blocked, not due weekly", fixture: "deb13-upgrade-fail", plat: debian13(), auto: weekly, now: at(t, "2026-11-19T20:46:37Z"),
			worked: "2026-11-17T20:46:34.409012989Z"},
		{name: "deb13 worked again", fixture: "deb13-upgrade-ok", plat: debian13(), auto: daily, now: at(t, "2026-11-19T20:46:41Z"),
			worked: "2026-11-19T20:46:40.21949827Z"},
		{name: "deb13 in CET", fixture: "deb13-timezone", plat: debian13(), auto: daily, now: time.Date(2026, 11, 19, 21, 46, 50, 0, cet),
			tune:   func(m *model) { m.f.AddFile(updates.LocalTime, tzif("CET", 3600), 0o644, 0, 0) },
			worked: "2026-11-19T21:46:42.727520833+01:00"},
		{name: "ubuntu26 worked, the refresh at 09:12 not run", fixture: "ubuntu26-before", plat: ubuntu2604(), auto: daily, now: at(t, "2026-11-19T20:48:54Z"),
			worked: "2026-11-19T06:32:12.388064889Z"},
		{name: "ubuntu26 refresh worked", fixture: "ubuntu26-refresh-ok", plat: ubuntu2604(), auto: daily, now: at(t, "2026-11-19T20:49:05Z"),
			worked: "2026-11-19T06:32:12.388064889Z"},
		{name: "ubuntu26 refresh failed", fixture: "ubuntu26-refresh-fail", plat: ubuntu2604(), auto: daily, now: at(t, "2026-11-19T20:49:15Z"),
			worked: "2026-11-19T06:32:12.388064889Z", failed: "2026-11-19T20:49:05Z", want: []string{"UPDATES_LAST_RUN_FAILED: last run failed"}, refresh: true},
		{name: "ubuntu26 lock-blocked, the later failure", fixture: "ubuntu26-upgrade-fail", plat: ubuntu2604(), auto: daily, now: at(t, "2026-11-19T20:49:18Z"),
			worked: "2026-11-17T20:49:16.100523044Z", failed: "2026-11-19T20:49:18Z", want: []string{"UPDATES_LAST_RUN_FAILED: last run failed"}},
		{name: "ubuntu26 refresh failed, then a start not due: still failed", fixture: "ubuntu26-refresh-later", plat: ubuntu2604(), auto: daily, now: at(t, "2026-11-19T21:31:00Z"),
			tune:   func(m *model) { m.journals["apt-daily.service"] = fixture(t, "ubuntu26-refresh-later.journal") },
			worked: "2026-11-19T06:32:12.388064889Z", failed: "2026-11-19T20:49:05Z", want: []string{"UPDATES_LAST_RUN_FAILED: last run failed"}, refresh: true},
		{name: "ubuntu26 upgrade worked, the refresh still failed", fixture: "ubuntu26-upgrade-ok", plat: ubuntu2604(), auto: daily, now: at(t, "2026-11-19T20:49:23Z"),
			worked: "2026-11-19T20:49:23.480306029Z", failed: "2026-11-19T20:49:05Z", want: []string{"UPDATES_LAST_RUN_FAILED: last run failed"}, refresh: true},
		{name: "no start since boot: the journal's", fixture: "deb13-upgrade-fail", plat: debian13(), auto: daily, now: at(t, "2026-11-19T20:46:41Z"),
			tune: func(m *model) {
				m.shows["apt-daily-upgrade.service"] = "ActiveState=inactive\nExecMainStartTimestamp=\n"
				m.journals["apt-daily-upgrade.service"] = fixture(t, "deb13-upgrade.journal")
			}, worked: "2026-11-17T20:46:34.409012989Z", failed: "2026-11-19T20:46:38Z", want: []string{"UPDATES_LAST_RUN_FAILED: last run failed"}},
		{name: "running: the previous start", fixture: "deb13-upgrade-fail", plat: debian13(), auto: daily, now: at(t, "2026-11-19T20:46:39Z"),
			tune: func(m *model) {
				m.shows["apt-daily-upgrade.service"] = "ActiveState=activating\nExecMainStartTimestamp=Thu 2026-11-19 20:46:38 UTC\n"
				m.journals["apt-daily-upgrade.service"] = fixture(t, "deb13-upgrade.journal")
			}, worked: "2026-11-17T20:46:34.409012989Z", failed: "2026-11-19T20:46:36Z", want: []string{"UPDATES_LAST_RUN_FAILED: last run failed"}},
		{name: "CET read in UTC: not established, the journal's", fixture: "deb13-timezone", plat: debian13(), auto: daily, now: at(t, "2026-11-19T20:46:50Z"),
			worked: "2026-11-19T21:46:42.727520833+01:00"},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := aptFixture(t, aptHost(t, c.plat, c.auto), c.fixture)
			if c.tune != nil {
				c.tune(m)
			}
			r, st := readRun(t, m, nil, c.now)
			lr := r.LastRun
			if lr.Err != nil || !same(lr.Worked, c.worked) || !same(lr.Failed, c.failed) {
				t.Errorf("worked %v, failed %v, err %v; want %s, %s", lr.Worked, lr.Failed, lr.Err, c.worked, c.failed)
			}
			if src := map[bool]string{false: updates.UpgradeStamp, true: updates.UpdateSuccessStamp}[c.refresh]; lr.Source != src {
				t.Errorf("source %q, want %q", lr.Source, src)
			}
			if got := lastRunCodes(st); strings.Join(got, "|") != strings.Join(c.want, "|") {
				t.Errorf("Check's line %q, want %q", got, c.want)
			}
			if got := lastRunCodes(r.Status); strings.Join(got, "|") != strings.Join(c.want, "|") {
				t.Errorf("Read's line %q, want %q", got, c.want)
			}
			journal := ran(m, "journalctl -o short-iso --no-pager -q -n 50 _PID=1 UNIT=apt-daily-upgrade.service")
			if c.name == "CET read in UTC: not established, the journal's" && !journal {
				t.Error("systemctl show's CET read in UTC: the journal not read")
			}
			if c.name == "deb13 in CET" && journal {
				t.Error("systemctl show's CET, the host's zone, not established: the journal read")
			}
		})
	}
}

// same is whether got is the instant want (RFC 3339; "" the zero time).
func same(got time.Time, want string) bool {
	if want == "" {
		return got.IsZero()
	}
	w, err := time.Parse(time.RFC3339Nano, want)
	return err == nil && got.Equal(w)
}

// TestLastRunAptNeverAndUnread: no upgrade-stamp and no start is Never,
// plain with no record and overdue past the span from hardn's record; with
// the starts not read, or the stamp not read, Can't read.
func TestLastRunAptNeverAndUnread(t *testing.T) {
	now := at(t, "2026-11-19T12:00:00Z")
	none := func(t *testing.T) *model {
		m := aptHost(t, debian13(), autoOn)
		_ = m.f.Remove(context.Background(), updates.UpgradeStamp)
		delete(m.shows, "apt-daily-upgrade.service")
		return m
	}
	r, st := readRun(t, none(t), nil, now)
	if r.Run.Kind != updates.RunNever || r.Run.Overdue || len(lastRunCodes(st)) > 0 {
		t.Errorf("never, no record: %+v, line %q", r.Run, lastRunCodes(st))
	}

	m := none(t)
	m.journals["apt-daily-upgrade.service"], m.shows["apt-daily-upgrade.service"] = "fail", "fail"
	if r, st := readRun(t, m, nil, now); r.Run.Kind != updates.RunUnread || r.LastRun.Err == nil || len(lastRunCodes(st)) > 0 {
		t.Errorf("starts not read: %+v, line %q", r.Run, lastRunCodes(st))
	}

	m = aptHost(t, debian13(), autoOn)
	if r, st := readRun(t, m, denied{System: m.f, paths: []string{updates.UpgradeStamp}}, now); r.Run.Kind != updates.RunUnread || len(lastRunCodes(st)) > 0 {
		t.Errorf("stamp not read: %+v, line %q", r.Run, lastRunCodes(st))
	}

	// On by hardn 4 days ago (the record, on the model's clock), never run.
	m = installer(t).applied(updates.AutoOn)
	_ = m.f.Remove(context.Background(), updates.UpgradeStamp)
	delete(m.shows, "apt-daily-upgrade.service")
	r, st = readRun(t, m, nil, clock.AddDate(0, 0, 4))
	if want := []string{"UPDATES_LAST_RUN_OVERDUE: no run in 4 days"}; r.Run.Kind != updates.RunNever || !r.Run.Overdue || strings.Join(lastRunCodes(st), "") != want[0] {
		t.Errorf("never, record 4 days old: %+v, line %q, want %q", r.Run, lastRunCodes(st), want)
	}
	if r, _ := readRun(t, m, nil, clock.AddDate(0, 0, 2)); r.Run.Kind != updates.RunNever || r.Run.Overdue {
		t.Errorf("never, record 2 days old: %+v, want plain", r.Run)
	}
}

// TestLastRunApk: alpine323's apk.log: the failed daily run (ERROR:), the
// self-upgrading run's two entries as one that worked, a manual `apk
// upgrade -U` counting as a run; apk.log absent is Can't read.
func TestLastRunApk(t *testing.T) {
	now := at(t, "2026-11-19T21:00:00Z")
	for _, c := range []struct{ fixture, worked, failed string }{
		{"alpine323-cron-fail.apklog", "", "2026-11-19T20:53:03Z"},
		{"alpine323-cron-ok.apklog", "2026-11-19T20:53:03Z", ""},
		{"alpine323-manual.apklog", "2026-11-19T20:53:17Z", ""},
	} {
		m := alpineHost(t)
		m.apkCron = true
		m.f.AddFile(updates.ApkLog, []byte(fixture(t, c.fixture)), 0o644, 0, 0)
		r, _ := readRun(t, m, nil, now)
		if lr := r.LastRun; lr.Err != nil || !same(lr.Worked, c.worked) || !same(lr.Failed, c.failed) || lr.Source != updates.ApkLog {
			t.Errorf("%s: %+v; want worked %q, failed %q", c.fixture, lr, c.worked, c.failed)
		}
	}
	m := alpineHost(t)
	m.apkCron = true
	_ = m.f.Remove(context.Background(), updates.ApkLog)
	if r, _ := readRun(t, m, nil, now); r.Run.Kind != updates.RunUnread {
		t.Errorf("no apk.log: %+v", r.Run)
	}
	m = alpineHost(t) // apk-cron not installed: not read, no row
	if r, _ := readRun(t, m, nil, now); r.Run.Kind != updates.RunNone || ran(m, "journalctl") {
		t.Errorf("no apk-cron: %+v", r.Run)
	}
}

// TestLastRunDnf: rocky10's and rocky9's journals of dnf-automatic.service
// (the plain timer, apply_updates yes): the run that worked, then the one
// with the repositories unreachable, failed, each dated by its Starting;
// a run under way keeps the last result; no run in the journal is Never,
// the journal not read Can't read. The runs were started by hand, which
// sets no LastTriggerUSec: the journal alone is read.
func TestLastRunDnf(t *testing.T) {
	now := at(t, "2026-11-19T22:00:00Z")
	host := func(t *testing.T, journal string) *model {
		m := dnfHost(t, true).timer(plainTimer, "active", "enabled")
		m.file(dnfConfPath, strings.Replace(dnfConf, "apply_updates = no", "apply_updates = yes", 1))
		m.journals = map[string]string{"dnf-automatic.service": journal}
		return m
	}
	for _, c := range []struct{ name, journal, worked, failed string }{
		{"rocky10 failed", fixture(t, "rocky10-fail.journal"), "2026-11-19T21:01:08Z", "2026-11-19T21:09:06Z"},
		{"rocky9 failed", fixture(t, "rocky9-fail.journal"), "2026-11-19T21:07:53Z", "2026-11-19T21:07:55Z"},
		{"rocky10 worked, then a run under way", strings.SplitAfterN(fixture(t, "rocky10-fail.journal"), "\n", 4)[0] +
			strings.SplitAfterN(fixture(t, "rocky10-fail.journal"), "\n", 4)[1] + strings.SplitAfterN(fixture(t, "rocky10-fail.journal"), "\n", 4)[2], "2026-11-19T21:01:08Z", ""},
		{"never", "", "", ""},
		{"a line not parsed is skipped", "not a journal line\n2026-11-19 21:00 short\n" + fixture(t, "rocky10-fail.journal"), "2026-11-19T21:01:08Z", "2026-11-19T21:09:06Z"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, st := readRun(t, host(t, c.journal), nil, now)
			if lr := r.LastRun; lr.Err != nil || !same(lr.Worked, c.worked) || !same(lr.Failed, c.failed) || lr.Source != "journalctl _PID=1 UNIT=dnf-automatic.service" {
				t.Errorf("%+v; want worked %q, failed %q", lr, c.worked, c.failed)
			}
			if failed := c.failed != ""; failed != (strings.Join(lastRunCodes(st), "") == "UPDATES_LAST_RUN_FAILED: last run failed") {
				t.Errorf("line %q", lastRunCodes(st))
			}
		})
	}
	if r, _ := readRun(t, host(t, "fail"), nil, now); r.Run.Kind != updates.RunUnread {
		t.Errorf("journal not read: %+v", r.Run)
	}
}

// TestLastRunAge: the value and its colour (decisions 1 (a) and 2 (a)):
// calendar days in the host's zone; a run that worked is overdue past its
// interval plus one day (daily: 3 days; weekly: 9), only with updates on;
// a failed run wins; Never is overdue past the span from hardn's record,
// never with no record; Can't read is neither.
func TestLastRunAge(t *testing.T) {
	cet := time.FixedZone("CET", 3600)
	now := time.Date(2026, 11, 19, 0, 30, 0, 0, cet) // 23:30 UTC the day before
	day := func(n int) time.Time { return now.AddDate(0, 0, -n) }
	for _, c := range []struct {
		name   string
		lr     updates.LastRun
		every  int
		on     bool
		record time.Time
		want   updates.RunAge
		line   string
	}{
		{"today", updates.LastRun{Worked: day(0)}, 1, true, time.Time{}, updates.RunAge{Kind: updates.RunWorked, Days: 0, On: true}, ""},
		{"daily, 2 days", updates.LastRun{Worked: day(2)}, 1, true, time.Time{}, updates.RunAge{Kind: updates.RunWorked, Days: 2, On: true}, ""},
		{"daily, 3 days", updates.LastRun{Worked: day(3)}, 1, true, time.Time{}, updates.RunAge{Kind: updates.RunWorked, Days: 3, Overdue: true, On: true}, "UPDATES_LAST_RUN_OVERDUE: no run in 3 days"},
		{"daily, 3 days, off", updates.LastRun{Worked: day(3)}, 1, false, time.Time{}, updates.RunAge{Kind: updates.RunWorked, Days: 3}, ""},
		{"weekly, 8 days", updates.LastRun{Worked: day(8)}, 7, true, time.Time{}, updates.RunAge{Kind: updates.RunWorked, Days: 8, On: true}, ""},
		{"weekly, 9 days", updates.LastRun{Worked: day(9)}, 7, true, time.Time{}, updates.RunAge{Kind: updates.RunWorked, Days: 9, Overdue: true, On: true}, "UPDATES_LAST_RUN_OVERDUE: no run in 9 days"},
		{"daily, 3 days, the timer stopped", updates.LastRun{Worked: day(3)}, 1, true, time.Time{}, updates.RunAge{Kind: updates.RunWorked, Days: 3, On: true}, ""},
		{"never, record 4 days, the timer stopped", updates.LastRun{}, 1, true, day(4), updates.RunAge{Kind: updates.RunNever, Days: 4, On: true}, ""},
		{"failed, the timer stopped", updates.LastRun{Failed: day(1)}, 1, true, time.Time{}, updates.RunAge{Kind: updates.RunFailed, Days: 1, On: true}, "UPDATES_LAST_RUN_FAILED: last run failed"},
		{"interval not established", updates.LastRun{Worked: day(30)}, 0, true, time.Time{}, updates.RunAge{Kind: updates.RunWorked, Days: 30, On: true}, ""},
		{"failed wins over overdue", updates.LastRun{Worked: day(6), Failed: day(4)}, 1, true, time.Time{}, updates.RunAge{Kind: updates.RunFailed, Days: 4, On: true}, "UPDATES_LAST_RUN_FAILED: last run failed"},
		{"failed, off: no line", updates.LastRun{Failed: day(1)}, 1, false, time.Time{}, updates.RunAge{Kind: updates.RunFailed, Days: 1}, ""},
		{"never, no record", updates.LastRun{}, 1, true, time.Time{}, updates.RunAge{Kind: updates.RunNever, Days: -1, On: true}, ""},
		{"never, record today", updates.LastRun{}, 1, true, day(0), updates.RunAge{Kind: updates.RunNever, Days: 0, On: true}, ""},
		{"never, record 4 days", updates.LastRun{}, 1, true, day(4), updates.RunAge{Kind: updates.RunNever, Days: 4, Overdue: true, On: true}, "UPDATES_LAST_RUN_OVERDUE: no run in 4 days"},
		{"can't read", updates.LastRun{Err: os.ErrPermission}, 1, true, day(9), updates.RunAge{Kind: updates.RunUnread, Days: -1, On: true}, ""},
		{"the host's day: 23:00 UTC is tomorrow in CET", updates.LastRun{Worked: time.Date(2026, 11, 18, 23, 10, 0, 0, time.UTC)}, 1, true, time.Time{}, updates.RunAge{Kind: updates.RunWorked, Days: 0, On: true}, ""},
		{"a time ahead of the clock is today", updates.LastRun{Worked: now.Add(time.Hour)}, 1, true, time.Time{}, updates.RunAge{Kind: updates.RunWorked, Days: 0, On: true}, ""},
	} {
		got := c.lr.Age(now, c.every, c.on, c.on && !strings.Contains(c.name, "stopped"), c.record)
		if got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
		var line string
		if f, ok := got.Finding("src"); ok {
			line = f.Code + ": " + f.Detail
		}
		if line != c.line {
			t.Errorf("%s: line %q, want %q", c.name, line, c.line)
		}
	}
}

// tzif is /etc/localtime of a zone name at offset seconds east of UTC, no
// transitions: TZif version 1, as time.LoadLocationFromTZData reads it.
func tzif(name string, offset int32) []byte {
	var b bytes.Buffer
	b.WriteString("TZif")
	b.Write(make([]byte, 16)) // version 1, then reserved
	for _, n := range []uint32{0, 0, 0, 0, 1, uint32(len(name) + 1)} {
		_ = binary.Write(&b, binary.BigEndian, n) // isut, isstd, leap, time, type, char counts
	}
	_ = binary.Write(&b, binary.BigEndian, offset)
	b.Write([]byte{0, 0}) // not DST; the name at 0
	b.WriteString(name + "\x00")
	return b.Bytes()
}

// showAt is systemctl show of a service that ended, last started at.
func showAt(at time.Time) string {
	return "ActiveState=inactive\nExecMainStartTimestamp=" + at.UTC().Format("Mon 2006-01-02 15:04:05 MST") + "\n"
}

// TestLastRunBeforeOn: a start, or a stamp, from before updates were
// turned on (the later of hardn's record and the mtime of the file that
// sets APT::Periodic::Unattended-Upgrade) is not a run: through Check and
// the screen's Read, no stamp and a start before the record is Never; an
// old stamp from an earlier on/off period and a start before the turn-on
// is Never, not Failed; a start after it still fails. Never then turns
// overdue past the span from the record, as adopted.
func TestLastRunBeforeOn(t *testing.T) {
	for _, c := range []struct {
		name  string
		host  func(t *testing.T) *model
		now   time.Time
		kind  updates.RunKind
		lines []string
	}{
		{"by hardn: no stamp, a start before the record", func(t *testing.T) *model {
			m := installer(t)
			_ = m.f.Remove(context.Background(), updates.UpgradeStamp)
			m.shows["apt-daily-upgrade.service"] = showAt(clock.Add(-time.Hour))
			return m.applied(updates.AutoOn)
		}, clock.Add(time.Hour), updates.RunNever, nil},
		{"by hardn: an old stamp, a start before the record", func(t *testing.T) *model {
			m := installer(t)
			m.f.AddFile(updates.UpgradeStamp, nil, 0o644, 0, 0)
			m.f.SetModTime(updates.UpgradeStamp, clock.AddDate(0, 0, -30))
			m.shows["apt-daily-upgrade.service"] = showAt(clock.Add(-time.Hour))
			return m.applied(updates.AutoOn)
		}, clock.Add(time.Hour), updates.RunNever, nil},
		{"by hardn: the same, 4 days on: Never, overdue from the record", func(t *testing.T) *model {
			m := installer(t)
			m.f.AddFile(updates.UpgradeStamp, nil, 0o644, 0, 0)
			m.f.SetModTime(updates.UpgradeStamp, clock.AddDate(0, 0, -30))
			m.shows["apt-daily-upgrade.service"] = showAt(clock.Add(-time.Hour))
			return m.applied(updates.AutoOn)
		}, clock.AddDate(0, 0, 4), updates.RunNever, []string{"UPDATES_LAST_RUN_OVERDUE: no run in 4 days"}},
		{"by hardn: a start after the record, the stamp left: failed", func(t *testing.T) *model {
			m := installer(t)
			m.f.AddFile(updates.UpgradeStamp, nil, 0o644, 0, 0)
			m.f.SetModTime(updates.UpgradeStamp, clock.AddDate(0, 0, -30))
			m.applied(updates.AutoOn)
			m.shows["apt-daily-upgrade.service"] = showAt(clock.Add(time.Hour))
			return m
		}, clock.Add(2 * time.Hour), updates.RunFailed, []string{"UPDATES_LAST_RUN_FAILED: last run failed"}},
		{"by the package: an old stamp, a start before 20auto-upgrades was written", func(t *testing.T) *model {
			m := aptHost(t, debian13(), autoOn)
			m.f.SetModTime(updates.UpgradeStamp, clock.AddDate(0, 0, -30))
			m.shows["apt-daily-upgrade.service"] = showAt(clock.Add(-2 * time.Hour))
			m.f.SetModTime(autoUp, clock.Add(-time.Hour))
			return m
		}, clock, updates.RunNever, nil},
		{"by the package: the start after it: failed", func(t *testing.T) *model {
			m := aptHost(t, debian13(), autoOn)
			m.f.SetModTime(updates.UpgradeStamp, clock.AddDate(0, 0, -30))
			m.shows["apt-daily-upgrade.service"] = showAt(clock.Add(-time.Hour))
			m.f.SetModTime(autoUp, clock.Add(-2*time.Hour))
			return m
		}, clock, updates.RunFailed, []string{"UPDATES_LAST_RUN_FAILED: last run failed"}},
		{"dnf by hardn: a failed run before the record", func(t *testing.T) *model {
			m := dnfHost(t, true)
			m.journals["dnf-automatic-install.service"] = journalRun(clock.Add(-time.Hour), false)
			return m.applied(updates.AutoOn)
		}, clock.Add(time.Hour), updates.RunNever, nil},
		{"apk by hardn: a failed run before the record", func(t *testing.T) *model {
			m := alpineHost(t)
			m.f.AddFile(updates.ApkLog, []byte("Running `apk -U upgrade` at "+clock.Add(-time.Hour).Format(time.DateTime)+"\nERROR: Not continuing due to stale/unavailable repositories.\n"), 0o644, 0, 0)
			return m.applied(updates.AutoOn)
		}, clock.Add(time.Hour), updates.RunNever, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, st := readRun(t, c.host(t), nil, c.now)
			if r.Run.Kind != c.kind || r.LastRun.Err != nil {
				t.Errorf("%+v (%+v), want kind %d", r.Run, r.LastRun, c.kind)
			}
			if got := lastRunCodes(st); strings.Join(got, "|") != strings.Join(c.lines, "|") {
				t.Errorf("Check's line %q, want %q", got, c.lines)
			}
			if got := lastRunCodes(r.Status); strings.Join(got, "|") != strings.Join(c.lines, "|") {
				t.Errorf("Read's line %q, want %q", got, c.lines)
			}
		})
	}
}

// journalRun is dnf-automatic-install.service's journal of one run
// started at, as systemd 257 logs it: worked, or failed.
func journalRun(at time.Time, worked bool) string {
	const host = " rocky10-test-110 systemd[1]: "
	ts := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05-07:00") }
	out := ts(at) + host + "Starting dnf-automatic-install.service - dnf-automatic-install...\n"
	if worked {
		return out + ts(at.Add(time.Minute)) + host + "Finished dnf-automatic-install.service - dnf-automatic-install.\n"
	}
	return out + ts(at.Add(time.Minute)) + host + "dnf-automatic-install.service: Failed with result 'exit-code'.\n" +
		ts(at.Add(time.Minute)) + host + "Failed to start dnf-automatic-install.service - dnf-automatic-install.\n"
}

// TestLastRunStartUnread: on apt, the service's start not read never
// reads as worked: with the stamp due as of now (daily, two days old) it
// is Can't read; with it not yet due (weekly) the stamp stands.
func TestLastRunStartUnread(t *testing.T) {
	now := clock
	for _, c := range []struct {
		name, auto string
		kind       updates.RunKind
	}{
		{"daily, due", autoOn, updates.RunUnread},
		{"weekly, not due", "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"7\";\n", updates.RunWorked},
	} {
		m := aptHost(t, debian13(), c.auto)
		m.f.SetModTime(updates.UpgradeStamp, now.AddDate(0, 0, -2))
		m.shows["apt-daily-upgrade.service"], m.journals["apt-daily-upgrade.service"] = "fail", "fail"
		r, st := readRun(t, m, nil, now)
		if r.Run.Kind != c.kind || len(lastRunCodes(st)) > 0 {
			t.Errorf("%s: %+v, line %q", c.name, r.Run, lastRunCodes(st))
		}
	}
}

// TestLastRunHostZone: the logs' local times and the calendar days are
// the host's zone, read from /etc/localtime through sys, not the
// process's: apk.log's 23:00 in a zone 13:45 east of UTC is yesterday
// there at 00:45, the same day in UTC.
func TestLastRunHostZone(t *testing.T) {
	const off = 13*3600 + 45*60
	zone := time.FixedZone("XCT", off)
	now := time.Date(2026, 11, 20, 0, 45, 0, 0, zone)
	if _, o := now.In(time.Local).Zone(); o == off {
		t.Skip("the process's zone is the fake's")
	}
	m := alpineHost(t)
	m.apkCron = true
	m.f.AddFile(updates.ApkLog, []byte("Running `apk -U upgrade` at 2026-11-19 23:00:00\nOK: 138.6 MiB in 214 packages\n"), 0o644, 0, 0)
	m.f.AddFile(updates.LocalTime, tzif("XCT", off), 0o644, 0, 0)
	r, _ := readRun(t, m, nil, now.UTC())
	if want := time.Date(2026, 11, 19, 23, 0, 0, 0, zone); !r.LastRun.Worked.Equal(want) || r.Run.Days != 1 {
		t.Errorf("worked %v, %d days; want %v, 1 (yesterday there)", r.LastRun.Worked, r.Run.Days, want)
	}
	m.f.AddFile(updates.LocalTime, []byte("not TZif"), 0o644, 0, 0)
	if r, _ := readRun(t, m, nil, now.UTC()); !r.LastRun.Worked.Equal(time.Date(2026, 11, 19, 23, 0, 0, 0, time.UTC)) {
		t.Errorf("/etc/localtime not read: worked %v, want 23:00 UTC", r.LastRun.Worked)
	}
}

// TestLastRunTimerStopped: overdue only with the timer that starts the
// run active: Rocky Linux Partial with the install timer enabled but
// stopped, its last run 5 days ago, has no line; with the timer active,
// "no run in 5 days".
func TestLastRunTimerStopped(t *testing.T) {
	now := at(t, "2026-11-19T12:00:00Z")
	for _, c := range []struct {
		active string
		state  engine.State
		lines  []string
	}{
		{"inactive", engine.Partial, nil},
		{"active", engine.Configured, []string{"UPDATES_LAST_RUN_OVERDUE: no run in 5 days"}},
	} {
		m := dnfHost(t, true).timer(installTimer, c.active, "enabled")
		m.journals = map[string]string{"dnf-automatic-install.service": journalRun(now.AddDate(0, 0, -5), true)}
		r, st := readRun(t, m, nil, now)
		if st.State != c.state || r.Run.Kind != updates.RunWorked || r.Run.Days != 5 || r.Run.Overdue != (c.lines != nil) {
			t.Errorf("timer %s: %v, %+v", c.active, st.State, r.Run)
		}
		if got := lastRunCodes(st); strings.Join(got, "|") != strings.Join(c.lines, "|") {
			t.Errorf("timer %s: Check's line %q, want %q", c.active, got, c.lines)
		}
	}
}

// TestLastRunApkTail: apk.log is read by its tail, never whole: the last
// 64 KiB; where they hold no upgrade entry, the last 1 MiB, once. An
// upgrade entry 100 KiB from the end is found by the second read; one
// past 1 MiB is not read (Never).
func TestLastRunApkTail(t *testing.T) {
	now := at(t, "2026-11-19T21:00:00Z")
	filler := func(n int) string {
		var b strings.Builder
		for i := 0; b.Len() < n; i++ {
			fmt.Fprintf(&b, "Running `apk add pkg%d` at 2026-11-19 20:00:00\n(1/1) Installing pkg%d (1.0-r0)\nOK: 138.6 MiB in 214 packages\n\n", i, i)
		}
		return b.String()
	}
	run := "Running `apk -U upgrade` at 2026-11-19 06:00:00\napk-tools 3.0.9-r0, compiled for x86_64.\nOK: 138.6 MiB in 214 packages\n\n"
	for _, c := range []struct {
		name, log string
		worked    string
		tails     int
	}{
		{"in the last 64 KiB", filler(200<<10) + run + filler(1<<10), "2026-11-19T06:00:00Z", 1},
		{"100 KiB from the end", filler(200<<10) + run + filler(100<<10), "2026-11-19T06:00:00Z", 2},
		{"past 1 MiB", run + filler(1100<<10), "", 2},
		{"a short log with none", filler(10 << 10), "", 1},
	} {
		m := alpineHost(t).applied(updates.AutoOn) // on by hardn on 2026-11-03
		m.f.AddFile(updates.ApkLog, []byte(c.log), 0o644, 0, 0)
		n := len(m.f.Calls())
		r, _ := readRun(t, m, nil, now)
		if lr := r.LastRun; lr.Err != nil || !same(lr.Worked, c.worked) || !lr.Failed.IsZero() {
			t.Errorf("%s: %+v, want worked %q", c.name, lr, c.worked)
		}
		var tails int
		for _, call := range m.f.Calls()[n:] {
			switch {
			case call.Path != updates.ApkLog:
			case call.Op == "scan-tail":
				tails++
			default:
				t.Errorf("%s: apk.log read by %s", c.name, call.Op)
			}
		}
		if tails != 2*c.tails { // Read's and Check's
			t.Errorf("%s: %d tail reads, want %d", c.name, tails, 2*c.tails)
		}
	}
}
