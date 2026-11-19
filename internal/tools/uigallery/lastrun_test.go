package main

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/colorprofile"

	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/screen"
	"github.com/abbott/hardn/pkg/ui/term"
)

// The Last Run row's mocks (lastrun.go).

// TestLastRunGolden pins each mock on the core set and under LANG=C.
func TestLastRunGolden(t *testing.T) { goldenListing(t, lrListing) }

// TestLastRunList: -list names the mocks, in order, and every note opens
// with the source label.
func TestLastRunList(t *testing.T) {
	var out, errs bytes.Buffer
	if code := run([]string{lrPrefix, "-list"}, nil, offTerminal, &out, &errs); code != exitOK || errs.Len() > 0 {
		t.Fatalf("exit %d, stderr %q", code, errs.String())
	}
	if got := out.String(); got != "debian13\nubuntu2604\nfailed\noverdue\nnever\nalpine323\nrocky10\nnot-read\nmain-ok\nmain-failed\nmain-overdue\n" {
		t.Errorf("%q", got)
	}
	for _, m := range lrListing.mocks() {
		if note := lrListing.note(m); !strings.HasPrefix(note, lrLabel) {
			t.Errorf("%s: %q", m.name, note)
		}
	}
}

// TestLastRunValues: each screen has one Last Run row, right after
// Updates, saying what was proposed in its colour, with no note.
func TestLastRunValues(t *testing.T) {
	type want struct {
		value string
		state component.ValueState
	}
	plain := component.ValuePlain
	wants := map[string]want{
		"debian13": {lrToday, plain}, "ubuntu2604": {lrToday, plain}, "failed": {lrFailed, component.ValueWarn},
		"overdue": {lrOverdue, component.ValueWarn}, "never": {lrNever, plain}, "alpine323": {lrYesterday, plain},
		"rocky10": {lrToday, plain}, "not-read": {urCantRead, component.ValueUnknown},
	}
	for _, m := range lrScreens() {
		rows := m.screen().Rows
		i := slices.IndexFunc(rows, func(kv component.KeyValue) bool { return kv.Key == lrKey })
		if n := len(slices.DeleteFunc(slices.Clone(rows), func(kv component.KeyValue) bool { return kv.Key != lrKey })); n != 1 {
			t.Fatalf("%s: %d Last Run rows", m.name, n)
		}
		if kv, w := rows[i], wants[m.name]; kv.Value != w.value || kv.State != w.state || kv.Note != "" {
			t.Errorf("%s: %+v, want %+v", m.name, kv, w)
		}
		if i == 0 || rows[i-1].Key != screen.UpdatesTypeKey {
			t.Errorf("%s: Last Run is not after Updates", m.name)
		}
	}
}

// TestLastRunColour pins decision 2's colour rule: an age is plain within
// the run's interval plus one day and warning past it, daily and weekly.
// never's age is its record's, dated the mocks' today: plain.
func TestLastRunColour(t *testing.T) {
	for _, tc := range []struct {
		days, interval int
		want           component.ValueState
	}{
		{0, lrDaily, component.ValuePlain}, {2, lrDaily, component.ValuePlain}, {3, lrDaily, component.ValueWarn},
		{8, 7, component.ValuePlain}, {9, 7, component.ValueWarn},
	} {
		if got := lrAge(tc.days, tc.interval); got != tc.want {
			t.Errorf("%d days, every %d: %v, want %v", tc.days, tc.interval, got, tc.want)
		}
	}
	var by string
	for _, kv := range lrNeverScreen().Rows {
		if kv.Key == screen.UpdatesByKey {
			by = kv.Note
		}
	}
	if by != lrRecordToday {
		t.Errorf("never: Turned on by %q, want %q", by, lrRecordToday)
	}
}

// TestLastRunLine: the main menu's line, failed winning over overdue; none
// for a run that worked.
func TestLastRunLine(t *testing.T) {
	for _, tc := range []struct {
		failed, overdue bool
		want            string
	}{{true, true, lrFailedLine}, {true, false, lrFailedLine}, {false, true, lrOverdueLine}, {false, false, ""}} {
		if got := lrLine(tc.failed, tc.overdue); got != tc.want {
			t.Errorf("failed %v, overdue %v: %q, want %q", tc.failed, tc.overdue, got, tc.want)
		}
	}
}

// TestLastRunAfterRestarts: on dnf, where automatic.conf asks for
// restarts, the row comes after Restarts.
func TestLastRunAfterRestarts(t *testing.T) {
	s := urRocky()
	at := slices.IndexFunc(s.Rows, func(kv component.KeyValue) bool { return kv.Key == screen.UpdatesTypeKey })
	s.Rows = slices.Insert(s.Rows, at+1, urKV(screen.UpdatesRebootKey, "When needed", "by automatic.conf"))
	rows := lrWith(s, lrRow(lrToday, component.ValuePlain)).Rows
	if rows[at+1].Key != screen.UpdatesRebootKey || rows[at+2].Key != lrKey {
		t.Errorf("%v", rows)
	}
}

// TestLastRunAsScreen: each screen, but for its Last Run row, is hardn's
// Auto Updates screen itself on the play host of the same shape, but for
// the record's date; rocky10 is the screen's own golden.
func TestLastRunAsScreen(t *testing.T) {
	deb := "by-hardn-debian"
	for _, tc := range []struct{ mock, host string }{
		{"debian13", deb}, {"failed", deb}, {"overdue", deb}, {"never", deb}, {"not-read", deb},
		{"ubuntu2604", "ubuntu2604"},
		{"alpine323", "by-hardn-alpine"},
		{"rocky10", ""},
	} {
		var out, errs bytes.Buffer
		if code := run(append(append([]string{lrPrefix}, urPlain...), tc.mock), nil, offTerminal, &out, &errs); code != exitOK || errs.Len() > 0 {
			t.Fatalf("%s: exit %d, stderr %q", tc.mock, code, errs.String())
		}
		got := slices.DeleteFunc(urBlock(t, out.String()), func(line string) bool { return strings.Contains(line, " "+lrKey+"  ") })
		want, name := urReal(t, tc.host)
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("%s is not %s's screen:\n%s\nwant\n%s", tc.mock, name, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

// TestLastRunMainMenu: main-ok is menu-layout's menu; main-failed and
// main-overdue are it with one warning line, right under Auto Updates.
func TestLastRunMainMenu(t *testing.T) {
	c := component.NewCtx(term.Fixed(80, colorprofile.NoTTY, false, true))
	draw := func(l listing, name string) []string {
		for _, m := range l.mocks() {
			if m.name == name {
				s, err := m.draw(context.Background(), c)
				if err != nil {
					t.Fatal(err)
				}
				return strings.Split(s, "\n")
			}
		}
		t.Fatalf("no mock %s", name)
		return nil
	}
	ok := draw(lrListing, "main-ok")
	if menu := draw(mlListing, "menu"); strings.Join(ok, "\n") != strings.Join(menu, "\n") {
		t.Errorf("main-ok is not menu-layout's menu:\n%s", strings.Join(ok, "\n"))
	}
	row := slices.IndexFunc(ok, func(line string) bool { return strings.Contains(line, "] Auto Updates ") })
	if row < 0 {
		t.Fatalf("no Auto Updates row:\n%s", strings.Join(ok, "\n"))
	}
	for _, tc := range []struct{ mock, line string }{{"main-failed", lrFailedLine}, {"main-overdue", lrOverdueLine}} {
		got := draw(lrListing, tc.mock)
		want := slices.Insert(slices.Clone(ok), row+1, strings.Repeat(" ", 29)+"~ "+tc.line)
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("%s:\n%s", tc.mock, strings.Join(got, "\n"))
		}
	}
}
