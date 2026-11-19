package main

import (
	"bytes"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/ui/screen"
)

// The Updates row's mocks (updatesrow.go).

// TestUpdatesRowGolden pins each mock on the core set and under LANG=C.
func TestUpdatesRowGolden(t *testing.T) { goldenListing(t, urListing) }

// TestUpdatesRowList: -list names the mocks, in order, and every note
// opens with the source label.
func TestUpdatesRowList(t *testing.T) {
	var out, errs bytes.Buffer
	if code := run([]string{urPrefix, "-list"}, nil, offTerminal, &out, &errs); code != exitOK || errs.Len() > 0 {
		t.Fatalf("exit %d, stderr %q", code, errs.String())
	}
	if got := out.String(); got != "debian13\nubuntu2604\nubuntu-updates\npve9\nalpine323\nrocky10\ncustom\nnot-read\n" {
		t.Errorf("%q", got)
	}
	for _, m := range urListing.mocks() {
		if note := urListing.note(m); !strings.HasPrefix(note, urLabel) {
			t.Errorf("%s: %q", m.name, note)
		}
	}
}

// TestUpdatesRowValues: each mock's Updates row says what was decided
// (2026-11-18), with no note; dnf's keeps its own.
func TestUpdatesRowValues(t *testing.T) {
	want := map[string]string{
		"debian13": urPoint, "ubuntu2604": urSecurity, "ubuntu-updates": urAll, "pve9": urPoint,
		"alpine323": urAll, "rocky10": urSecurity, "custom": urCustom, "not-read": urCantRead,
	}
	for _, m := range urScreens() {
		var found int
		for _, kv := range m.screen().Rows {
			if kv.Key != screen.UpdatesTypeKey {
				continue
			}
			found++
			if kv.Value != want[m.name] || (kv.Note != "") != (m.name == "rocky10") {
				t.Errorf("%s: %q, note %q", m.name, kv.Value, kv.Note)
			}
		}
		if found != 1 {
			t.Errorf("%s: %d Updates rows", m.name, found)
		}
	}
}

// urRecordDate is the date of a record of hardn's, as a row says it.
var urRecordDate = regexp.MustCompile(`record of \d{4}-\d{2}-\d{2}`)

// urBlock is the screen in out, plain: from its title to the line before
// its prompt, every record's date the mocks'.
func urBlock(t *testing.T, out string) []string {
	t.Helper()
	var block []string
	in := false
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSuffix(line, "$")
		switch {
		case strings.HasPrefix(line, "# Auto Updates #"):
			in = true
		case !in:
			continue
		case strings.Contains(line, "Option ["):
			return block
		}
		block = append(block, urRecordDate.ReplaceAllString(line, urRecordOf))
	}
	t.Fatalf("no screen in %q", out)
	return nil
}

// urPlain are the flags that draw plain at 80 columns.
var urPlain = []string{"-profile", "plain", "-ascii", "-width", "80"}

// TestUpdatesRowAsScreen: each mock, the Updates row with it, is hardn's
// Auto Updates screen itself (pkg/screens/updates) on the play host of the
// same shape, but for the record's date and the Last Run row, which the
// mocks predate (lastrun.go draws it). rocky10 is the screen's own golden.
func TestUpdatesRowAsScreen(t *testing.T) {
	for _, tc := range []struct{ mock, host string }{
		{"debian13", "by-hardn-debian"},
		{"custom", "backports"},
		{"ubuntu2604", "ubuntu2604"},
		{"ubuntu-updates", "ubuntu-updates"},
		{"pve9", "pve9-unattended"},
		{"alpine323", "by-hardn-alpine"},
		{"not-read", "not-read"},
		{"rocky10", ""},
	} {
		got, want, name := urAsScreen(t, tc.mock, tc.host)
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("%s is not %s's screen:\n%s\nwant\n%s", tc.mock, name, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}

// urAsScreen draws mock plain and the screen it is held to (urReal).
func urAsScreen(t *testing.T, mock, host string) (got, want []string, name string) {
	t.Helper()
	var out, errs bytes.Buffer
	if code := run(append(append([]string{urPrefix}, urPlain...), mock), nil, offTerminal, &out, &errs); code != exitOK || errs.Len() > 0 {
		t.Fatalf("%s: exit %d, stderr %q", mock, code, errs.String())
	}
	want, name = urReal(t, host)
	want = slices.DeleteFunc(want, func(line string) bool { return strings.Contains(line, " "+screen.UpdatesLastRunKey+"  ") })
	return urBlock(t, out.String()), want, name
}

// urReal is the real Auto Updates screen, plain, and its name: the play
// host's, or with no host, pkg/screens/updates' own by-hardn-rocky golden.
func urReal(t *testing.T, host string) ([]string, string) {
	t.Helper()
	if host == "" {
		data, err := os.ReadFile("../../../pkg/screens/updates/testdata/golden/screen/by-hardn-rocky.golden")
		if err != nil {
			t.Fatal(err)
		}
		_, real, _ := strings.Cut(string(data), "=== plain-80:")
		return urBlock(t, real), "pkg/screens/updates' by-hardn-rocky"
	}
	code, transcript, stderr, _ := playGallery([]string{"0"}, append(append([]string{}, urPlain...), updPrefix+"/"+host)...)
	if code != exitOK || stderr != "" {
		t.Fatalf("%s: exit %d, stderr %q", host, code, stderr)
	}
	return urBlock(t, transcript), host
}
