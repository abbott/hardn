package main

import (
	"bytes"
	"os"
	"regexp"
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

// urUpdatesLine is the new row, drawn plain.
var urUpdatesLine = regexp.MustCompile(`^ +(-|\[.\]) +Updates  `)

// urRecordDate is the date of a record of hardn's, as a row says it.
var urRecordDate = regexp.MustCompile(`record of \d{4}-\d{2}-\d{2}`)

// urBlock is the screen in out, plain: from its title to the line before
// its prompt, every record's date the mocks', and with drop, the Updates
// row left out.
func urBlock(t *testing.T, out string, drop bool) []string {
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
		if drop && urUpdatesLine.MatchString(line) {
			continue
		}
		block = append(block, urRecordDate.ReplaceAllString(line, urRecordOf))
	}
	t.Fatalf("no screen in %q", out)
	return nil
}

// urPlain are the flags that draw plain at 80 columns.
var urPlain = []string{"-profile", "plain", "-ascii", "-width", "80"}

// TestUpdatesRowAsScreen: each mock but the new row is hardn's Auto
// Updates screen itself (pkg/screens/updates) on the play host of the
// same shape, but for the record's date. rocky10 is unchanged: it is the
// screen's own golden. pve9 has no such host: the screen's pve9 golden
// has no unattended-upgrades, so only its status row and Proxmox VE row
// are held to it.
func TestUpdatesRowAsScreen(t *testing.T) {
	for _, tc := range []struct{ mock, host string }{
		{"debian13", "by-hardn-debian"},
		{"custom", "by-hardn-debian"},
		{"ubuntu2604", "ubuntu2604"},
		{"ubuntu-updates", "ubuntu2604"},
		{"alpine323", "by-hardn-alpine"},
		{"not-read", "not-read"},
		{"rocky10", ""},
	} {
		got, want, name := urAsScreen(t, tc.mock, tc.host)
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("%s, but the row, is not %s's screen:\n%s\nwant\n%s", tc.mock, name, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
	got, want, name := urAsScreen(t, "pve9", "")
	if got, want := urPick(got), urPick(want); len(want) != 2 || strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("pve9's status and Proxmox VE rows are not %s's:\n%s\nwant\n%s", name, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// urPVERows are the lines of pve9's screen its golden is held to: the
// status row and the Proxmox VE row.
var urPVERows = regexp.MustCompile(`^ +(-|\[.\]) +(Auto Updates|Proxmox VE)  `)

// urPick is block's status and Proxmox VE rows.
func urPick(block []string) []string {
	var out []string
	for _, line := range block {
		if urPVERows.MatchString(line) {
			out = append(out, line)
		}
	}
	return out
}

// urAsScreen draws mock plain and the screen it is held to: the play
// host's, or with no host, pkg/screens/updates' own golden of the mock's
// shape (by-hardn-rocky for rocky10, pve9 for pve9). The Updates row is
// left out of the mock where a play host's screen is drawn.
func urAsScreen(t *testing.T, mock, host string) (got, want []string, name string) {
	t.Helper()
	var out, errs bytes.Buffer
	if code := run(append(append([]string{urPrefix}, urPlain...), mock), nil, offTerminal, &out, &errs); code != exitOK || errs.Len() > 0 {
		t.Fatalf("%s: exit %d, stderr %q", mock, code, errs.String())
	}
	real := ""
	name = host
	if host == "" {
		golden := map[string]string{"rocky10": "by-hardn-rocky", "pve9": "pve9"}[mock]
		name = "pkg/screens/updates' " + golden
		data, err := os.ReadFile("../../../pkg/screens/updates/testdata/golden/screen/" + golden + ".golden")
		if err != nil {
			t.Fatal(err)
		}
		_, real, _ = strings.Cut(string(data), "=== plain-80:")
	} else {
		code, transcript, stderr, _ := playGallery([]string{"0"}, append(append([]string{}, urPlain...), updPrefix+"/"+host)...)
		if code != exitOK || stderr != "" {
			t.Fatalf("%s: exit %d, stderr %q", host, code, stderr)
		}
		real = transcript
	}
	return urBlock(t, out.String(), host != ""), urBlock(t, real, false), name
}
