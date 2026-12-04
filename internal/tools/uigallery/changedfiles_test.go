package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/prompt"
	"github.com/abbott/hardn/pkg/ui/screen"
	"github.com/abbott/hardn/pkg/ui/term"
	"github.com/abbott/hardn/pkg/ui/uitest"
)

// The Changed Files screen's mocks (changedfiles.go), drawn through the real
// reader and mapping (revert.ReadFiles, changedfiles.View), whose rules
// pkg/host/revert's and pkg/screens/changedfiles' tests hold.

// TestChangedFilesGolden pins each mock on the core set and under LANG=C.
func TestChangedFilesGolden(t *testing.T) { goldenListing(t, cfListing) }

// TestChangedFilesMocks holds each mock to its note, plain at 80 columns.
func TestChangedFilesMocks(t *testing.T) {
	c := component.NewCtx(plainOff())
	for _, tt := range []struct {
		mock      string
		has, hasn []string
	}{
		{"rows", []string{"  Created by hardn ---", "   -  User\n      /etc/sudoers.d/hardn-grant-george\n      ...uild-automation-service-account-01/.ssh/authorized_keys\n      /home/george/.ssh/authorized_keys\n   -  SSH\n",
			"   -  Auto Updates\n      /etc/apt/apt.conf.d/52hardn-auto-upgrades", "   -  NTP Settings\n      /etc/chrony/sources.d/hardn.sources\n",
			"  Edited by hardn ---", "   -  NTP Settings\n      /etc/chrony/chrony.conf"}, []string{"ubuntu-ntp-pools", "No files yet", "   -  User   "}},
		{"empty", []string{"   -  No files yet"}, []string{"Created by hardn", "Edited by hardn"}},
		{"unreadable", []string{"   -  Can't read /var/lib/hardn/files.json"}, []string{"Created by hardn", "No files yet"}},
	} {
		m, ok := findCFMock(tt.mock)
		if !ok {
			t.Fatalf("no mock %s", tt.mock)
		}
		out, err := m.draw(context.Background(), c)
		if err != nil {
			t.Fatal(err)
		}
		out = ansi.Strip(out)
		for _, s := range tt.has {
			if !strings.Contains(out, s) {
				t.Errorf("%s: no %q in\n%s", tt.mock, s, out)
			}
		}
		for _, s := range tt.hasn {
			if strings.Contains(out, s) {
				t.Errorf("%s: %q in\n%s", tt.mock, s, out)
			}
		}
	}
	if len(cfMocks()) != 3 {
		t.Errorf("%d mocks tested of %d", 3, len(cfMocks()))
	}
}

// TestPlayChangedFilesGolden plays the screen and pins each transcript: from
// the main menu's 8 and the group's Changed Files, leaving; each mock alone;
// the mocks' menu.
func TestPlayChangedFilesGolden(t *testing.T) {
	item := configGroup().Key(screen.ConfigChangedItem)
	for _, tt := range []struct {
		name  string
		args  []string
		lines []string
	}{
		{"changedfiles", nil, []string{"8", item, "0", "0", "0"}},
		{"changedfiles-rows", []string{cfMainMock}, []string{"0"}},
		{"changedfiles-empty", []string{cfPrefix + "/empty"}, []string{"q"}},
		{"changedfiles-unreadable", []string{cfPrefix + "/unreadable"}, []string{"0"}},
		{"changedfiles-mocks", []string{cfPrefix}, []string{"2", "0", "0"}},
	} {
		uitest.Golden(t, "play/"+tt.name, uitest.Core(), func(env term.Env) string {
			args := append(lookArgs(t, env), tt.args...)
			code, out, errs, unread := playGallery(tt.lines, args...)
			if code != exitOK || errs != "" || unread != 0 {
				t.Errorf("%s, %v: exit %d, stderr %q, %d lines unread", tt.name, args, code, errs, unread)
			}
			return out
		})
	}
}

// TestPlayChangedFilesIsTheListing: play draws each mock as the listing does.
func TestPlayChangedFilesIsTheListing(t *testing.T) {
	for _, m := range cfMocks() {
		code, out, errs, unread := playGallery([]string{"0"}, "-profile", "plain", cfPrefix+"/"+m.name)
		if code != exitOK || errs != "" || unread != 0 {
			t.Fatalf("%s: exit %d, stderr %q, %d lines unread", m.name, code, errs, unread)
		}
		drawn, err := m.draw(context.Background(), component.NewCtx(plainOff()))
		if err != nil {
			t.Fatal(err)
		}
		if rows, _, _ := strings.Cut(ansi.Strip(drawn), "\n   0) Return"); !strings.Contains(ansi.Strip(out), rows) {
			t.Errorf("%s: play does not hold the listing's screen:\n%s\nplay:\n%s", m.name, rows, out)
		}
	}
}

// TestChangedFilesUsage: the listing and play refuse a mock that is not one,
// and play what the screen does not take: status 2, nothing on stdout.
func TestChangedFilesUsage(t *testing.T) {
	for _, args := range [][]string{
		{cfPrefix, "nope"},
		{"play", cfPrefix + "/nope"},
		{"play", "-fail", "1", cfMainMock},
		{"play", "-sequence", "failure", cfMainMock},
	} {
		var out, errs bytes.Buffer
		code := run(args, func() *prompt.Reader { return noInput() }, offTerminal, &out, &errs)
		if code != exitUsage || out.Len() != 0 || errs.Len() == 0 {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out.String(), errs.String())
		}
	}
}
