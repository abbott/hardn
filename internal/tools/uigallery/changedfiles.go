package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/revert"
	"github.com/abbott/hardn/pkg/screens/changedfiles"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/nav"
)

// The Changed Files screen's mocks (_internal/docs/engineering/engine/files-ledger.md):
// the Configuration group's item, the files hardn created or edited, read
// from a simulated host's /var/lib/hardn/files.json by the real reader
// (revert.ReadFiles) and drawn by the real screen's mapping
// (changedfiles.View). "uigallery changedfiles" lists them and "play
// changedfiles" runs hardn's screen (pkg/screens/changedfiles) on them; the
// Configuration group's mock leads to cfMainMock.

// cfPrefix names the listing, its goldens and play's screens.
const cfPrefix = "changedfiles"

// cfMainMock is the mock the Configuration group's Changed Files leads to.
const cfMainMock = cfPrefix + "/rows"

// cfLabel is the source label every mock's note opens with.
const cfLabel = "Proposed: no Figma frame."

// cfMock is one host's files list.
type cfMock struct {
	// name is the mock's, after cfPrefix; label and about its item in play's
	// menu of the mocks; note what it shows.
	name, label, about, note string
	// list is the file's content; nil, no file.
	list []byte
}

// cfRows is a host's list after a few runs (synthetic values): files from
// most areas, several under one name, one name in both sections, a path too
// long for its line cut at its head, and a file put back, which the screen
// leaves out.
func cfRows() []byte {
	when := time.Date(2026, 11, 19, 9, 30, 0, 0, time.UTC)
	const id = "20261119T093000Z-1a2b3c4d"
	sum := func(c byte) string { return strings.Repeat(string(c), 64) }
	row := func(path, control string) revert.FileRow {
		return revert.FileRow{Path: path, Control: control, How: revert.HowCreated, Time: when, SHA256: sum('a'), PlanID: id}
	}
	edited := func(path, control string, back bool) revert.FileRow {
		r := revert.FileRow{Path: path, Control: control, How: revert.HowEdited, Time: when, SHA256: sum('b'), Before: sum('c'), PlanID: id}
		if back {
			r.SHA256, r.Removed = "", true
		}
		return r
	}
	_, data, err := revert.EncodeFiles(revert.Options{}, revert.FileList{SchemaVersion: revert.FilesVersion, Files: []revert.FileRow{
		row("/etc/apt/apt.conf.d/52hardn-auto-upgrades", "updates.auto"),
		edited("/etc/chrony/chrony.conf", "time.sync", false),
		row("/etc/chrony/sources.d/hardn.sources", "time.sync"),
		edited("/etc/chrony/sources.d/ubuntu-ntp-pools.sources", "time.sync", true),
		row("/etc/rsyslog.d/60-hardn-forward.conf", "logs.forward"),
		row("/etc/ssh/sshd_config.d/00-hardn.conf", "ssh.listen"),
		row("/etc/sudoers.d/hardn-grant-george", "users.admin"),
		row("/etc/sysctl.d/90-hardn.conf", "kernel.settings"),
		row("/etc/ufw/applications.d/hardn", "firewall.incoming"),
		row("/home/build-automation-service-account-01/.ssh/authorized_keys", "users.admin"),
		row("/home/george/.ssh/authorized_keys", "users.admin"),
	}})
	if err != nil {
		panic(err) // the mock's own list
	}
	return data
}

// cfMocks are the mocks, in the listing's order.
func cfMocks() []cfMock {
	return []cfMock{
		{name: "rows", label: "Files", about: "A host after a few runs", list: cfRows(),
			note: "Created by hardn, then Edited by hardn: each area that last wrote a file once per section, in the main menu's order, its files under it. A path too wide for its line keeps its end. A file hardn put back as it was is left out."},
		{name: "empty", label: "No files", about: "hardn has changed nothing yet",
			note: "No files list yet: hardn has not created or edited a file on this host."},
		{name: "unreadable", label: "Unreadable", about: "The list can't be read", list: []byte("{\"schemaVersion\": 1, \"files\": [\n"),
			note: "The files list is cut short: the screen says it can't read it, and hardn leaves the file as it is."},
	}
}

// findCFMock returns the mock named name, after cfPrefix.
func findCFMock(name string) (cfMock, bool) {
	for _, m := range cfMocks() {
		if m.name == name {
			return m, true
		}
	}
	return cfMock{}, false
}

// host is the mock's host: the state directory, root's, 0700, holding the
// mock's list where it has one.
func (m cfMock) host() *hostfake.System {
	f := hostfake.New(host.Options{})
	f.AddDir("/var/lib", 0o755, 0, 0)
	f.AddDir(revert.DefaultDir, 0o700, 0, 0)
	if m.list != nil {
		f.AddFile(revert.FilesPath(revert.Options{}), m.list, 0o600, 0, 0)
	}
	return f
}

// draw is the mock's screen, as hardn reads and maps it.
func (m cfMock) draw(ctx context.Context, c component.Ctx) (string, error) {
	l, err := revert.ReadFiles(ctx, m.host(), revert.Options{})
	return changedfiles.View(l, err, revert.FilesPath(revert.Options{})).SubMenu().Render(c), nil
}

// openChangedFiles returns the action that opens what name names: the mocks'
// menu for cfPrefix alone, the screen on one mock for "changedfiles/<mock>".
func (s *session) openChangedFiles(name string) func() error {
	if m, ok := findCFMock(strings.TrimPrefix(name, cfPrefix+"/")); ok && name != cfPrefix {
		return func() error { return s.cfScreen(context.Background(), m) }
	}
	return func() error {
		menu := hostsMenu("Changed Files hosts", func(add func(label, about string, action func() error)) {
			for _, m := range cfMocks() {
				add(m.label, m.about, func() error { return s.cfScreen(context.Background(), m) })
			}
		})
		return s.p.Run(func() nav.Screen { return menu.vm.Screen(s.p.Ctx, menu.menu) })
	}
}

// cfScreen runs hardn's Changed Files screen on m's host until the user goes
// back from it: its note above it. Nothing is written or run; the plan-only
// sequence draws the same screen, as Options has no mode.
func (s *session) cfScreen(ctx context.Context, m cfMock) error {
	if err := s.writeNote(cfPrefix+"/"+m.name, m.note); err != nil {
		return err
	}
	return changedfiles.Run(ctx, changedfiles.Options{Prompter: s.p, System: m.host()})
}

// cfStart returns the mocks' menu, or the mock, that args name
// ("changedfiles", "changedfiles/<mock>"), and whether they name one; an
// error for a mock that is not one.
func cfStart(args []string) (string, bool, error) {
	if len(args) != 1 || (args[0] != cfPrefix && !strings.HasPrefix(args[0], cfPrefix+"/")) {
		return "", false, nil
	}
	if name := strings.TrimPrefix(args[0], cfPrefix+"/"); args[0] != cfPrefix {
		if _, ok := findCFMock(name); !ok {
			var names []string
			for _, m := range cfMocks() {
				names = append(names, cfPrefix+"/"+m.name)
			}
			return "", false, fmt.Errorf("no changedfiles mock %q; the mocks are %s", args[0], strings.Join(names, ", "))
		}
	}
	return args[0], true, nil
}

// cfNote is play's note for the Changed Files screen.
const cfNote = "Play mode: hardn's Changed Files screen (pkg/screens/changedfiles), proposed with no Figma frame, on a files list read by the real reader (pkg/host/revert) from a simulated host. " +
	"It only reads. Nothing on this machine changes or is read."

// cfListMocks are the listing's mocks: each mock's screen.
func cfListMocks() []listMock {
	var out []listMock
	for _, m := range cfMocks() {
		out = append(out, listMock{name: m.name, note: m.note, draw: m.draw})
	}
	return out
}

// cfUsage is the listing's usage line.
const cfUsage = "usage: go run ./internal/tools/uigallery changedfiles [flags] [mock | all]..."

// cfListing is the Changed Files listing.
var cfListing = listing{prefix: cfPrefix, usage: cfUsage, label: cfLabel, mocks: cfListMocks}
