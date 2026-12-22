package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/updates"
	"github.com/abbott/hardn/pkg/host/backup"
	"github.com/abbott/hardn/pkg/host/dns"
	"github.com/abbott/hardn/pkg/host/revert"
	"github.com/abbott/hardn/pkg/host/sshd"
	"github.com/abbott/hardn/pkg/host/sysctl"
	"github.com/abbott/hardn/pkg/host/ufw"
	"github.com/abbott/hardn/pkg/output"
	backupscreen "github.com/abbott/hardn/pkg/screens/backup"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/nav"
	"github.com/abbott/hardn/pkg/ui/screen"
	"github.com/abbott/hardn/pkg/ui/theme"
)

// The Backup screen on the simulated hosts (refactor plan slice 3, unit
// (c), next/s3-screen): hardn's Backup screen itself (pkg/screens/backup),
// drawn from each host's hardn.yml and backup directory through Backup's
// control, every change on the real engine, on the hosts the Backup mocks
// were drawn for, which it replaces (_internal/docs/engineering/engine/screen-backup.md). The
// main menu's 7 leads to it on the default host, as hardn's main menu 7
// runs it since next/s3-replace, under plan only too (-sequence dry-run);
// "play backup" is the menu of the hosts and "play backup/<host>" one.
// The restore of a run (_internal/docs/engineering/engine/control-restore.md)
// is hardn's own too, on the restore host, whose mock it replaces.

// backupPrefix names the Backup screen's hosts in play: "backup" is the
// menu of them and "backup/<host>" one.
const backupPrefix = "backup"

// backupMainHost is the host the main menu's 7 leads to.
const backupMainHost = backupPrefix + "/default"

// backupLinks lead from a menu mock's item to the Backup screen on a host,
// by the mock's name and the item's key, beside links: the main menu's 7,
// which opened Figma's 05-BACKUP frame (sub-menu/05-backup) until this
// unit, kept among the mocks as Figma's record.
var backupLinks = map[string]string{mainMenuMock + "/7": backupMainHost}

// figmaRecords are the mocks kept as Figma's record of a screen hardn now
// draws itself, by name, each with the item that leads to hardn's screen
// in its place: no item leads to them, and play starts at them by name
// ("play sub-menu/05-backup"), as -screens draws them.
var figmaRecords = map[string]string{"sub-menu/05-backup": mainMenuMock + "/7"}

func init() {
	// The elsewhere host's backup path is hardn's own state, as
	// /var/backups/hardn is: the record play ends with leaves its writes
	// out (stateDirs).
	stateDirs = append(stateDirs, elsewherePath)
}

// elsewherePath is the elsewhere host's backup path.
const elsewherePath = "/srv/backups/hardn"

// backupHost is one simulated host the Backup screen runs on.
type backupHost struct {
	// name is the host's, after backupPrefix: "default".
	name string
	// label and about are its item in the menu of the hosts.
	label, about string
	// note says what the host is.
	note string
	// host returns the simulated host, fresh, with its hardn.yml.
	host func() *fakeHost
	// env is hardn's environment, where the host models the session's login
	// (sshhost.go); nil applies as alice's (applySession).
	env map[string]string
}

// getenv looks up hardn's environment on the host.
func (bh backupHost) getenv(k string) string { return bh.env[k] }

// backupYML is hardn.yml with the backup keys as hardn.yml.example writes
// them (pkg/config embed.go), set to enabled and dir.
func backupYML(enabled bool, dir string) string {
	return fmt.Sprintf("username: alice\nenableBackups: %t               # Backup files before modifying them\nbackupPath: %q  # Path to store backups\n", enabled, dir)
}

// backupOn returns a Debian 13 host whose hardn.yml sets enabled and dir,
// with a /tmp anyone can write to, as Linux's is (its sticky bit no
// exception to Check: atomic.md §2.14).
func backupOn(enabled bool, dir string) func() *fakeHost {
	return func() *fakeHost {
		h := simulate(debian13Platform).withHardnYML(backupYML(enabled, dir))
		h.f.AddDir("/tmp", 0o777, 0, 0)
		return h
	}
}

// backupHosts are the hosts, in the menu's order: the mocks' seven, and the
// restore's.
func backupHosts() []backupHost {
	const deb = hostFQDN + " runs Debian 13. "
	return []backupHost{
		{name: "default", label: "Default", about: "Backups on, /var/backups/hardn", host: backupOn(true, backup.DefaultPath),
			note: deb + "hardn.yml keeps the defaults: backups on, in /var/backups/hardn, not made yet."},
		{name: "off", label: "Backups off", about: "enableBackups: false", host: backupOn(false, backup.DefaultPath),
			note: deb + "hardn.yml says enableBackups: false."},
		{name: "elsewhere", label: "Another path", about: elsewherePath, host: elsewhereHost,
			note: deb + "hardn.yml says backupPath: /srv/backups/hardn, a directory root made 0700."},
		{name: "unsafe", label: "Unsafe path", about: "/tmp/hardn-backups", host: backupOn(true, "/tmp/hardn-backups"),
			note: deb + "hardn.yml says backupPath: /tmp/hardn-backups, under /tmp, which anyone can write to."},
		{name: "relative", label: "Relative path", about: "backupPath: backups", host: backupOn(true, "backups"),
			note: deb + "hardn.yml says backupPath: backups, a relative path, as origin/main's Backup screen saves one."},
		{name: "readonly", label: "Read-only", about: "/var/backups read-only", host: readOnlyHost,
			note: deb + "/var/backups is on a read-only file system, which Check cannot see without writing."},
		{name: "runs", label: "Earlier runs", about: "Three changes backed up", host: runsHost,
			note: deb + "Three earlier changes were backed up to /var/backups/hardn: an SSH port, a DNS change, then a save with backups off."},
		{name: "restore", label: "Runs to restore", about: "Five changes backed up", host: restoreHost, env: raEnv,
			note: deb + "Five earlier changes were backed up: Run All, the firewall's profiles, a DNS change, a save, then root login turned off. george logged in by key, hardn through sudo."},
	}
}

// findBackupHost returns the host named name, after backupPrefix.
func findBackupHost(name string) (backupHost, bool) {
	i := slices.IndexFunc(backupHosts(), func(h backupHost) bool { return h.name == name })
	if i < 0 {
		return backupHost{}, false
	}
	return backupHosts()[i], true
}

// elsewhereHost is Debian 13 backing up to /srv/backups/hardn, made 0700
// by root.
func elsewhereHost() *fakeHost {
	h := backupOn(true, elsewherePath)()
	h.f.AddDir(elsewherePath, 0o700, 0, 0)
	return h
}

// readOnlyHost is Debian 13 whose /var/backups is on a read-only file
// system (fakeHost.readOnly).
func readOnlyHost() *fakeHost {
	h := backupOn(true, backup.DefaultPath)()
	h.readOnly = []string{"/var/backups"}
	return h
}

// The earlier runs' contents: hardn.yml and resolv.conf as they were,
// before the changes since, and hardn's sshd drop-in as the port change
// wrote it.
const (
	runOldYML  = "# hardn's configuration (" + hostFQDN + ")\nusername: alice\nnameservers:\n  - \"192.0.2.54\"\n"
	runOldDNS  = "# Generated by dhcpcd from eth0.dhcp\nsearch example.net\nnameserver 192.0.2.1\n"
	runNewDNS  = "# Generated by dhcpcd from eth0.dhcp\nsearch example.net\nnameserver 192.0.2.54\n"
	runDropIn  = "Port 2020\n"
	sshRunPath = sshd.HardnDropIn
)

// runFile is one file an earlier run backed up: its path, and its
// content and mode as they were, or absent, not there before the change.
type runFile struct {
	path, data string
	mode       backup.Perm
	absent     bool
}

// earlierRun is one run runsHost holds: its id and when, whether
// backups were on, and each file backed up.
type earlierRun struct {
	id      string
	at      time.Time
	enabled bool
	files   []runFile
	sets    []string // the settings of hardn.yml it changed
}

// earlierRuns are runsHost's runs: an SSH port change, which made
// hardn's sshd drop-in; a DNS change with backups on; then a change of
// hardn.yml with backups off, whose rollback backup was taken anyway.
func earlierRuns() []earlierRun {
	return []earlierRun{
		{id: "20261017T083000Z-9c0d1e2f", at: time.Date(2026, 10, 17, 8, 30, 0, 0, time.UTC), enabled: true,
			files: []runFile{{path: sshRunPath, absent: true}}},
		{id: "20261018T091500Z-1a2b3c4d", at: time.Date(2026, 10, 18, 9, 15, 0, 0, time.UTC), enabled: true,
			files: []runFile{{dns.ResolvConf, runOldDNS, 0o644, false}, {hardnYML, runOldYML, 0o600, false}}, sets: []string{"nameservers"}},
		{id: "20261019T143000Z-5e6f7a8b", at: time.Date(2026, 10, 19, 14, 30, 0, 0, time.UTC),
			files: []runFile{{hardnYML, runOldYML, 0o600, false}}, sets: []string{"nameservers"}},
	}
}

// runsHost is Debian 13 with backups on, whose /var/backups/hardn holds
// earlierRuns (seedRuns); resolv.conf lists the
// nameserver the DNS run's change set, and the drop-in the port change
// wrote is there.
func runsHost() *fakeHost {
	h := backupOn(true, backup.DefaultPath)()
	h.f.AddFile(dns.ResolvConf, []byte(runNewDNS), 0o644, 0, 0)
	h.f.AddFile(sshRunPath, []byte(runDropIn), 0o644, 0, 0)
	h.seedRuns(earlierRuns())
	return h
}

// The restore host's files, before and after its runs' changes.
const (
	restoreYMLOld = "# hardn's configuration (" + hostFQDN + ")\nusername: alice\nenableBackups: true\nnameservers:\n  - \"192.0.2.1\"\n"
	restoreYMLDNS = "# hardn's configuration (" + hostFQDN + ")\nusername: alice\nenableBackups: true\nnameservers:\n  - \"192.0.2.54\"\n"
	restoreYMLNow = "# hardn's configuration (" + hostFQDN + ")\nusername: alice\nenableBackups: false\nnameservers:\n  - \"192.0.2.54\"\n"
	restoreAuth   = sshAllowedHead + "PasswordAuthentication no\n"
	restoreRoot   = sshAllowedHead + "PermitRootLogin no\nPasswordAuthentication no\n"
)

// restoreRuns are restoreHost's runs: Run All, which made 00-hardn.conf, the
// kernel's settings, the firewall's profiles and automatic updates' file; the
// profiles again; a DNS change; backups turned off; then root login off.
func restoreRuns() []earlierRun {
	none := func(names ...string) (out []runFile) {
		for _, name := range names {
			out = append(out, runFile{path: name, absent: true})
		}
		return out
	}
	at := func(d, h, m int) time.Time { return time.Date(2026, 10, d, h, m, 0, 0, time.UTC) }
	return []earlierRun{
		{id: "20261017T083000Z-9c0d1e2f", at: at(17, 8, 30), enabled: true, files: none(sshRunPath, sysctl.File, ufw.ProfileFile, updates.HardnFile)},
		{id: "20261017T164500Z-2b3c4d5e", at: at(17, 16, 45), enabled: true, files: []runFile{{ufw.ProfileFile, "[web]\n", 0o644, false}}},
		{id: "20261018T091500Z-1a2b3c4d", at: at(18, 9, 15), enabled: true,
			files: []runFile{{dns.ResolvConf, runOldDNS, 0o644, false}, {hardnYML, restoreYMLOld, 0o600, false}}, sets: []string{"nameservers"}},
		{id: "20261019T143000Z-5e6f7a8b", at: at(19, 14, 30), enabled: true, files: []runFile{{hardnYML, restoreYMLDNS, 0o600, false}}, sets: []string{"enableBackups"}},
		{id: "20261020T080200Z-7a8b9c0d", at: at(20, 8, 2), files: []runFile{{sshRunPath, restoreAuth, 0o644, false}}},
	}
}

// restoreHost is the SSH screen's Debian 13 host (sshDebian13), as
// restoreRuns' changes left it, with a kernel to set (kernel).
func restoreHost() *fakeHost {
	h := sshPasswordLogin()
	h.f.AddFile(hardnYML, []byte(restoreYMLNow), 0o600, 0, 0)
	h.kernel(debian13Platform, []string{"eth0"}, false, map[string]int{"net.ipv4.conf.*.accept_redirects": 1})
	h.f.AddFile(dns.ResolvConf, []byte(runNewDNS), 0o644, 0, 0)
	h.sshFile(sshRunPath, restoreRoot, 0o644)
	h.f.AddDir("/etc/ufw/applications.d", 0o755, 0, 0)
	h.f.AddFile(ufw.ProfileFile, []byte("[web]\nports=443/tcp\n"), 0o644, 0, 0)
	h.f.AddDir("/etc/apt/apt.conf.d", 0o755, 0, 0)
	h.f.AddFile(updates.HardnFile, []byte("APT::Periodic::Unattended-Upgrade \"1\";\n"), 0o644, 0, 0)
	h.f.AddFile(sysctl.File, []byte(sysctl.Header+"# before: net.ipv4.conf.all.accept_redirects = 1\nnet.ipv4.conf.all.accept_redirects = 0\n"), 0o644, 0, 0)
	h.f.AddFile(sysctl.ProcPath("net.ipv4.conf.all.accept_redirects"), []byte("0\n"), 0o644, 0, 0)
	h.seedRuns(restoreRuns())
	return h.withLog("publickey", "george", 1)
}

// seedRuns makes /var/backups/hardn hold runs, each as pkg/host/backup writes
// a run (runFiles), its copies 0600 and its directory 0700, root's.
func (h *fakeHost) seedRuns(runs []earlierRun) {
	h.f.AddDir(backup.DefaultPath, 0o700, 0, 0)
	for _, r := range runs {
		dir := path.Join(backup.DefaultPath, r.id)
		h.f.AddDir(dir, 0o700, 0, 0)
		for name, data := range runFiles(r) {
			h.f.AddFile(path.Join(dir, name), data, 0o600, 0, 0)
		}
	}
}

// runFiles are the files of run r's directory, by name: each copy,
// numbered as Run.Backup numbers it, and manifest.json, a backup.Manifest
// marshalled as Run.save writes it, with r's time as its creation time.
func runFiles(r earlierRun) map[string][]byte {
	m := backup.Manifest{SchemaVersion: backup.SchemaVersion, RunID: r.id, Created: r.at, BackupsEnabled: r.enabled, Entries: []backup.Entry{}}
	files := map[string][]byte{}
	for i, f := range r.files {
		e := backup.Entry{Seq: i + 1, Path: f.path, Kind: backup.KindAbsent, RollbackRequired: true, TakenAnyway: !r.enabled}
		if !f.absent {
			sum := sha256.Sum256([]byte(f.data))
			e.Kind = backup.KindFile
			e.File = &backup.Content{Backup: fmt.Sprintf("%04d-%s", i+1, path.Base(f.path)), Mode: f.mode, Size: int64(len(f.data)), SHA256: hex.EncodeToString(sum[:])}
			files[e.File.Backup] = []byte(f.data)
		}
		if f.path == hardnYML {
			e.Settings = r.sets
		}
		m.Entries = append(m.Entries, e)
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		panic(err) // not reached: a Manifest marshals
	}
	files[backup.ManifestName] = append(b, '\n')
	return files
}

// backupStart returns the hosts' menu or the host that args name
// ("backup", "backup/<host>"), and whether they name one; an error for a
// host that is not one.
func backupStart(args []string) (string, bool, error) {
	if len(args) != 1 || (args[0] != backupPrefix && !strings.HasPrefix(args[0], backupPrefix+"/")) {
		return "", false, nil
	}
	if name := strings.TrimPrefix(args[0], backupPrefix+"/"); args[0] != backupPrefix {
		if _, ok := findBackupHost(name); !ok {
			var names []string
			for _, h := range backupHosts() {
				names = append(names, backupPrefix+"/"+h.name)
			}
			return "", false, fmt.Errorf("no backup host %q; the hosts are %s", args[0], strings.Join(names, ", "))
		}
	}
	return args[0], true, nil
}

// backupHostMenu is the menu of the Backup screen's hosts: the sub-menu
// layout, an item per host.
func backupHostMenu() screen.SubMenu {
	var items []component.MenuItem
	for i, h := range backupHosts() {
		items = append(items, component.MenuItem{Key: fmt.Sprint(i + 1), Label: h.label, Description: h.about})
	}
	return screen.SubMenu{
		Title:   component.TitleBar{Title: "Backup hosts"},
		Heading: "Select an option",
		Menu:    component.Menu{Items: items, Exit: component.MenuItem{Key: "0", Label: "Return"}},
		Prompt:  "Option",
	}
}

// openBackup returns the action that opens what name names: the hosts'
// menu for backupPrefix alone, the Backup screen on one host for
// "backup/<host>".
func (s *session) openBackup(name string) func() error {
	if bh, ok := findBackupHost(strings.TrimPrefix(name, backupPrefix+"/")); ok && name != backupPrefix {
		return func() error { return s.backupScreen(context.Background(), bh, bh.host()) }
	}
	return func() error {
		vm, all := backupHostMenu(), backupHosts()
		menu := nav.Menu{Exit: vm.Menu.Exit}
		for i, it := range vm.Menu.Items {
			bh := all[i]
			menu.Options = append(menu.Options, nav.Option{Item: it, Action: func() error { return s.backupScreen(context.Background(), bh, bh.host()) }})
		}
		return s.p.Run(func() nav.Screen { return vm.Screen(s.p.Ctx, menu) })
	}
}

// writeNote writes the note on what play runs, titled title, set apart as
// a scenario's is (runScenario).
func (s *session) writeNote(title, note string) error {
	if s.quiet {
		return nil
	}
	c, gap := s.p.Ctx, strings.Repeat("\n", theme.SectionGap)
	text := component.Callout{Kind: component.MessageInfo, Title: title, Body: []string{note}}.Render(c) + "\n" + gap
	if s.p.In.Asked() {
		text = gap + strings.TrimSuffix(text, gap)
	}
	_, err := io.WriteString(s.p.Out, text)
	return err
}

// backupScreen runs the Backup screen on h, bh's host, until the user goes
// back from it: its note above it; hardn.yml read as hardn reads it
// (config.Read); each change's engine the gallery's, over the host as the
// engine reaches it, its backups hardn.yml's as the screen was opened, as
// cmd/hardn's are assembled once per visit (engineOptions), with the
// gallery's hold, its apply recorded for the end of play. A dry run when
// play plays the dry-run sequence.
func (s *session) backupScreen(ctx context.Context, bh backupHost, h *fakeHost) error {
	sys, title := h.system(), backupPrefix+"/"+bh.name
	cfg, err := config.Read(ctx, sys, hardnYML)
	if err != nil {
		return fmt.Errorf("%s: %w", title, err)
	}
	if err := s.writeNote(title, bh.note); err != nil {
		return err
	}
	settings, sess := cfg.BackupSettings(), applySession
	if bh.env != nil {
		read, _ := revert.ReadSession(ctx, sys, bh.getenv, applyPID)
		sess = sshEngineSession(read)
	}
	var rec *recorder
	return backupscreen.Run(ctx, backupscreen.Options{
		Prompter: s.p, System: sys, Config: cfg, Getenv: bh.getenv, DryRun: s.sequence == "dry-run",
		LogPath: output.LegacyLogPath, Now: clock,
		NewEngine: func(progress func(engine.Event)) *engine.Engine {
			r := &recorder{host: h, f: h.f, title: title}
			rec = r
			r.begin()
			return engine.New(sys, engine.Options{
				Revert:   revert.Options{Now: clock, Hardn: galleryHardn},
				Session:  sess,
				Backups:  settings,
				Hold:     s.hold,
				PID:      applyPID,
				Progress: func(ev engine.Event) { r.event(ev); progress(ev) },
			})
		},
		Ran: func(run output.Run) {
			rec.end()
			rec.setPlan(run.Plan)
			rec.failedWith(run.Err)
			s.mu.Lock() // the change's own engine, not the one a restore's plan before asking makes
			s.engineRuns = append(s.engineRuns, rec)
			s.mu.Unlock()
		},
	})
}
