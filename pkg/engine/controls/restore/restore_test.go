package restore_test

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/dns"
	"github.com/abbott/hardn/pkg/engine/controls/restore"
	"github.com/abbott/hardn/pkg/engine/controls/updates"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/backup"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/revert"
	"github.com/abbott/hardn/pkg/output"
	"github.com/abbott/hardn/pkg/screens/screenkit"
)

// Every host is hostfake's, on a Debian 13 without systemd-resolved, whose
// resolv.conf is a plain file, so that a DNS restore is files alone and the
// only command run asks for systemd-resolved. What each
// area does with its own files is tested with that area's host model (each
// control's restore_test.go).

const (
	yml     = "/etc/hardn/hardn.yml"
	resolv  = "/etc/resolv.conf"
	aptFile = updates.HardnFile
	profile = "/etc/ufw/applications.d/hardn"
	old     = "# dhcp\nnameserver 192.0.2.1\n"
	set     = "# dhcp\nnameserver 192.0.2.54\n"

	asksResolved = "systemctl is-active systemd-resolved.service"
)

var now = time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)

// box is a fake host whose runs a test writes as the engine writes them.
type box struct {
	t *testing.T
	f *hostfake.System
	n int
}

func newBox(t *testing.T) *box {
	b := &box{t: t, f: hostfake.New(host.Options{})}
	for _, d := range []string{"/etc/hardn", "/var/lib", "/var/backups", "/var/log", "/run", "/etc/apt/apt.conf.d", "/etc/ufw/applications.d"} {
		b.f.AddDir(d, 0o755, 0, 0)
	}
	b.f.Handler = func(argv []string, _ []byte) hostfake.Response {
		if strings.Join(argv, " ") == asksResolved {
			return hostfake.Response{Stdout: "inactive\n", ExitCode: 3}
		}
		return hostfake.Response{Err: hostfake.ErrUnscripted}
	}
	return b
}

// change is one change of hardn's: files, by path, as it leaves them, "" for
// none, the ones it finds backed up first, in a run of its own, each a day
// after the last; of hardn.yml, the run records the settings that differ, as
// steps.PlanSave has it. It returns the run's id.
func (b *box) change(files map[string]string) string {
	b.t.Helper()
	b.n++
	id := fmt.Sprintf("202610%02dT090000Z-0000000%d", b.n, b.n)
	r, err := backup.Open(b.f, backup.Settings{Path: backup.DefaultPath, Enabled: true}, id)
	if err != nil {
		b.t.Fatal(err)
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if _, err := r.Backup(context.Background(), name, backup.RollbackRequired); err != nil {
			b.t.Fatal(err)
		}
		if name == yml {
			then, err := config.Parse([]byte(b.content(yml)))
			if err != nil {
				b.t.Fatal(err)
			}
			after, err := config.Parse([]byte(files[yml]))
			if err != nil {
				b.t.Fatal(err)
			}
			keys, err := config.Changed(then, after)
			if err != nil {
				b.t.Fatal(err)
			}
			if err := r.Sets(context.Background(), yml, keys); err != nil {
				b.t.Fatal(err)
			}
		}
		b.put(name, files[name])
	}
	return id
}

// laterSaid is what the plan of run id's restore says of later changes.
func (b *box) laterSaid(id string) string {
	b.t.Helper()
	_, p, _, _ := b.plan(id)
	if p.Err() != nil {
		b.t.Fatal(p.Err())
	}
	var got []string
	for _, c := range p.Changes {
		for _, f := range c.Findings {
			if f.Code == restore.CodeLater {
				got = append(got, f.Detail)
			}
		}
	}
	return strings.Join(got, "|")
}

func (b *box) put(name, data string) {
	if data == "" {
		_ = b.f.Remove(context.Background(), name)
		return
	}
	b.f.AddFile(name, []byte(data), 0o644, 0, 0)
}

func (b *box) content(name string) string {
	e, _ := b.f.Entry(name)
	return string(e.Data)
}

// plan plans the restore of run id with hardn.yml as it is now.
func (b *box) plan(id string) (*engine.Engine, *engine.Plan, *config.Config, *restore.Found) {
	b.t.Helper()
	ctx, cfg := context.Background(), config.DefaultConfig()
	if _, ok := b.f.Entry(yml); ok {
		var err error
		if cfg, err = config.Read(ctx, b.f, yml); err != nil {
			b.t.Fatal(err)
		}
	}
	e := engine.New(b.f, engine.Options{
		Revert: revert.Options{Now: func() time.Time { return now }, Hardn: "/usr/local/bin/hardn"},
		Detect: func(context.Context, host.System) (detect.Facts, error) {
			return detect.Facts{Platform: detect.Platform{Distro: detect.DistroDebian, Version: "13", Support: detect.Supported}, Init: detect.Init{Kind: detect.Systemd, Running: detect.Yes}, Container: detect.Container{Detected: detect.No}}, nil
		},
		Hold: func() func() { return func() {} }, PID: 5000, Backups: cfg.BackupSettings(),
	})
	found, before := &restore.Found{}, len(b.f.Runs())
	p, err := e.Plan(ctx, []engine.Control{restore.Files{Dir: backup.DefaultPath, Run: id, Found: found}}, cfg)
	if err != nil {
		b.t.Fatal(err)
	}
	for _, argv := range b.f.Runs()[before:] {
		if got := strings.Join(argv, " "); got != asksResolved {
			b.t.Errorf("planning ran %s", got)
		}
	}
	return e, p, cfg, found
}

// apply plans and applies the restore of run id.
func (b *box) apply(id string) (engine.Result, *config.Config) {
	b.t.Helper()
	e, p, cfg, _ := b.plan(id)
	if p.Err() != nil {
		b.t.Fatal(p.Err())
	}
	res, err := e.Apply(context.Background(), p)
	if err != nil {
		b.t.Fatal(err)
	}
	return res, cfg
}

func (b *box) refused(id, code, words string) {
	b.t.Helper()
	before := len(b.f.Calls())
	_, p, _, _ := b.plan(id)
	if len(p.Refused) == 0 {
		b.t.Fatalf("not refused; %d changes", len(p.Changes))
	}
	if got := output.CodeOf(p.Refused[0]); got != code {
		b.t.Errorf("refused %s, want %s: %v", got, code, p.Refused[0])
	}
	if got := screenkit.RefusalWords(p.Refused[0]); got != words {
		b.t.Errorf("said\n %q\nwant\n %q", got, words)
	}
	for _, c := range b.f.Calls()[before:] {
		if strings.HasPrefix(c.Op, "write") && !strings.HasPrefix(c.Path, "/run/hardn") {
			b.t.Errorf("wrote %v", c)
		}
	}
}

func headings(p *engine.Plan) []string {
	var out []string
	for _, c := range p.Changes {
		out = append(out, c.Heading())
	}
	return out
}

func conf(lines ...string) string { return "# mine\n" + strings.Join(lines, "\n") + "\n" }

// TestHardnYML: hardn.yml gets back the settings the run records its change
// set, and no other: a later change of another setting, and the comments,
// stay. The configuration the engine planned with holds what was saved.
func TestHardnYML(t *testing.T) {
	const on, off = "enableBackups: true  # keep", "enableBackups: false  # keep"
	b := newBox(t)
	b.put(resolv, old)
	b.put(yml, conf(on, `nameservers: ["192.0.2.1"]`))
	dnsRun := b.change(map[string]string{resolv: set, yml: conf(on, `nameservers: ["192.0.2.54"]`)})
	b.change(map[string]string{yml: conf(off, `nameservers: ["192.0.2.54"]`)})
	_, p, _, _ := b.plan(dnsRun)
	if got, want := headings(p), []string{"Restore hardn.yml", "Restore resolv.conf"}; !slices.Equal(got, want) {
		t.Errorf("planned %q, want %q", got, want)
	}
	if len(p.Changes[0].Findings) != 0 {
		t.Errorf("a later change of another setting is said to be undone: %v", p.Changes[0].Findings)
	}
	res, cfg := b.apply(dnsRun)
	if got, want := b.content(yml), conf(off, `nameservers: ["192.0.2.1"]`); got != want {
		t.Errorf("hardn.yml is\n%s\nwant\n%s", got, want)
	}
	if b.content(resolv) != old {
		t.Errorf("resolv.conf is\n%s", b.content(resolv))
	}
	if e, _ := b.f.Entry(yml); !cfg.LoadedFrom(e.Data) || cfg.EnableBackups || !slices.Equal(cfg.Nameservers, []string{"192.0.2.1"}) {
		t.Errorf("the configuration holds backups %t, nameservers %q", cfg.EnableBackups, cfg.Nameservers)
	}
	b.apply(res.ID)
	if got, want := b.content(yml), conf(off, `nameservers: ["192.0.2.54"]`); got != want {
		t.Errorf("the restore undone:\n%s\nwant\n%s", got, want)
	}
}

// TestBackupPath: the restore of a change of the backup path is backed up
// under the path it gives back, as that change was under its own.
func TestBackupPath(t *testing.T) {
	b := newBox(t)
	b.f.AddDir("/srv/backups", 0o755, 0, 0)
	b.put(yml, conf("backupPath: /srv/backups/hardn"))
	id := b.change(map[string]string{yml: conf("backupPath: " + backup.DefaultPath)})
	res, _ := b.apply(id)
	if want := "/srv/backups/hardn/" + res.ID; res.Backup == nil || res.Backup.Dir != want {
		t.Errorf("backed up in %+v, want %s", res.Backup, want)
	}
	// One others can change is refused, as a change to it is.
	b = newBox(t)
	b.f.AddDir("/tmp", fs.ModeSticky|0o777, 0, 0)
	b.put(yml, conf("backupPath: /tmp/hardn-backups"))
	id = b.change(map[string]string{yml: conf("backupPath: " + backup.DefaultPath)})
	b.refused(id, "UNSAFE_DIRECTORY", "Others can change /tmp, so backups can't go in /tmp/hardn-backups.")
}

// TestLater: the plan says how many later changes of the same files, or of the
// same setting, it undoes too; once, on its first change.
func TestLater(t *testing.T) {
	b := newBox(t)
	b.put(resolv, old)
	b.put(yml, conf("enableBackups: true"))
	first := b.change(map[string]string{resolv: set})
	b.change(map[string]string{resolv: "nameserver 192.0.2.55\n"})
	b.change(map[string]string{profile: "[web]\n"})
	b.change(map[string]string{resolv: "nameserver 192.0.2.56\n"})
	want := func(id, words string) {
		t.Helper()
		if got := b.laterSaid(id); got != words {
			t.Errorf("%s: said %q, want %q", id, got, words)
		}
	}
	want(first, "Also undoes 2 later changes to these files")
	want("20261002T090000Z-00000002", "Also undoes 1 later change to these files")
	want("20261004T090000Z-00000004", "")
	offRun := b.change(map[string]string{yml: conf("enableBackups: false")})
	b.change(map[string]string{yml: conf("enableBackups: true", "checkReleases: true")})
	b.change(map[string]string{yml: conf("enableBackups: false", "checkReleases: true")})
	want(offRun, "Also undoes 2 later changes to these files")
}

// TestHardnYMLAlone: which settings are the run's does not hang on the other
// runs, nor on the file's edits since: a later run gone, unread or damaged,
// or a setting changed by hand, leaves every setting but the run's as it is.
func TestHardnYMLAlone(t *testing.T) {
	dir := func(id string) string { return backup.DefaultPath + "/" + id }
	servers := func(s string) string { return `nameservers: ["` + s + `"]` }
	for _, tt := range []struct {
		name string
		edit func(b *box, later string)
	}{
		{"every run there", func(*box, string) {}},
		{"a later run deleted", func(b *box, later string) { _ = b.f.RemoveAll(context.Background(), dir(later)) }},
		{"a later run unread", func(b *box, later string) { b.f.AddFile(dir(later)+"/manifest.json", []byte("{"), 0o600, 0, 0) }},
		{"a later copy damaged", func(b *box, later string) { b.f.AddFile(dir(later)+"/0001-hardn.yml", []byte("x"), 0o600, 0, 0) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := newBox(t)
			b.put(resolv, old)
			b.put(yml, conf(servers("192.0.2.1"), "enableBackups: false"))
			id := b.change(map[string]string{resolv: set, yml: conf(servers("192.0.2.54"), "enableBackups: false")})
			b.put(yml, conf(servers("192.0.2.54"), "enableBackups: true")) // by hand
			later := b.change(map[string]string{yml: conf(servers("192.0.2.54"), "enableBackups: true", "checkReleases: true")})
			b.change(map[string]string{yml: conf(servers("192.0.2.54"), "enableBackups: true", "checkReleases: true", "statusGroup: ops")})
			tt.edit(b, later)
			if got := b.laterSaid(id); got != "" {
				t.Errorf("said %q", got)
			}
			b.apply(id)
			if got, want := b.content(yml), conf(servers("192.0.2.1"), "enableBackups: true", "checkReleases: true", "statusGroup: ops"); got != want {
				t.Errorf("hardn.yml is\n%s\nwant\n%s", got, want)
			}
		})
	}
}

// TestNoRootLine: the restore of the change that gave hardn.yml its
// permitRootLogin takes the line out again: "no" would ask for root login off.
func TestNoRootLine(t *testing.T) {
	b := newBox(t)
	b.put(yml, conf("enableBackups: true"))
	id := b.change(map[string]string{yml: conf("enableBackups: true", `permitRootLogin: "prohibit-password"`)})
	_, cfg := b.apply(id)
	if got, want := b.content(yml), conf("enableBackups: true"); got != want {
		t.Errorf("hardn.yml is\n%s\nwant\n%s", got, want)
	}
	if r, asked := cfg.RootLoginAsked(); asked {
		t.Errorf("the configuration asks for %q", r)
	}
}

// TestNoRecord: a run that does not say which settings changed leaves
// hardn.yml, named beside what is restored, refused alone.
func TestNoRecord(t *testing.T) {
	b := newBox(t)
	b.put(resolv, old)
	b.put(yml, conf("enableBackups: true"))
	run := func(id string, names ...string) {
		r, err := backup.Open(b.f, backup.Settings{Path: backup.DefaultPath}, id)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			if _, err := r.Backup(context.Background(), name, backup.RollbackRequired); err != nil {
				t.Fatal(err)
			}
		}
	}
	run("20261001T090000Z-00000001", resolv, yml)
	run("20261002T090000Z-00000002", yml)
	b.put(resolv, set)
	b.put(yml, conf("enableBackups: false"))
	_, p, _, found := b.plan("20261001T090000Z-00000001")
	if p.Err() != nil || !slices.Equal(headings(p), []string{"Restore resolv.conf"}) || !slices.Equal(found.Left, []string{"hardn.yml"}) {
		t.Errorf("%v, planned %q, left %q", p.Err(), headings(p), found.Left)
	}
	b.refused("20261002T090000Z-00000002", "BACKUP_NOT_RESTORED", "hardn.yml isn't restored from this backup: it doesn't say which settings changed.")
}

// TestLaterRolledBack: a later change that left the file as it found it, one
// rolled back, is not one the restore undoes.
func TestLaterRolledBack(t *testing.T) {
	b := newBox(t)
	b.put(resolv, old)
	id := b.change(map[string]string{resolv: set})
	b.change(map[string]string{resolv: "nameserver 192.0.2.55\n"})
	b.put(resolv, set)
	if got := b.laterSaid(id); got != "" {
		t.Errorf("said %q", got)
	}
	b.change(map[string]string{resolv: "nameserver 192.0.2.56\n"})
	if got := b.laterSaid(id); got != "Also undoes 1 later change to these files" {
		t.Errorf("said %q", got)
	}
}

// TestLeft: what a run never restores is left, and named, beside what it
// does; hardn.yml's setting for automatic updates stays with them.
func TestLeft(t *testing.T) {
	record, err := revert.RecordPath(revert.Options{}, updates.ID)
	if err != nil {
		t.Fatal(err)
	}
	b := newBox(t)
	b.f.AddDir("/var/lib/hardn/controls", 0o700, 0, 0)
	b.put(resolv, old)
	b.put(yml, conf("enableAutoUpdates: false", `nameservers: ["192.0.2.1"]`))
	id := b.change(map[string]string{resolv: set, aptFile: "on\n", profile: "[web]\n", record: "{}\n", "/etc/other.conf": "x\n",
		"/var/lib/hardn/files.json": "{}\n", yml: conf("enableAutoUpdates: true", `nameservers: ["192.0.2.54"]`)})
	_, p, _, found := b.plan(id)
	if got, want := found.Left, []string{"Firewall", "Auto Updates", "/etc/other.conf"}; p.Err() != nil || !slices.Equal(got, want) {
		t.Fatalf("%v, left %q, want %q", p.Err(), got, want)
	}
	b.apply(id)
	if got, want := b.content(yml), conf("enableAutoUpdates: true", `nameservers: ["192.0.2.1"]`); got != want {
		t.Errorf("hardn.yml is\n%s\nwant\n%s", got, want)
	}
	if b.content(aptFile) != "on\n" || b.content(profile) != "[web]\n" || b.content(record) != "{}\n" || b.content("/etc/other.conf") != "x\n" {
		t.Error("a file that is left was changed")
	}
}

// TestRefusals: a run that is gone or holds only what is left, a copy that is
// damaged or gone, and a symlink on one side alone, each in its words, with
// nothing written.
func TestRefusals(t *testing.T) {
	ctx := context.Background()
	b := newBox(t)
	b.put(resolv, old)
	b.refused("20261001T090000Z-0000000f", "BACKUP_RUN_GONE", "This backup isn't there any more.")
	b.refused(b.change(map[string]string{profile: "[web]\n"}), "BACKUP_NOT_RESTORED", "Firewall isn't restored from a backup: its rules aren't in it. Change them in Firewall.")
	b.refused(b.change(map[string]string{aptFile: "on\n"}), "BACKUP_NOT_RESTORED", "Auto Updates isn't restored from a backup. Turn it on or off in Auto Updates.")
	b.put(yml, conf("enableAutoUpdates: false"))
	b.refused(b.change(map[string]string{aptFile: "off\n", yml: conf("enableAutoUpdates: true")}), "BACKUP_NOT_RESTORED", "Auto Updates isn't restored from a backup. Turn it on or off in Auto Updates.")
	b.refused(b.change(map[string]string{"/etc/other.conf": "x\n"}), "BACKUP_NOT_RESTORED", "/etc/other.conf isn't restored from a backup.")

	id := b.change(map[string]string{resolv: set})
	copied := backup.DefaultPath + "/" + id + "/0001-resolv.conf"
	damaged := "The copy of /etc/resolv.conf in this backup is damaged, so nothing in it can be restored."
	b.f.AddFile(copied, []byte("other\n"), 0o600, 0, 0)
	b.refused(id, "BACKUP_CORRUPT", damaged)
	_ = b.f.Remove(ctx, copied)
	b.refused(id, "BACKUP_CORRUPT", damaged)

	b = newBox(t)
	b.put(resolv, old)
	id = b.change(map[string]string{resolv: set})
	b.put(resolv, "")
	b.f.AddSymlink(resolv, "../run/systemd/resolve/stub-resolv.conf")
	b.refused(id, "BACKUP_CHANGED", "/etc/resolv.conf is a link to ../run/systemd/resolve/stub-resolv.conf now, and wasn't in this backup, so it can't be restored.")

	b = newBox(t)
	b.f.AddDir("/etc/dns", 0o755, 0, 0)
	b.put("/etc/dns/resolv.conf", old)
	b.f.AddSymlink(resolv, "dns/resolv.conf")
	r, err := backup.Open(b.f, backup.Settings{Path: backup.DefaultPath}, "20261001T090000Z-00000001")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Backup(ctx, resolv, backup.RollbackRequired); err != nil {
		t.Fatal(err)
	}
	_ = b.f.Remove(ctx, resolv)
	b.put(resolv, set)
	b.refused("20261001T090000Z-00000001", "BACKUP_CHANGED", "/etc/resolv.conf was a link to dns/resolv.conf and isn't now. Put the link back, then try again.")
}

// TestSame: a run whose files are all as they were plans nothing.
func TestSame(t *testing.T) {
	b := newBox(t)
	b.put(resolv, old)
	b.put(yml, conf("enableBackups: true"))
	id := b.change(map[string]string{resolv: set, yml: conf("enableBackups: false")})
	b.put(resolv, old)
	b.put(yml, conf("enableBackups: true"))
	if _, p, _, _ := b.plan(id); p.Err() != nil || !p.Empty() {
		t.Errorf("%v, planned %q", p.Err(), headings(p))
	}
}

// TestListed: a file put back stays its area's in the files list, and one
// back as it was before hardn is off it.
func TestListed(t *testing.T) {
	b := newBox(t)
	b.put(resolv, old)
	id := b.change(map[string]string{resolv: set})
	res, _ := b.apply(id)
	rows := func() []revert.FileRow {
		l, err := revert.ReadFiles(context.Background(), b.f, revert.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return l.Files
	}
	if got := rows(); len(got) != 1 || got[0].Control != dns.ID || got[0].Path != resolv {
		t.Errorf("listed %+v", got)
	}
	b.apply(res.ID)
	if got := rows(); len(got) != 1 || !got[0].Removed {
		t.Errorf("back as it was, listed %+v", got)
	}
}

// TestAreas: a run's areas in the main menu's order; hardn.yml only alone;
// hardn's own records none.
func TestAreas(t *testing.T) {
	record, _ := revert.RecordPath(revert.Options{}, updates.ID)
	for _, tt := range []struct {
		files string
		want  string
	}{
		{"/etc/hardn/hardn.yml", "hardn.yml"},
		{"/etc/resolv.conf /etc/hardn/hardn.yml /var/lib/hardn/files.json", "DNS Settings"},
		{"/etc/systemd/resolved.conf.d/zz-hardn.conf /etc/udhcpc/udhcpc.conf", "DNS Settings"},
		{"/etc/rsyslog.d/60-hardn-forward.conf /etc/chrony/chrony.conf /etc/sysctl.d/90-hardn.conf /etc/ssh/sshd_config.d/00-hardn.conf /home/george/.ssh/authorized_keys",
			"User, SSH, Kernel, NTP Settings, Syslog Settings"},
		{"/etc/sudoers.d/hardn-grant-george", "User"}, {"/etc/doas.d/zz-hardn-george.conf", "User"},
		{"/etc/systemd/system/ssh.socket.d/listen.conf", "SSH"},
		{"/etc/ufw/applications.d/hardn", "Firewall"},
		{record, "Auto Updates"}, {"/etc/dnf/automatic.conf", "Auto Updates"}, {"/etc/apt/apt.conf.d/20auto-upgrades", "Auto Updates"},
		{"/etc/chrony/sources.d/hardn.sources", "NTP Settings"}, {"/etc/conf.d/ntpd", "NTP Settings"}, {"/etc/conf.d/syslog", "Syslog Settings"},
		{"/etc/systemd/system/hardn-boot.service", ""}, {"/etc/other.conf", ""},
	} {
		var m backup.Manifest
		for _, f := range strings.Fields(tt.files) {
			m.Entries = append(m.Entries, backup.Entry{Path: f})
		}
		var got []string
		for _, a := range restore.Areas(m) {
			got = append(got, string(a))
		}
		if strings.Join(got, ", ") != tt.want {
			t.Errorf("%s: %q, want %q", tt.files, got, tt.want)
		}
	}
	for name, own := range map[string]bool{"/var/lib/hardn/files.json": true, "/etc/systemd/system/hardn-boot.service": true, "/etc/init.d/hardn-boot": true, record: false, "/etc/resolv.conf": false} {
		if restore.Own(name) != own {
			t.Errorf("Own(%s) = %t", name, !own)
		}
	}
}
