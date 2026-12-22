package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/backup"
	"github.com/abbott/hardn/pkg/host/revert"
)

// The files list (files.go). Synthetic values only: /etc/example, the
// control ids example.*.

const (
	filesPath = revert.DefaultDir + "/" + revert.FilesName
	newPathEx = "/etc/example/new.conf"
)

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// readList is the files list on h; it fails the test when it cannot be read.
func readList(t *testing.T, h host.System) revert.FileList {
	t.Helper()
	l, err := revert.ReadFiles(context.Background(), h, revert.Options{})
	if err != nil {
		t.Fatalf("ReadFiles: %v", err)
	}
	return l
}

// applyStub plans and applies the changes as control id, failing the test
// on a refusal; it returns the plan and Apply's error.
func applyStub(t *testing.T, e *Engine, id string, cs ...Change) (*Plan, error) {
	t.Helper()
	p, err := e.Plan(context.Background(), []Control{&stub{id: id, title: id, changes: cs}}, nil)
	if err != nil || p.Err() != nil {
		t.Fatalf("Plan: %v, %v", err, p.Err())
	}
	_, err = e.Apply(context.Background(), p)
	return p, err
}

// removeChange backs path up and removes it.
func removeChange(id, path string) Change {
	return Change{ID: id, Summary: "Remove " + path, Stage: StageFiles, Backups: []string{path},
		Apply: func(ctx context.Context, sys host.System, _ Run) (Ran, error) {
			return Ran{}, sys.Remove(ctx, path)
		}}
}

// TestFilesListed: an applied run lists the file it created and the one it
// edited, by the control, with the hash now, the time, the plan's id and,
// for the edited file, its hash before; the list is root's, 0600.
func TestFilesListed(t *testing.T) {
	h := newHost(t)
	h.AddFile(confPath, []byte(oldConf), 0o644, 0, 0)
	e := New(h, testOptions(h, nil, nil, debian13))
	old := oldConf
	p, err := applyStub(t, e, "example.web", writeChange("example.web/edit", confPath, &old, newConf, RiskPlain),
		writeChange("example.web/new", newPathEx, nil, "new\n", RiskPlain))
	if err != nil {
		t.Fatal(err)
	}
	want := revert.FileList{SchemaVersion: revert.FilesVersion, Files: []revert.FileRow{
		{Path: newPathEx, Control: "example.web", How: revert.HowCreated, Time: testNow, SHA256: sum("new\n"), PlanID: p.ID},
		{Path: confPath, Control: "example.web", How: revert.HowEdited, Time: testNow, SHA256: sum(newConf), Before: sum(oldConf), PlanID: p.ID},
	}}
	if got := readList(t, h); !reflect.DeepEqual(got, want) {
		t.Errorf("files list\n%+v\nwant\n%+v", got, want)
	}
	if en, ok := h.Entry(filesPath); !ok || en.Mode.Perm() != 0o600 || en.UID != 0 {
		t.Errorf("files list entry %+v, %v; want root's, 0600", en, ok)
	}
}

// TestFilesListedFor: a change's files are listed for ListedFor's control
// where it names one, and a name the list does not take is no change.
func TestFilesListedFor(t *testing.T) {
	h := newHost(t)
	c := writeChange("example.web/new", newPathEx, nil, "new\n", RiskPlain)
	c.ListedFor = "example.other"
	if _, err := applyStub(t, New(h, testOptions(h, nil, nil, debian13)), "example.web", c); err != nil {
		t.Fatal(err)
	}
	if got := readList(t, h); len(got.Files) != 1 || got.Files[0].Control != "example.other" {
		t.Errorf("files list %+v", got)
	}
	c.ListedFor = "no such name"
	p, err := New(h, testOptions(h, nil, nil, debian13)).Plan(context.Background(), []Control{&stub{id: "example.web", title: "x", changes: []Change{c}}}, nil)
	if err != nil || !errors.Is(p.Err(), ErrChange) {
		t.Errorf("a bad name: %v, %v", err, p.Err())
	}
}

// TestFilesNotOnFailureOrPlan: a run that fails is rolled back and leaves
// the list's bytes as they were; a plan alone writes none.
func TestFilesNotOnFailureOrPlan(t *testing.T) {
	ctx := context.Background()
	_, prior, err := revert.EncodeFiles(revert.Options{}, revert.FileList{SchemaVersion: revert.FilesVersion, Files: []revert.FileRow{
		{Path: "/etc/example/other.conf", Control: "example.other", How: revert.HowCreated, Time: testNow, SHA256: sum("x"), PlanID: "20261018T120000Z-1a2b3c4d"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	h := newHost(t)
	h.AddDir(revert.DefaultDir, 0o700, 0, 0)
	h.AddFile(filesPath, prior, 0o600, 0, 0)
	h.failOn("example-check")
	var log bytes.Buffer
	e := New(h, testOptions(h, nil, &log, debian13))
	_, err = applyStub(t, e, "example.web", writeChange("example.web/new", newPathEx, nil, "new\n", RiskPlain),
		command("example.web/check", StageVerify, RiskPlain, []string{"example-check"}, nil))
	if !errors.Is(err, ErrRolledBack) {
		t.Fatalf("Apply: %v, want rolled back", err)
	}
	if got, _ := h.content(t, filesPath); got != string(prior) {
		t.Errorf("files list after a failed run:\n%s\nwant\n%s", got, prior)
	}
	// The files step did not run at all: a list written and then rolled
	// back would leave the same bytes, but logs "files list".
	if strings.Contains(log.String(), "files list") {
		t.Errorf("log of a failed run:\n%s\nwant no files list step", log.String())
	}

	h = newHost(t)
	e = New(h, testOptions(h, nil, nil, debian13))
	if _, err := e.Plan(ctx, []Control{fileControl{id: "example.file", path: confPath, want: newConf}}, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.Entry(filesPath); ok {
		t.Errorf("a plan alone wrote the files list")
	}
}

// TestFilesRolledBack: the list's backup is journalled, so a rollback puts
// it back: a failed Done (the old bytes back), and the timer's rollback of a
// lockout-risk change (a new list removed).
func TestFilesRolledBack(t *testing.T) {
	ctx := context.Background()
	_, prior, err := revert.EncodeFiles(revert.Options{}, revert.FileList{SchemaVersion: revert.FilesVersion, Files: []revert.FileRow{
		{Path: "/etc/example/other.conf", Control: "example.other", How: revert.HowCreated, Time: testNow, SHA256: sum("x"), PlanID: "20261018T120000Z-1a2b3c4d"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	h := newHost(t)
	h.AddDir(revert.DefaultDir, 0o700, 0, 0)
	h.AddFile(filesPath, prior, 0o600, 0, 0)
	h.failDone = true
	e := New(h, testOptions(h, nil, nil, debian13))
	_, err = applyStub(t, e, "example.web", writeChange("example.web/new", newPathEx, nil, "new\n", RiskPlain))
	var fe *ApplyError
	if !errors.As(err, &fe) || fe.Step != StepDone || !errors.Is(err, ErrRolledBack) {
		t.Fatalf("Apply: %v, want a failed Done rolled back", err)
	}
	if got, _ := h.content(t, filesPath); got != string(prior) {
		t.Errorf("files list after the rollback:\n%s\nwant\n%s", got, prior)
	}

	h = newHost(t)
	h.AddFile(confPath, []byte(oldConf), 0o644, 0, 0)
	e = New(h, testOptions(h, nil, nil, debian13))
	pp := &portPlan{at: map[string]revert.Journal{}}
	p, err := e.Plan(ctx, pp.controls(), nil)
	if err != nil || p.Err() != nil {
		t.Fatalf("Plan: %v, %v", err, p.Err())
	}
	if _, err := e.Apply(ctx, p); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if l := readList(t, h); len(l.Files) != 1 || l.Files[0].Path != confPath || l.Files[0].Control != "example.port" {
		t.Fatalf("files list while waiting for confirm: %+v", l)
	}
	if _, err := revert.Rollback(ctx, h, p.ID, revert.Options{Now: func() time.Time { return testNow.Add(181 * time.Second) }}); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if _, ok := h.Entry(filesPath); ok {
		t.Errorf("the files list is left after the change it was new with was rolled back")
	}
}

// TestFilesOwnLeftOut: hardn's own files are not listed, and a run that
// wrote only those writes no list; the boot unit's backup, taken before the
// changes, is not listed either.
func TestFilesOwnLeftOut(t *testing.T) {
	h := newHost(t)
	h.AddDir("/etc/hardn", 0o755, 0, 0)
	h.AddDir(revert.DefaultDir, 0o700, 0, 0)
	h.AddDir(revert.DefaultDir+"/controls", 0o700, 0, 0)
	e := New(h, testOptions(h, nil, nil, debian13))
	if _, err := applyStub(t, e, "example.own", writeChange("example.own/yml", "/etc/hardn/hardn.yml", nil, "username: alice\n", RiskPlain),
		writeChange("example.own/record", revert.DefaultDir+"/controls/example.own.json", nil, "{}\n", RiskPlain)); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.Entry(filesPath); ok {
		t.Errorf("a run that wrote only hardn's own files wrote the files list")
	}

	u, err := revert.PlanBootUnit(debian13.Init, testHardn)
	if err != nil {
		t.Fatal(err)
	}
	other, err := revert.PlanBootUnit(debian13.Init, "/opt/hardn/bin/hardn")
	if err != nil {
		t.Fatal(err)
	}
	h = newBareHost(t)
	h.AddFile(u.Path, other.Data, u.Mode, 0, 0)
	h.AddSymlink(u.Link, u.Path)
	h.AddFile(confPath, []byte(oldConf), 0o644, 0, 0)
	o := testOptions(h, nil, nil, debian13)
	o.Backups = backup.Settings{Path: backup.DefaultPath, Enabled: true}
	e = New(h, o)
	p, err := e.Plan(context.Background(), (&portPlan{at: map[string]revert.Journal{}}).controls(), nil)
	if err != nil || p.Err() != nil || p.Changes[0].ID != BootChangeID {
		t.Fatalf("Plan: %v, %v, %q", err, p.Err(), changeIDs(p))
	}
	res, err := e.Apply(context.Background(), p)
	if err != nil || res.Boot == nil || res.Backup == nil || res.Backup.Entries[0].Path != u.Path {
		t.Fatalf("Apply: %v, boot %+v, backup %+v", err, res.Boot, res.Backup)
	}
	if l := readList(t, h); len(l.Files) != 1 || l.Files[0].Path != confPath {
		t.Errorf("files list %+v; want %s alone", l, confPath)
	}
}

// TestOwnFile: the paths ownFile says are hardn's, with and without a
// configuration (a plan made with none, as confirm's clean-up plans it).
func TestOwnFile(t *testing.T) {
	ctx := context.Background()
	h := newHost(t)
	h.AddDir("/srv/site", 0o755, 0, 0)
	h.AddFile("/srv/site/hardn.yml", []byte("username: alice\n"), 0o600, 0, 0)
	cfg, err := config.Read(ctx, h, "/srv/site/hardn.yml")
	if err != nil {
		t.Fatal(err)
	}
	e := New(h, testOptions(h, nil, nil, debian13))
	withCfg := e.ownFile(&Plan{cfg: cfg, Backups: backup.Settings{Path: "/srv/backups"}})
	noCfg := e.ownFile(&Plan{})
	for _, path := range []string{"/etc/hardn/hardn.yml", "/etc/hardn", revert.DefaultDir + "/files.json", revert.DefaultDir + "/controls/updates.auto.json",
		revert.DefaultRunDir + "/x", backup.DefaultPath + "/20261019T120000Z-1a2b3c4d/0001-web.conf", "/var/log/hardn.log", "/var/log/hardn.log.1",
		"/var/log/hardn/audit.jsonl", "/etc/systemd/system/hardn-boot.service", "/etc/systemd/system/multi-user.target.wants/hardn-boot.service",
		"/etc/init.d/hardn-boot", "/etc/runlevels/default/hardn-boot"} {
		if !withCfg(path) || !noCfg(path) {
			t.Errorf("%s: own %v with a configuration, %v without; want both", path, withCfg(path), noCfg(path))
		}
	}
	if !withCfg("/srv/site/hardn.yml") || !withCfg("/srv/backups/x/0001-a") || noCfg("/srv/site/hardn.yml") || noCfg("/srv/backups/x") {
		t.Errorf("the configuration's file and backupPath: own %v %v with, %v %v without", withCfg("/srv/site/hardn.yml"),
			withCfg("/srv/backups/x/0001-a"), noCfg("/srv/site/hardn.yml"), noCfg("/srv/backups/x"))
	}
	for _, path := range []string{confPath, "/etc/hardnx", "/etc/systemd/system/hardn-other.service", "/var/lib/hardnx/a"} {
		if withCfg(path) || noCfg(path) {
			t.Errorf("%s: own", path)
		}
	}
}

// TestFilesStore: a file a unit backs up itself in Run.Store, and writes,
// is listed as the engine's backups are.
func TestFilesStore(t *testing.T) {
	h := newHost(t)
	e := New(h, testOptions(h, nil, nil, debian13))
	c := Change{ID: "example.unit/write", Summary: "Write " + newPathEx, Stage: StageFiles,
		Apply: func(ctx context.Context, sys host.System, run Run) (Ran, error) {
			if _, err := run.Store.Backup(ctx, newPathEx, backup.RollbackRequired); err != nil {
				return Ran{}, err
			}
			return Ran{}, sys.WriteFileAtomic(ctx, newPathEx, []byte("unit\n"), 0o644, 0, 0)
		}}
	if _, err := applyStub(t, e, "example.unit", c); err != nil {
		t.Fatal(err)
	}
	if l := readList(t, h); len(l.Files) != 1 || l.Files[0].Path != newPathEx || l.Files[0].How != revert.HowCreated || l.Files[0].SHA256 != sum("unit\n") {
		t.Errorf("files list %+v", l)
	}
}

// TestFilesLifeCycle: across runs, a created file removed is Removed and
// created again; an edited file written back as it was is put back
// (Removed), and edited again keeps its Before; the last writer's control.
func TestFilesLifeCycle(t *testing.T) {
	h := newHost(t)
	h.AddFile(confPath, []byte(oldConf), 0o644, 0, 0)
	e := New(h, testOptions(h, nil, nil, debian13))
	row := func(path string) revert.FileRow {
		t.Helper()
		for _, r := range readList(t, h).Files {
			if r.Path == path {
				return r
			}
		}
		t.Fatalf("no row for %s", path)
		return revert.FileRow{}
	}
	step := func(id string, cs ...Change) {
		t.Helper()
		if _, err := applyStub(t, e, id, cs...); err != nil {
			t.Fatal(err)
		}
	}
	old, edited := oldConf, newConf
	step("example.a", writeChange("example.a/new", newPathEx, nil, "new\n", RiskPlain), writeChange("example.a/edit", confPath, &old, newConf, RiskPlain))
	step("example.b", removeChange("example.b/remove", newPathEx))
	if r := row(newPathEx); !r.Removed || r.SHA256 != "" || r.How != revert.HowCreated || r.Control != "example.b" {
		t.Errorf("removed: %+v", r)
	}
	step("example.a", writeChange("example.a/new", newPathEx, nil, "again\n", RiskPlain))
	if r := row(newPathEx); r.Removed || r.SHA256 != sum("again\n") || r.How != revert.HowCreated || r.Control != "example.a" {
		t.Errorf("created again: %+v", r)
	}
	step("example.c", writeChange("example.c/back", confPath, &edited, oldConf, RiskPlain))
	if r := row(confPath); !r.Removed || r.SHA256 != "" || r.How != revert.HowEdited || r.Before != sum(oldConf) || r.Control != "example.c" {
		t.Errorf("put back: %+v", r)
	}
	step("example.d", writeChange("example.d/edit", confPath, &old, "listen 23\n", RiskPlain))
	if r := row(confPath); r.Removed || r.SHA256 != sum("listen 23\n") || r.How != revert.HowEdited || r.Before != sum(oldConf) || r.Control != "example.d" {
		t.Errorf("edited again: %+v", r)
	}
}

// TestFilesNotListed: a change's NotListed backups are not listed, and a
// NotListed path not among its Backups refuses the change.
func TestFilesNotListed(t *testing.T) {
	h := newHost(t)
	e := New(h, testOptions(h, nil, nil, debian13))
	c := writeChange("example.pkg/install", newPathEx, nil, "from the package\n", RiskPackageInstall)
	c.NotListed = []string{newPathEx}
	if _, err := applyStub(t, e, "example.pkg", c); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.Entry(filesPath); ok {
		t.Errorf("a NotListed file was listed: %+v", readList(t, h))
	}
	c.NotListed = []string{"/etc/example/elsewhere"}
	if err := c.check(nil); !errors.Is(err, ErrChange) {
		t.Errorf("check = %v, want ErrChange", err)
	}
}

// filesFails is a host whose files list cannot be read (a panic, for one)
// or written.
type filesFails struct {
	*testHost
	panicRead, failWrite, failJournal bool
	listed                            bool // the list's backup has been taken
}

func (f *filesFails) ReadFileNoFollow(ctx context.Context, name string) ([]byte, fs.FileInfo, error) {
	if f.panicRead && name == filesPath {
		panic("fixture: a bug reading the files list")
	}
	return f.testHost.ReadFileNoFollow(ctx, name)
}

func (f *filesFails) WriteFileAtomic(ctx context.Context, name string, data []byte, perm fs.FileMode, uid, gid int) error {
	if strings.HasSuffix(name, "/manifest.json") && strings.Contains(string(data), filesPath) {
		f.listed = true
	}
	if f.failJournal && f.listed && strings.HasPrefix(name, revert.DefaultDir+"/pending") {
		return fmt.Errorf("fixture: journal %s: no space left on device", name)
	}
	if f.failWrite && name == filesPath {
		return fmt.Errorf("fixture: write %s: no space left on device", name)
	}
	return f.testHost.WriteFileAtomic(ctx, name, data, perm, uid, gid)
}

// TestFilesBestEffort: no failure of the files list fails the change: a
// list that cannot be read (corrupt, unsafe, a newer schemaVersion) is left
// as it is, a write that fails and a panic are logged, and the change is
// applied all the same.
func TestFilesBestEffort(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(f *filesFails)
		keep  string // the list's bytes, left as they were
		log   string
	}{
		{"corrupt", func(f *filesFails) { f.AddFile(filesPath, []byte("not json\n"), 0o600, 0, 0) }, "not json\n", "left as it is"},
		{"unsafe", func(f *filesFails) { f.AddFile(filesPath, []byte("{}\n"), 0o666, 0, 0) }, "{}\n", "left as it is"},
		{"newer", func(f *filesFails) {
			f.AddFile(filesPath, []byte(`{"schemaVersion": 2, "files": []}`+"\n"), 0o600, 0, 0)
		}, `{"schemaVersion": 2, "files": []}` + "\n", "left as it is"},
		{"a write that fails", func(f *filesFails) { f.failWrite = true }, "", "no space left on device"},
		{"a panic", func(f *filesFails) { f.panicRead = true }, "", "panic"},
		{"a journal that fails", func(f *filesFails) { f.failJournal = true }, "", "fixture: journal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t)
			h.AddDir(revert.DefaultDir, 0o700, 0, 0)
			f := &filesFails{testHost: h}
			tc.setup(f)
			var log bytes.Buffer
			e := New(f, testOptions(h, nil, &log, debian13))
			if _, err := applyStub(t, e, "example.web", writeChange("example.web/new", newPathEx, nil, "new\n", RiskPlain)); err != nil {
				t.Fatalf("Apply: %v; the files list must not fail it", err)
			}
			if got, _ := h.content(t, newPathEx); got != "new\n" {
				t.Errorf("%s: %q, want the change applied", newPathEx, got)
			}
			got, ok := h.content(t, filesPath)
			if tc.keep != "" && got != tc.keep || tc.keep == "" && ok {
				t.Errorf("files list %q (%v), want %q", got, ok, tc.keep)
			}
			if !strings.Contains(log.String(), "files list not updated") || !strings.Contains(log.String(), tc.log) {
				t.Errorf("log:\n%s\nwant the list not updated, %q", log.String(), tc.log)
			}
		})
	}
}

// TestListFiles: the rules of listFiles on entries alone, a symlink to
// nothing among them, which is no file before (decision 3).
func TestListFiles(t *testing.T) {
	const id = "20261019T120000Z-1a2b3c4d"
	file := func(s string) *backup.Content { return &backup.Content{SHA256: sum(s)} }
	entry := func(path string, kind backup.Kind, c *backup.Content) backup.Entry {
		return backup.Entry{Path: path, Kind: kind, File: c}
	}
	const old = "20261018T120000Z-1a2b3c4d"
	g := revert.FileRow{Path: "/etc/g", Control: "example.z", How: revert.HowCreated, Time: testNow.Add(-time.Hour), SHA256: sum("g"), PlanID: old}
	got := listFiles(revert.FileList{SchemaVersion: revert.FilesVersion, Files: []revert.FileRow{g}}, []touch{
		{"example.a", entry("/etc/a", backup.KindSymlink, nil), sum("a")},         // a symlink to nothing, then a file
		{"example.a", entry("/etc/b", backup.KindSymlink, file("b0")), sum("b1")}, // a symlink to a file, changed
		{"example.a", entry("/etc/c", backup.KindFile, file("c")), sum("c")},      // the same content
		{"example.a", entry("/etc/d", backup.KindAbsent, nil), ""},                // absent, still absent
		{"example.a", entry("/etc/e", backup.KindFile, file("e")), ""},            // removed, no row
		{"example.a", entry("/etc/f", backup.KindAbsent, nil), sum("f")},          // created by a, then
		{"example.b", entry("/etc/f", backup.KindFile, file("f")), sum("f")},      // only backed up by b
		{"example.a", entry("/etc/g", backup.KindAbsent, nil), ""},                // a row, absent before and now
		{"example.a", entry("/etc/h", backup.KindFile, file("h0")), sum("h2")},    // edited by a, then
		{"example.b", entry("/etc/h", backup.KindFile, file("h1")), sum("h2")},    // edited again by b
	}, testNow.Add(500*time.Millisecond), id)
	want := []revert.FileRow{
		{Path: "/etc/a", Control: "example.a", How: revert.HowCreated, Time: testNow, SHA256: sum("a"), PlanID: id},
		{Path: "/etc/b", Control: "example.a", How: revert.HowEdited, Time: testNow, SHA256: sum("b1"), Before: sum("b0"), PlanID: id},
		{Path: "/etc/f", Control: "example.a", How: revert.HowCreated, Time: testNow, SHA256: sum("f"), PlanID: id},
		g,
		{Path: "/etc/h", Control: "example.b", How: revert.HowEdited, Time: testNow, SHA256: sum("h2"), Before: sum("h0"), PlanID: id},
	}
	if !reflect.DeepEqual(got.Files, want) {
		t.Errorf("listFiles\n%+v\nwant\n%+v", got.Files, want)
	}
	if err := got.Check(); err != nil {
		t.Errorf("the list fails its check: %v", err)
	}
}

// TestFileSum: a regular file, a symlink to a file (its target's hash), a
// symlink to nothing and no file (""), and a path through a symlink in a
// directory others can write (an error, not followed).
func TestFileSum(t *testing.T) {
	ctx := context.Background()
	h := newHost(t)
	h.AddDir("/etc/example", 0o755, 0, 0)
	h.AddFile("/etc/example/file", []byte("x"), 0o644, 0, 0)
	h.AddSymlink("/etc/example/link", "/etc/example/file")
	h.AddSymlink("/etc/example/dangling", "/etc/example/none")
	h.AddDir("/etc/open", 0o777, 0, 0) // a directory others can write
	h.AddSymlink("/etc/open/dir", "/etc/example")
	for _, tc := range []struct {
		path, want string
		err        bool
	}{
		{"/etc/example/file", sum("x"), false},
		{"/etc/example/link", sum("x"), false},
		{"/etc/example/dangling", "", false},
		{"/etc/example/absent", "", false},
		{"/etc/open/dir/file", "", true},
	} {
		got, err := fileSum(ctx, h, tc.path)
		if got != tc.want || (err != nil) != tc.err {
			t.Errorf("fileSum(%s) = %q, %v; want %q, error %v", tc.path, got, err, tc.want, tc.err)
		}
	}
}

// TestFilesPlanWithoutConfig: a plan made with no configuration (as
// confirm's cleanup plans) still lists its files.
func TestFilesPlanWithoutConfig(t *testing.T) {
	h := newHost(t)
	e := New(h, testOptions(h, nil, nil, debian13))
	p, err := applyStub(t, e, "example.web", writeChange("example.web/new", newPathEx, nil, "new\n", RiskPlain))
	if err != nil {
		t.Fatal(err)
	}
	if p.cfg != nil {
		t.Fatalf("plan has a configuration; want none")
	}
	if l := readList(t, h); len(l.Files) != 1 || l.Files[0].Path != newPathEx {
		t.Errorf("files list %+v, want %s", l.Files, newPathEx)
	}
}
