package revert

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/host/hostfake"
)

// fileList is a list of two rows, a created file and an edited one put back
// (synthetic values).
func fileList() FileList {
	return FileList{SchemaVersion: FilesVersion, Files: []FileRow{
		{Path: "/etc/chrony/chrony.conf", Control: "time.sync", How: HowEdited, Time: testNow, Before: strings.Repeat("cd", 32), PlanID: otherID, Removed: true},
		{Path: "/etc/sysctl.d/90-hardn.conf", Control: "kernel.settings", How: HowCreated, Time: testNow, SHA256: strings.Repeat("ab", 32), PlanID: testID},
	}}
}

func TestFilesCheck(t *testing.T) {
	if err := fileList().Check(); err != nil {
		t.Fatalf("valid list: %v", err)
	}
	if err := (FileList{SchemaVersion: FilesVersion}).Check(); err != nil {
		t.Fatalf("empty list: %v", err)
	}
	for _, tt := range []struct {
		name string
		edit func(*FileList)
	}{
		{"schemaVersion 2", func(l *FileList) { l.SchemaVersion = 2 }},
		{"relative path", func(l *FileList) { l.Files[0].Path = "etc/x" }},
		{"not sorted", func(l *FileList) { l.Files[0], l.Files[1] = l.Files[1], l.Files[0] }},
		{"a path twice", func(l *FileList) { l.Files[1].Path = l.Files[0].Path }},
		{"control", func(l *FileList) { l.Files[1].Control = "../x" }},
		{"how", func(l *FileList) { l.Files[1].How = "moved" }},
		{"no time", func(l *FileList) { l.Files[1].Time = time.Time{} }},
		{"upper-case hash", func(l *FileList) { l.Files[1].SHA256 = strings.Repeat("AB", 32) }},
		{"no hash, not removed", func(l *FileList) { l.Files[1].SHA256 = "" }},
		{"removed with a hash", func(l *FileList) { l.Files[0].SHA256 = strings.Repeat("ab", 32) }},
		{"edited with no hash before", func(l *FileList) { l.Files[0].Before = "" }},
		{"created with a hash before", func(l *FileList) { l.Files[1].Before = strings.Repeat("ab", 32) }},
		{"plan id", func(l *FileList) { l.Files[1].PlanID = "../x" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l := fileList()
			tt.edit(&l)
			if err := l.Check(); !errors.Is(err, ErrFiles) {
				t.Fatalf("Check = %v, want ErrFiles", err)
			}
			if _, _, err := EncodeFiles(Options{}, l); !errors.Is(err, ErrFiles) {
				t.Fatalf("EncodeFiles = %v, want ErrFiles", err)
			}
		})
	}
}

// filesHost is a fake host with the state directory, root's, 0700, and
// data as the files list, mode perm, owned by uid.
func filesHost(t *testing.T, data []byte, perm fs.FileMode, uid int) *hostfake.System {
	t.Helper()
	f := newHost(t)
	f.AddDir(DefaultDir, 0o700, 0, 0)
	if data != nil {
		f.AddFile(DefaultDir+"/"+FilesName, data, perm, uid, uid)
	}
	return f
}

func TestFilesRoundTrip(t *testing.T) {
	ctx := context.Background()
	name, data, err := EncodeFiles(Options{}, fileList())
	if err != nil || name != "/var/lib/hardn/files.json" || !bytes.HasSuffix(data, []byte("}\n")) {
		t.Fatalf("EncodeFiles = %q, %q, %v", name, data, err)
	}
	got, err := ReadFiles(ctx, filesHost(t, data, 0o600, 0), Options{})
	if err != nil || !reflect.DeepEqual(got, fileList()) {
		t.Fatalf("ReadFiles = %+v, %v", got, err)
	}
}

func TestReadFilesNone(t *testing.T) {
	ctx := context.Background()
	for name, f := range map[string]*hostfake.System{"no directory": newHost(t), "no file": filesHost(t, nil, 0, 0)} {
		got, err := ReadFiles(ctx, f, Options{})
		if err != nil || got.SchemaVersion != FilesVersion || got.Files == nil || len(got.Files) != 0 {
			t.Errorf("%s: ReadFiles = %+v, %v", name, got, err)
		}
	}
}

func TestReadFilesRefused(t *testing.T) {
	ctx := context.Background()
	_, data, err := EncodeFiles(Options{}, fileList())
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		host func(t *testing.T) *hostfake.System
		want error
	}{
		{"alice's file", func(t *testing.T) *hostfake.System { return filesHost(t, data, 0o600, 1000) }, ErrUnsafe},
		{"world-writable file", func(t *testing.T) *hostfake.System { return filesHost(t, data, 0o666, 0) }, ErrUnsafe},
		{"directory writable by others", func(t *testing.T) *hostfake.System {
			f := filesHost(t, data, 0o600, 0)
			f.AddDir(DefaultDir, 0o777, 0, 0)
			return f
		}, ErrUnsafe},
		{"a symlink", func(t *testing.T) *hostfake.System {
			f := filesHost(t, nil, 0, 0)
			f.AddFile("/var/lib/elsewhere.json", data, 0o600, 0, 0)
			f.AddSymlink(DefaultDir+"/"+FilesName, "/var/lib/elsewhere.json")
			return f
		}, nil},
		{"an unknown field", func(t *testing.T) *hostfake.System {
			return filesHost(t, bytes.Replace(data, []byte(`"files"`), []byte(`"dirs": [], "files"`), 1), 0o600, 0)
		}, ErrFiles},
		{"schemaVersion 2", func(t *testing.T) *hostfake.System {
			return filesHost(t, bytes.Replace(data, []byte(`"schemaVersion": 1`), []byte(`"schemaVersion": 2`), 1), 0o600, 0)
		}, ErrFiles},
		{"not JSON", func(t *testing.T) *hostfake.System { return filesHost(t, []byte("files\n"), 0o600, 0) }, ErrFiles},
		{"cut short", func(t *testing.T) *hostfake.System { return filesHost(t, data[:len(data)/2], 0o600, 0) }, ErrFiles},
		{"two documents", func(t *testing.T) *hostfake.System {
			return filesHost(t, append(append([]byte{}, data...), data...), 0o600, 0)
		}, ErrFiles},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ReadFiles(ctx, tt.host(t), Options{})
			if got.Files != nil || err == nil || (tt.want != nil && !errors.Is(err, tt.want)) {
				t.Fatalf("ReadFiles = %+v, %v, want %v", got, err, tt.want)
			}
		})
	}
}
