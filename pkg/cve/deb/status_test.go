package deb_test

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/cve/deb"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestParseStatusRecorded: excerpts of the three hosts' status files, each
// paragraph whole: a Source with a version and without, none, a binary
// whose version is not its source's (bpftool), removed kernels with their
// configuration files kept.
func TestParseStatusRecorded(t *testing.T) {
	inst := func(name, arch, version, source, sourceVersion string) deb.Package {
		return deb.Package{Name: name, Arch: arch, Version: version, Source: source, SourceVersion: sourceVersion, State: deb.Installed}
	}
	cf := func(name, arch, version, source, sourceVersion string) deb.Package {
		p := inst(name, arch, version, source, sourceVersion)
		p.State = deb.ConfigFiles
		return p
	}
	for _, tc := range []struct {
		file             string
		installed, other []deb.Package
	}{
		{"status-deb13", []deb.Package{
			inst("adduser", "all", "3.152", "adduser", "3.152"),
			inst("bash", "amd64", "5.2.37-2+b10", "bash", "5.2.37-2"),
			inst("dpkg", "amd64", "1.22.22", "dpkg", "1.22.22"),
			inst("libc6", "amd64", "2.41-12+deb13u6", "glibc", "2.41-12+deb13u6"),
			inst("libkmod2", "amd64", "34.2-2", "kmod", "34.2-2"),
			inst("linux-image-6.12.121+deb13-cloud-amd64", "amd64", "6.12.121-1", "linux-signed-amd64", "6.12.121+1"),
			inst("openssh-server", "amd64", "1:10.0p1-7+deb13u4", "openssh", "1:10.0p1-7+deb13u4"),
		}, []deb.Package{
			cf("linux-image-6.12.113+deb13-cloud-amd64", "amd64", "6.12.113-1", "linux-signed-amd64", "6.12.113+1"),
		}},
		{"status-ubu2204", []deb.Package{
			inst("adduser", "all", "3.118ubuntu5", "adduser", "3.118ubuntu5"),
			inst("bash", "amd64", "5.1-6ubuntu1.1", "bash", "5.1-6ubuntu1.1"),
			inst("dpkg", "amd64", "1.21.1ubuntu2.6", "dpkg", "1.21.1ubuntu2.6"),
			inst("landscape-common", "amd64", "23.02-0ubuntu1~22.04.7", "landscape-client", "23.02-0ubuntu1~22.04.7"),
			inst("libatm1", "amd64", "1:2.5.1-4build2", "linux-atm", "1:2.5.1-4build2"),
			inst("libc6", "amd64", "2.35-0ubuntu3.19", "glibc", "2.35-0ubuntu3.19"),
			inst("linux-image-5.15.0-208-generic", "amd64", "5.15.0-208.218", "linux-signed", "5.15.0-208.218"),
			inst("openssh-server", "amd64", "1:8.9p1-3ubuntu0.18", "openssh", "1:8.9p1-3ubuntu0.18"),
		}, nil},
		{"status-ubuntu26", []deb.Package{
			inst("3cpio", "amd64", "0.14.0-1ubuntu1", "rust-threecpio", "0.14.0-1ubuntu1"),
			inst("bpftool", "amd64", "7.7.0+7.0.0-48.48", "linux", "7.0.0-48.48"),
			inst("dpkg", "amd64", "1.23.7ubuntu1", "dpkg", "1.23.7ubuntu1"),
			inst("libc6", "amd64", "2.43-2ubuntu2.8", "glibc", "2.43-2ubuntu2.8"),
			inst("linux-headers-7.0.0-48", "all", "7.0.0-48.48", "linux", "7.0.0-48.48"),
		}, []deb.Package{
			cf("linux-image-7.0.0-44-generic", "amd64", "7.0.0-44.44", "linux-signed", "7.0.0-44.44"),
		}},
	} {
		st, err := deb.ParseStatus(readTestdata(t, tc.file))
		if err != nil {
			t.Errorf("%s: %v", tc.file, err)
			continue
		}
		if !reflect.DeepEqual(st.Installed, tc.installed) {
			t.Errorf("%s: Installed =\n%+v\nwant\n%+v", tc.file, st.Installed, tc.installed)
		}
		if !reflect.DeepEqual(st.Other, tc.other) {
			t.Errorf("%s: Other =\n%+v\nwant\n%+v", tc.file, st.Other, tc.other)
		}
		for _, p := range append(st.Installed, st.Other...) {
			for _, v := range []string{p.Version, p.SourceVersion} {
				if _, err := deb.ParseVersion(v); err != nil {
					t.Errorf("%s: %s: %v", tc.file, p.Name, err)
				}
			}
		}
	}
}

// para is a status paragraph with the fields given, in order.
func para(fields ...string) string { return strings.Join(fields, "\n") + "\n" }

var dpkgPara = para("Package: dpkg", "Status: install ok installed", "Architecture: amd64", "Version: 1.22.22")

// TestParseStatusStates: holds, every state kept apart, a library for two
// architectures, a selection with nothing installed.
func TestParseStatusStates(t *testing.T) {
	data := strings.Join([]string{
		dpkgPara,
		para("Package: openssl", "Status: hold ok installed", "Architecture: amd64", "Version: 3.5.10-1~deb13u1"),
		para("Package: libssl3t64", "Status: install ok installed", "Multi-Arch: same", "Architecture: amd64", "Source: openssl", "Version: 3.5.10-1~deb13u1"),
		para("Package: libssl3t64", "Status: install ok installed", "Multi-Arch: same", "Architecture: i386", "Source: openssl", "Version: 3.5.10-1~deb13u1"),
		para("Package: half", "Status: install reinstreq half-installed", "Architecture: amd64", "Version: 1.0-1"),
		para("Package: unpacked", "Status: install ok unpacked", "Architecture: amd64", "Version: 1.0-1"),
		para("Package: halfconf", "Status: install ok half-configured", "Architecture: amd64", "Version: 1.0-1"),
		para("Package: awaited", "Status: install ok triggers-awaited", "Architecture: amd64", "Version: 1.0-1"),
		para("Package: pending", "Status: install ok triggers-pending", "Architecture: amd64", "Version: 1.0-1"),
		para("Package: removed", "Status: deinstall ok config-files", "Architecture: amd64", "Version: 1.0-1"),
		para("Package: wanted", "Status: install ok not-installed"),
		para("Package: heldgone", "Status: hold ok not-installed", "Architecture: amd64", "Version: 2.0"),
	}, "\n")
	st, err := deb.ParseStatus([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range st.Installed {
		names = append(names, p.Name+":"+p.Arch)
	}
	if want := "dpkg:amd64 openssl:amd64 libssl3t64:amd64 libssl3t64:i386"; strings.Join(names, " ") != want {
		t.Errorf("Installed = %v; want %s", names, want)
	}
	if !st.Installed[1].Hold || st.Installed[0].Hold || st.Installed[2].Hold {
		t.Errorf("Hold: %+v", st.Installed)
	}
	if p := st.Installed[3]; p.Source != "openssl" || p.SourceVersion != "3.5.10-1~deb13u1" {
		t.Errorf("libssl3t64:i386 = %+v", p)
	}
	for st2, n := range map[deb.State]int{
		deb.Installed: 4, deb.HalfInstalled: 1, deb.Unpacked: 1, deb.HalfConfigured: 1,
		deb.TriggersAwaited: 1, deb.TriggersPending: 1, deb.ConfigFiles: 1, deb.NotInstalled: 2,
	} {
		if got := st.Count(st2); got != n {
			t.Errorf("Count(%s) = %d; want %d", st2, got, n)
		}
	}
	if p := st.Other[0]; p.Name != "half" || !p.ReinstReq || p.Version != "1.0-1" {
		t.Errorf("half = %+v", p)
	}
	if p := st.Other[6]; p.Name != "wanted" || p.Version != "" || p.Arch != "" || p.Source != "wanted" {
		t.Errorf("wanted = %+v", p)
	}
	if p := st.Other[7]; p.Name != "heldgone" || !p.Hold || p.Version != "2.0" {
		t.Errorf("heldgone = %+v", p)
	}
	names = nil
	for _, p := range st.OnDisk() {
		names = append(names, p.Name+":"+p.Arch)
		if p.Version == "" || p.Arch == "" || !p.State.OnDisk() {
			t.Errorf("OnDisk: %+v", p)
		}
	}
	if want := "dpkg:amd64 openssl:amd64 libssl3t64:amd64 libssl3t64:i386 half:amd64 unpacked:amd64 halfconf:amd64 awaited:amd64 pending:amd64"; strings.Join(names, " ") != want {
		t.Errorf("OnDisk = %v; want %s", names, want)
	}
	for s, on := range map[deb.State]bool{
		deb.NotInstalled: false, deb.ConfigFiles: false, deb.HalfInstalled: true, deb.Unpacked: true,
		deb.HalfConfigured: true, deb.TriggersAwaited: true, deb.TriggersPending: true, deb.Installed: true,
	} {
		if s.OnDisk() != on {
			t.Errorf("%s.OnDisk() = %v", s, !on)
		}
	}
}

// TestParseStatusRefuses: every damage refuses the whole file.
func TestParseStatusRefuses(t *testing.T) {
	ok := para("Package: bash", "Status: install ok installed", "Architecture: amd64", "Version: 5.2.37-2+b10")
	for name, data := range map[string]string{
		"no Package":           dpkgPara + "\n" + para("Status: install ok installed", "Architecture: amd64", "Version: 1.0"),
		"bad Package":          dpkgPara + "\n" + para("Package: Bash", "Status: install ok installed", "Architecture: amd64", "Version: 1.0"),
		"one-letter Package":   dpkgPara + "\n" + para("Package: b", "Status: install ok installed", "Architecture: amd64", "Version: 1.0"),
		"no Version":           dpkgPara + "\n" + para("Package: bash", "Status: install ok installed", "Architecture: amd64"),
		"empty Version":        dpkgPara + "\n" + para("Package: bash", "Status: install ok installed", "Architecture: amd64", "Version:"),
		"no Version, removed":  dpkgPara + "\n" + para("Package: bash", "Status: deinstall ok config-files", "Architecture: amd64"),
		"no Architecture":      dpkgPara + "\n" + para("Package: bash", "Status: install ok installed", "Version: 1.0"),
		"bad Architecture":     dpkgPara + "\n" + para("Package: bash", "Status: install ok installed", "Architecture: AMD64", "Version: 1.0"),
		"no Status":            dpkgPara + "\n" + para("Package: bash", "Architecture: amd64", "Version: 1.0"),
		"two-word Status":      dpkgPara + "\n" + para("Package: bash", "Status: install installed", "Architecture: amd64", "Version: 1.0"),
		"unknown want":         dpkgPara + "\n" + para("Package: bash", "Status: keep ok installed", "Architecture: amd64", "Version: 1.0"),
		"unknown flag":         dpkgPara + "\n" + para("Package: bash", "Status: install hold-reinstreq installed", "Architecture: amd64", "Version: 1.0"),
		"unknown state":        dpkgPara + "\n" + para("Package: bash", "Status: install ok post-inst-failed", "Architecture: amd64", "Version: 1.0"),
		"bad Source":           dpkgPara + "\n" + para("Package: bash", "Status: install ok installed", "Architecture: amd64", "Source: bash 5.2", "Version: 1.0"),
		"Source, no paren":     dpkgPara + "\n" + para("Package: bash", "Status: install ok installed", "Architecture: amd64", "Source: bash (5.2", "Version: 1.0"),
		"Source, empty":        dpkgPara + "\n" + para("Package: bash", "Status: install ok installed", "Architecture: amd64", "Source: bash ()", "Version: 1.0"),
		"Source, spaced":       dpkgPara + "\n" + para("Package: bash", "Status: install ok installed", "Architecture: amd64", "Source: bash (5.2 -1)", "Version: 1.0"),
		"twice":                dpkgPara + "\n" + ok + "\n" + ok,
		"field twice":          dpkgPara + "\n" + para("Package: bash", "Status: install ok installed", "Architecture: amd64", "Version: 1.0", "version: 1.1"),
		"Version on two lines": dpkgPara + "\n" + para("Package: bash", "Status: install ok installed", "Architecture: amd64", "Version: 1.0", " 1.1"),
		"no dpkg":              ok,
		"empty":                "",
		"cut short":            dpkgPara + "\n" + strings.TrimSuffix(ok, "\n"),
		"carriage return":      dpkgPara + "\n" + strings.ReplaceAll(ok, "\n", "\r\n"),
		"blanks alone":         dpkgPara + " \n" + ok,
		"not a field":          dpkgPara + "\n" + ok + "garbage\n",
		"comment":              "# a comment\n" + dpkgPara,
		"leading continuation": " Package: x\n" + dpkgPara,
	} {
		if st, err := deb.ParseStatus([]byte(data)); err == nil {
			t.Errorf("%s: ParseStatus = %+v; want an error", name, st)
		}
	}
}

// TestParseStatusContinuation: fields read here may sit among others with
// continuation lines, Conffiles and Description as dpkg writes them.
func TestParseStatusContinuation(t *testing.T) {
	data := dpkgPara + "\n" + para("Package: bash", "Status: install ok installed", "Conffiles:",
		" /etc/bash.bashrc 89269e1298235f1b12b4c16e4065ad0d", "Architecture: amd64", "Version: 5.2.37-2+b10",
		"Description: GNU Bourne Again SHell", " Bash is an sh-compatible command language interpreter.", " .", " More.") + "\n\n"
	st, err := deb.ParseStatus([]byte(data))
	if err != nil || len(st.Installed) != 2 || st.Installed[1].Version != "5.2.37-2+b10" {
		t.Errorf("ParseStatus = %+v, %v", st, err)
	}
}

// TestReadStatus reads through the host: the file, its absence, a symlink
// at its name, one over the limit.
func TestReadStatus(t *testing.T) {
	ctx := context.Background()
	data := readTestdata(t, "status-deb13")

	sys := hostfake.New(host.Options{})
	sys.AddFile(deb.StatusFile, data, 0o644, 0, 0)
	st, err := deb.ReadStatus(ctx, sys)
	if err != nil || len(st.Installed) != 7 || st.Count(deb.ConfigFiles) != 1 {
		t.Errorf("ReadStatus = %+v, %v", st, err)
	}
	if runs := sys.Runs(); len(runs) != 0 {
		t.Errorf("ReadStatus ran %v", runs)
	}

	if _, err := deb.ReadStatus(ctx, hostfake.New(host.Options{})); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no file: %v; want fs.ErrNotExist", err)
	}

	sys = hostfake.New(host.Options{})
	sys.AddFile("/var/lib/dpkg/status-old", data, 0o644, 0, 0)
	sys.AddSymlink(deb.StatusFile, "/var/lib/dpkg/status-old")
	if _, err := deb.ReadStatus(ctx, sys); !errors.Is(err, host.ErrSymlink) {
		t.Errorf("symlink: %v; want host.ErrSymlink", err)
	}

	sys = hostfake.New(host.Options{})
	sys.AddFile(deb.StatusFile, data, 0o644, 0, 0)
	restore := deb.SetMaxStatus(int64(len(data) - 1))
	defer restore()
	if _, err := deb.ReadStatus(ctx, sys); err == nil || !strings.Contains(err.Error(), "over") {
		t.Errorf("over the limit: %v; want an error", err)
	}
}
