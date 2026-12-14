package deb_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/cve/deb"
)

// TestParseShowRecorded: deb13-vm, ubu2204-test-123 and ubuntu26-vm, the
// output cut to its Package, Version, Source and Status lines when
// recorded; Ubuntu's has Version before Source in some paragraphs.
func TestParseShowRecorded(t *testing.T) {
	sh := func(name, version, source, sourceVersion string) deb.Show {
		return deb.Show{Package: name, Version: version, Source: source, SourceVersion: sourceVersion}
	}
	for _, tc := range []struct {
		file string
		want []deb.Show
	}{
		{"show-deb13", []deb.Show{
			sh("openssl", "3.5.10-1~deb13u1", "openssl", "3.5.10-1~deb13u1"),
			sh("openssl", "3.5.9-1~deb13u1", "openssl", "3.5.9-1~deb13u1"),
			sh("openssh-server", "1:10.6p2-1~bpo13+1", "openssh", "1:10.6p2-1~bpo13+1"),
			sh("openssh-server", "1:10.0p1-7+deb13u4", "openssh", "1:10.0p1-7+deb13u4"),
			sh("openssh-server", "1:10.0p1-7+deb13u2", "openssh", "1:10.0p1-7+deb13u2"),
			sh("libc6", "2.41-12+deb13u6", "glibc", "2.41-12+deb13u6"),
			sh("libc6", "2.41-12+deb13u5", "glibc", "2.41-12+deb13u5"),
		}},
		{"show-ubu2204", []deb.Show{
			sh("openssl", "3.0.2-0ubuntu1.31", "openssl", "3.0.2-0ubuntu1.31"),
			sh("openssl", "3.0.2-0ubuntu1", "openssl", "3.0.2-0ubuntu1"),
			sh("openssh-server", "1:8.9p1-3ubuntu0.18", "openssh", "1:8.9p1-3ubuntu0.18"),
			sh("openssh-server", "1:8.9p1-3", "openssh", "1:8.9p1-3"),
			sh("libc6", "2.35-0ubuntu3.19", "glibc", "2.35-0ubuntu3.19"),
			sh("libc6", "2.35-0ubuntu3", "glibc", "2.35-0ubuntu3"),
		}},
		{"show-ubuntu26", []deb.Show{
			sh("openssl", "3.5.5-1ubuntu3.8", "openssl", "3.5.5-1ubuntu3.8"),
			sh("openssl", "3.5.5-1ubuntu3", "openssl", "3.5.5-1ubuntu3"),
			sh("openssh-server", "1:10.2p1-2ubuntu3.8", "openssh", "1:10.2p1-2ubuntu3.8"),
			sh("openssh-server", "1:10.2p1-2ubuntu3", "openssh", "1:10.2p1-2ubuntu3"),
			sh("libc6", "2.43-2ubuntu2.8", "glibc", "2.43-2ubuntu2.8"),
			sh("libc6", "2.43-2ubuntu2", "glibc", "2.43-2ubuntu2"),
		}},
	} {
		got, err := deb.ParseShow(readTestdata(t, tc.file))
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: ParseShow =\n%+v, %v\nwant\n%+v", tc.file, got, err, tc.want)
		}
	}
}

// TestParseShowWhole: a paragraph as apt-cache show prints it whole, with
// a binNMU whose source version is not its own, and fields over several
// lines that are not read.
func TestParseShowWhole(t *testing.T) {
	out := strings.Join([]string{
		"Package: bash",
		"Version: 5.2.37-2+b10",
		"Architecture: amd64",
		"Source: bash (5.2.37-2)",
		"Description-en: GNU Bourne Again SHell",
		" Bash is an sh-compatible command language interpreter.",
		" .",
		" More.",
		"Description-md5: 3522aa7b4374048d6450e348a5bb45d9",
		"",
		"",
	}, "\n")
	want := []deb.Show{{Package: "bash", Version: "5.2.37-2+b10", Arch: "amd64", Source: "bash", SourceVersion: "5.2.37-2"}}
	if got, err := deb.ParseShow([]byte(out)); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("ParseShow = %+v, %v; want %+v", got, err, want)
	}
}

// TestParseShowRefuses: a paragraph missing what is read, or a form not
// deb822, refuses the whole output.
func TestParseShowRefuses(t *testing.T) {
	for name, out := range map[string]string{
		"no Package":      "Version: 1.0\n",
		"no Version":      "Package: bash\n",
		"bad Source":      "Package: bash\nVersion: 1.0\nSource: bash (1.0\n",
		"bad Arch":        "Package: bash\nVersion: 1.0\nArchitecture: x 86\n",
		"Source on lines": "Package: bash\nVersion: 1.0\nSource: bash\n (1.0)\n",
		"notice":          "N: Unable to locate package foo\n",
		"cut short":       "Package: bash\nVersion: 1.0",
		"field twice":     "Package: bash\nVersion: 1.0\nVersion: 1.1\n",
	} {
		if got, err := deb.ParseShow([]byte(out)); err == nil {
			t.Errorf("%s: ParseShow = %+v; want an error", name, got)
		}
	}
}

// TestParseShowFull: the three hosts' "apt-cache show openssl bash libc6",
// every paragraph whole: Description, Tag and Breaks over several lines,
// a binNMU whose source version is not its own (bash on deb13-vm).
func TestParseShowFull(t *testing.T) {
	sh := func(name, version, source, sourceVersion string) deb.Show {
		return deb.Show{Package: name, Version: version, Arch: "amd64", Source: source, SourceVersion: sourceVersion}
	}
	for _, tc := range []struct {
		file string
		want []deb.Show
	}{
		{"show-full-deb13", []deb.Show{
			sh("openssl", "3.5.10-1~deb13u1", "openssl", "3.5.10-1~deb13u1"),
			sh("openssl", "3.5.9-1~deb13u1", "openssl", "3.5.9-1~deb13u1"),
			sh("bash", "5.2.37-2+b10", "bash", "5.2.37-2"),
			sh("libc6", "2.41-12+deb13u6", "glibc", "2.41-12+deb13u6"),
			sh("libc6", "2.41-12+deb13u5", "glibc", "2.41-12+deb13u5"),
		}},
		{"show-full-ubu2204", []deb.Show{
			sh("openssl", "3.0.2-0ubuntu1.31", "openssl", "3.0.2-0ubuntu1.31"),
			sh("openssl", "3.0.2-0ubuntu1", "openssl", "3.0.2-0ubuntu1"),
			sh("bash", "5.1-6ubuntu1.1", "bash", "5.1-6ubuntu1.1"),
			sh("bash", "5.1-6ubuntu1", "bash", "5.1-6ubuntu1"),
			sh("libc6", "2.35-0ubuntu3.19", "glibc", "2.35-0ubuntu3.19"),
			sh("libc6", "2.35-0ubuntu3", "glibc", "2.35-0ubuntu3"),
		}},
		{"show-full-ubuntu26", []deb.Show{
			sh("openssl", "3.5.5-1ubuntu3.8", "openssl", "3.5.5-1ubuntu3.8"),
			sh("openssl", "3.5.5-1ubuntu3", "openssl", "3.5.5-1ubuntu3"),
			sh("bash", "5.3-2ubuntu1", "bash", "5.3-2ubuntu1"),
			sh("libc6", "2.43-2ubuntu2.8", "glibc", "2.43-2ubuntu2.8"),
			sh("libc6", "2.43-2ubuntu2", "glibc", "2.43-2ubuntu2"),
		}},
	} {
		data := readTestdata(t, tc.file)
		if !strings.Contains(string(data), "\n ") {
			t.Fatalf("%s: no continuation line", tc.file)
		}
		got, err := deb.ParseShow(data)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: ParseShow =\n%+v, %v\nwant\n%+v", tc.file, got, err, tc.want)
		}
	}
}

// TestParseShowFor: each package asked needs a paragraph, matched by name,
// architecture and version where given; one left out is a *MissingError
// naming it, as is every package asked of empty output.
func TestParseShowFor(t *testing.T) {
	out := readTestdata(t, "show-full-deb13")
	for _, want := range [][]string{
		{"openssl", "bash", "libc6"},
		{"bash=5.2.37-2+b10", "libc6:amd64", "openssl:amd64=3.5.9-1~deb13u1"},
		nil,
	} {
		if got, err := deb.ParseShowFor(out, want); err != nil || len(got) != 5 {
			t.Errorf("ParseShowFor(%v) = %d paragraphs, %v", want, len(got), err)
		}
	}
	for _, tc := range []struct {
		out  []byte
		want []string
		miss string
	}{
		{out, []string{"openssl", "openssh-server"}, "openssh-server"},
		{out, []string{"libc6:i386"}, "libc6:i386"},
		{out, []string{"bash=5.2.37-2"}, "bash=5.2.37-2"},
		{out, []string{"libc6:amd64=2.41-12+deb13u4"}, "libc6:amd64=2.41-12+deb13u4"},
		{nil, []string{"bash"}, "bash"},
		{[]byte{}, []string{"bash", "openssl"}, "bash"},
	} {
		got, err := deb.ParseShowFor(tc.out, tc.want)
		var me *deb.MissingError
		if !errors.As(err, &me) || me.Package != tc.miss || me.Command != "apt-cache show" || got != nil {
			t.Errorf("ParseShowFor(%v) = %v, %v; want missing %s", tc.want, got, err, tc.miss)
		}
	}
	if _, err := deb.ParseShowFor([]byte("Package: bash\n"), []string{"bash"}); err == nil || errors.As(err, new(*deb.MissingError)) {
		t.Errorf("a paragraph with no Version: %v; want ParseShow's error", err)
	}
}
