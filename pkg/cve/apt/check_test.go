package apt_test

import (
	"bytes"
	"context"
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/cve/apt"
	"github.com/abbott/hardn/pkg/cve/deb"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

// caseHost is the recorded host with extra paragraphs added to its status
// file, apt-cache policy answering each name asked with its block in
// blocks, and apt-cache show each "name=version" with its paragraph in
// shows. The case's feed names none of the recorded packages.
func caseHost(t *testing.T, extra string, blocks, shows map[string]string) *hostfake.System {
	t.Helper()
	sys := hostfake.New(host.Options{})
	sys.AddFile(deb.StatusFile, []byte(read(t, "status-deb13")+extra), 0o644, 0, 0)
	addLists(t, sys)
	sys.Respond(hostfake.Response{Stdout: packageFiles(t)}, "apt-cache", "policy")
	sys.Handler = func(argv []string, _ []byte) hostfake.Response {
		var b strings.Builder
		for _, a := range argv[2:] {
			switch argv[1] {
			case "policy":
				b.WriteString(blocks[a])
			case "show":
				b.WriteString(shows[a])
			}
		}
		return hostfake.Response{Stdout: b.String()}
	}
	return sys
}

// policyRuns are the argv of the apt-cache policy runs with arguments.
func policyRuns(sys *hostfake.System) [][]string {
	var out [][]string
	for _, r := range sys.Runs() {
		if len(r) > 2 && r[1] == "policy" {
			out = append(out, r)
		}
	}
	return out
}

func paragraph(name, source, version, state string) string {
	return fmt.Sprintf("\nPackage: %s\nStatus: install ok %s\nArchitecture: amd64\nSource: %s\nVersion: %s\n", name, state, source, version)
}

// TestCheckOriginBeforeVersion: a package the feed has a line with "F"
// for, whose installed build reads as fixed by its version, is still
// asked of apt-cache policy, and one installed from a third party is
// NotFromVendor, never clean. The vendor's, fixed, is clean.
func TestCheckOriginBeforeVersion(t *testing.T) {
	feed := feedOf(t, "VERSION 1\nCVE-2026-0101,,\nCVE-2026-0102,,\n\nbaz,0,S  F,2.0-1,1.0-1+deb13u1\nqux,1,S  F,2.0-1,\n\nbaz,libbaz1\n")
	sys := caseHost(t, paragraph("libbaz1", "baz", "9.0-1", "installed")+paragraph("libqux1", "qux", "3.0-1", "installed"), map[string]string{
		"libbaz1": "libbaz1:\n  Installed: 9.0-1\n  Candidate: 9.0-1\n  Version table:\n *** 9.0-1 500\n" + idxNginx + idxStatus,
		"libqux1": "libqux1:\n  Installed: 3.0-1\n  Candidate: 3.0-1\n  Version table:\n *** 3.0-1 500\n" + idxMain + idxStatus,
	}, nil)
	r := apt.Check(context.Background(), sys, feed, apt.Debian)
	if r.Status != apt.StatusChecked {
		t.Fatalf("%+v", r)
	}
	if runs := policyRuns(sys); !reflect.DeepEqual(runs, [][]string{{"apt-cache", "policy", "libbaz1", "libqux1"}}) {
		t.Errorf("policy runs %q", runs)
	}
	want := []apt.NotFromVendor{{Package: "libbaz1", Source: "baz", Installed: "9.0-1", Candidate: "9.0-1",
		Origin: apt.OriginCheck{Installed: apt.OriginOther, Candidate: apt.OriginOther, Name: "nginx"}}}
	if !reflect.DeepEqual(r.NotFromVendor, want) || len(r.Unknown) != 0 || len(r.Groups) != 0 || r.Covered() {
		t.Errorf("not from vendor %+v, unknown %+v, groups %+v", r.NotFromVendor, r.Unknown, r.Groups)
	}
}

// TestCheckCandidateNotInFeed: a candidate above the installed version and
// above every fix the feed names, still vulnerable by the test, is
// Unknown; an installed version between two named fixes is listed as
// vulnerable, fixed by the later one.
func TestCheckCandidateNotInFeed(t *testing.T) {
	feed := feedOf(t, "VERSION 1\nCVE-2026-0201,,\nCVE-2026-0202,,\n\n"+
		"aaa,0,S  F,2.0-1,1.0-1+deb13u1 1.0-1+deb13u2\nbbb,1,S  F,2.0-1,1.0-1+deb13u1 1.0-1+deb13u3\n\naaa,libaaa1\n")
	block := func(name, installed, candidate string) string {
		return name + ":\n  Installed: " + installed + "\n  Candidate: " + candidate + "\n  Version table:\n     " + candidate + " 500\n" +
			idxSecurity + " *** " + installed + " 500\n" + idxMain + idxStatus
	}
	show := func(name, source, version string) string {
		return "Package: " + name + "\nSource: " + source + "\nVersion: " + version + "\nArchitecture: amd64\n\n"
	}
	sys := caseHost(t, paragraph("libaaa1", "aaa", "1.0-1", "installed")+paragraph("libbbb1", "bbb", "1.0-1+deb13u2", "installed"), map[string]string{
		"libaaa1": block("libaaa1", "1.0-1", "1.0-1+deb13u3"),
		"libbbb1": block("libbbb1", "1.0-1+deb13u2", "1.0-1+deb13u3"),
	}, map[string]string{
		"libaaa1=1.0-1+deb13u3": show("libaaa1", "aaa", "1.0-1+deb13u3"),
		"libbbb1=1.0-1+deb13u3": show("libbbb1", "bbb", "1.0-1+deb13u3"),
	})
	r := apt.Check(context.Background(), sys, feed, apt.Debian)
	if !reflect.DeepEqual(r.Unknown, []apt.Unknown{{Package: "libaaa1", Source: "aaa", Version: "1.0-1+deb13u3", Why: apt.WhyNotInFeed}}) {
		t.Errorf("unknown %+v", r.Unknown)
	}
	if got := r.CVEs(); !slices.Equal(got, []string{"CVE-2026-0202"}) || len(r.Groups) != 1 || r.Groups[0].Binaries[0].Installed != "1.0-1+deb13u2" {
		t.Errorf("listed %q, groups %+v", got, r.Groups)
	}
}

// TestVulnerableBetweenFixes pins the reading that lists more: a version
// between two named fixes equals neither, and reads as vulnerable.
func TestVulnerableBetweenFixes(t *testing.T) {
	e := feedOf(t, "VERSION 1\nCVE-2026-1,,\n\nfoo,0,S  F,2.0-1,1.0-1+deb13u1 1.0-1+deb13u3\n\nfoo,\n").Package("foo")[0]
	for v, want := range map[string]bool{"1.0-1": true, "1.0-1+deb13u1": false, "1.0-1+deb13u2": true, "1.0-1+deb13u3": false, "1.0-1+deb13u4": true} {
		pv, err := deb.ParseVersion(v)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := e.Vulnerable(pv); err != nil || got != want {
			t.Errorf("%s: %v, %v; want %v", v, got, err, want)
		}
	}
}

// TestCheckKernelScope: kernel images go to Kernels; header packages and
// linux-libc-dev are skipped, not asked of apt; any other binary of a
// kernel source is checked by the rule; one of a linux-signed-* source
// is looked up under linux, and its signed source version is not compared.
func TestCheckKernelScope(t *testing.T) {
	feed := feedOf(t, "VERSION 1\nCVE-2026-0301,,\n\nlinux,0,S  F,6.12.122-1,6.12.121-1\n\nlinux,bpftool linux-libc-dev\n")
	extra := "\nPackage: bpftool\nStatus: install ok installed\nArchitecture: amd64\nSource: linux (6.12.120-1)\nVersion: 7.5.0+6.12.120-1\n" +
		"\nPackage: linux-libc-dev\nStatus: install ok installed\nArchitecture: all\nSource: linux\nVersion: 6.12.120-1\n" +
		"\nPackage: linux-headers-6.12.120-common\nStatus: install ok installed\nArchitecture: all\nSource: linux\nVersion: 6.12.120-1\n" +
		"\nPackage: usbip\nStatus: install ok installed\nArchitecture: amd64\nSource: linux-signed-amd64 (6.12.120+1)\nVersion: 2.0+6.12.120-1\n"
	sys := caseHost(t, extra, map[string]string{
		"bpftool": "bpftool:\n  Installed: 7.5.0+6.12.120-1\n  Candidate: 7.5.0+6.12.121-1\n  Version table:\n     7.5.0+6.12.121-1 500\n" +
			idxSecurity + " *** 7.5.0+6.12.120-1 500\n" + idxMain + idxStatus,
	}, map[string]string{
		"bpftool=7.5.0+6.12.121-1": "Package: bpftool\nSource: linux (6.12.121-1)\nVersion: 7.5.0+6.12.121-1\nArchitecture: amd64\n\n",
	})
	r := apt.Check(context.Background(), sys, feed, apt.Debian)
	if runs := policyRuns(sys); !reflect.DeepEqual(runs, [][]string{{"apt-cache", "policy", "bpftool"}}) {
		t.Errorf("policy runs %q", runs)
	}
	if len(r.Groups) != 1 || r.Groups[0].Source != "linux" || r.Groups[0].Binaries[0].Name != "bpftool" || !slices.Equal(r.CVEs(), []string{"CVE-2026-0301"}) {
		t.Errorf("groups %+v", r.Groups)
	}
	wantK := []apt.KernelGroup{{Source: "linux-signed-amd64", Packages: []apt.KernelPackage{{Package: "linux-image-6.12.121+deb13-cloud-amd64",
		Version: "6.12.121-1", SourceVersion: "6.12.121+1", Class: apt.KernelImage, State: deb.Installed}}}}
	if !reflect.DeepEqual(r.Kernels, wantK) {
		t.Errorf("kernels %+v", r.Kernels)
	}
	if !reflect.DeepEqual(r.Unknown, []apt.Unknown{{Package: "usbip", Source: "linux-signed-amd64", Version: "6.12.120+1", Why: apt.WhySignedSource}}) {
		t.Errorf("unknown %+v", r.Unknown)
	}
}

// TestCheckBlankKey: a line with "F" and a blank key flag makes the
// package it may name, by source or by binary, Unknown, never compared.
func TestCheckBlankKey(t *testing.T) {
	feed := feedOf(t, "VERSION 1\nCVE-2026-0401,,\nCVE-2026-0402,,\n\nlibqux1,0,   F,2.0-1,\nquux,1,   F,2.0-1,\n\nquux,libquux1\n")
	sys := caseHost(t, paragraph("libqux1", "qux", "1.0-1", "installed")+paragraph("libquux1", "quux", "1.0-1", "installed"), nil, nil)
	r := apt.Check(context.Background(), sys, feed, apt.Debian)
	want := []apt.Unknown{{Package: "libqux1", Source: "qux", Why: apt.WhyKey}, {Package: "libquux1", Source: "quux", Why: apt.WhyKey}}
	if !reflect.DeepEqual(r.Unknown, want) || r.Covered() {
		t.Errorf("unknown %+v", r.Unknown)
	}
	if runs := policyRuns(sys); len(runs) != 0 {
		t.Errorf("policy runs %q", runs)
	}
}

// raceDetector is set in a build with -race (race_test.go).
var raceDetector bool

// TestParseFeedStreams: the decompressed feed is read a line at a time.
// A feed of 32 MB whose bulk is the third block, which Feed does not
// keep, is parsed allocating a small part of its size; reading it whole,
// then as a string and a slice of lines, allocates three times it. With
// -race the size is not checked: sync.Pool then drops values at random, so
// regexp allocates its matching state again and again.
func TestParseFeedStreams(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("VERSION 1\nCVE-2026-1,,d\n\nfoo,0,S  F,1.0-2,1.0-1+deb13u1\n\n")
	line := "," + strings.TrimSpace(strings.Repeat("libsomething-binary-package ", 7)) + "\n"
	for i := 0; b.Len() < 32<<20; i++ {
		fmt.Fprintf(&b, "src%07d%s", i, line)
	}
	size := b.Len()
	data := compress(t, b.String())
	b = bytes.Buffer{}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f, err := apt.ParseFeed(data)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if f.Sources < 100_000 || len(f.Entries) != 1 {
		t.Fatalf("sources %d, entries %d", f.Sources, len(f.Entries))
	}
	got := after.TotalAlloc - before.TotalAlloc
	t.Logf("allocated %d bytes for a %d-byte feed", got, size)
	if !raceDetector && got > uint64(size/8) {
		t.Errorf("allocated %d bytes for a %d-byte feed", got, size)
	}
}
