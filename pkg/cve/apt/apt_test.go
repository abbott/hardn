package apt_test

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/cve/apt"
	"github.com/abbott/hardn/pkg/cve/deb"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

func read(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func compress(t *testing.T, text string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	if _, err := w.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func feedOf(t *testing.T, text string) *apt.Feed {
	t.Helper()
	f, err := apt.ParseFeed(compress(t, text))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// TestParseFeedExcerpt reads the real excerpt: every line kept, each id's
// kind, each flag's value, the blank key read as binary.
func TestParseFeedExcerpt(t *testing.T) {
	text := read(t, "debsecan-trixie-excerpt")
	data := compress(t, text)
	f, err := apt.ParseFeed(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Vulns) != 9 || len(f.Entries) != 9 || f.Sources != 6 {
		t.Fatalf("vulns %d, entries %d, sources %d", len(f.Vulns), len(f.Entries), f.Sources)
	}
	if n, err := apt.Count(data); err != nil || n != 9 {
		t.Errorf("Count = %d, %v", n, err)
	}
	kinds := map[apt.Kind]int{}
	for _, v := range f.Vulns {
		kinds[v.Kind]++
	}
	if kinds[apt.KindCVE] != 8 || kinds[apt.KindTEMP] != 1 {
		t.Errorf("kinds %v", kinds)
	}
	ssh := f.Package("openssh")
	if len(ssh) != 3 {
		t.Fatalf("openssh: %d entries", len(ssh))
	}
	e := ssh[1]
	if f.Vulns[e.Vuln].ID != "CVE-2026-3497" || !e.Fixed || e.Keyed != apt.KeySource || e.Urgency != apt.UrgencyNone ||
		e.Remote != apt.RemoteNo || e.Unstable != "1:10.2p1-6" || len(e.Other) != 7 || e.Other[0] != "1:10.0p1-7+deb13u2" {
		t.Errorf("openssh CVE-2026-3497: %+v", e)
	}
	if e := ssh[2]; e.Fixed || e.Urgency != apt.UrgencyLow || e.Other != nil {
		t.Errorf("openssh without F: %+v", e)
	}
	if e := f.Package("mistral")[0]; f.Vulns[e.Vuln].Kind != apt.KindTEMP || e.Remote != apt.RemoteUnknown || e.Unstable != "" || !e.Fixed {
		t.Errorf("mistral: %+v", e)
	}
	if e := f.Package("kfreebsd-11")[0]; e.Keyed != apt.KeyBlank || e.Fixed {
		t.Errorf("kfreebsd-11: %+v", e)
	}
	if len(f.Package("-node-node-forge")) != 1 || len(f.Package("bash")) != 0 {
		t.Errorf("by package")
	}
	// "undetermined", as served, is kept and refused when compared.
	adplug := f.Package("adplug")[0]
	if _, err := adplug.Vulnerable(deb.Version{Upstream: "1.0"}); !errors.Is(err, deb.ErrVersion) {
		t.Errorf("adplug: %v", err)
	}
}

func TestVulnerable(t *testing.T) {
	f := feedOf(t, read(t, "debsecan-trixie-excerpt"))
	ssh := f.Package("openssh")[1] // unstable 1:10.2p1-6, other u2, u3, u4, deb11, deb12
	ctr := f.Package("containerd")[0]
	for _, c := range []struct {
		e    apt.Entry
		v    string
		want bool
	}{
		{ssh, "1:10.0p1-7+deb13u1", true},
		{ssh, "1:10.0p1-7+deb13u2", false},
		{ssh, "1:10.0p1-7+deb13u4", false},
		{ssh, "1:10.0p1-7+deb13u5", true}, // a later build the feed does not name
		{ssh, "1:10.2p1-6", false},
		{ssh, "1:10.3p1-1", false},
		{ssh, "10.3p1-1", true}, // no epoch: below
		{ctr, "1.7.24~ds1-6+deb13u2", false},
		{ctr, "1.7.24~ds1-6+deb13u3", true},
		{ctr, "2.0-1", true}, // no unstable version: only the listed ones are fixed
	} {
		v, err := deb.ParseVersion(c.v)
		if err != nil {
			t.Fatal(err)
		}
		got, err := c.e.Vulnerable(v)
		if err != nil || got != c.want {
			t.Errorf("%s %s: %v, %v; want %v", c.e.Package, c.v, got, err, c.want)
		}
	}
}

// TestVulnerableOtherSuites: a suite's feed names, in other_fixed_versions,
// the fixed versions of every suite, not only its own. In the trixie feed
// of 2026-12-13, 5,944 of linux's 6,318 lines with "F" name bookworm's
// 6.1.x beside trixie's 6.12.x (line 117,824, CVE-2026-100015: "6.1.194-1
// 6.12.121-1"), and 4,946 of the feed's 13,223 lines with "F" name a
// "+deb11"/"+deb12" version. A version above another suite's fix is not
// fixed: read as "at or above the lowest named", 6.12.116-1 would hide
// 1,515 of the 1,641 CVEs it has. The feed names 6.12.116-1 itself on the
// 4,677 lines whose trixie fix is at or below it.
func TestVulnerableOtherSuites(t *testing.T) {
	f := feedOf(t, "VERSION 1\nCVE-2026-1,,\nCVE-2026-2,,\n\n"+
		"linux,0,S  F,7.3.4-1,6.1.194-1 6.12.121-1\n"+
		"linux,1,S  F,6.16.3-1,6.1.147-1 6.1.194-1 6.12.115-2 6.12.116-1 6.12.117-1 6.12.121-1\n\nlinux,\n")
	es := f.Package("linux")
	for _, c := range []struct {
		e    apt.Entry
		v    string
		want bool
	}{
		{es[0], "6.1.194-1", false},
		{es[0], "6.12.116-1", true}, // above bookworm's fix, below trixie's
		{es[0], "6.12.121-1", false},
		{es[1], "6.12.116-1", false},
		{es[1], "6.12.121-1", false},
	} {
		v, err := deb.ParseVersion(c.v)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := c.e.Vulnerable(v); err != nil || got != c.want {
			t.Errorf("%s at %s: %v, %v; want %v", f.Vulns[c.e.Vuln].ID, c.v, got, err, c.want)
		}
	}
}

func TestParseFeedMalformed(t *testing.T) {
	good := "VERSION 1\nCVE-2026-1,,d\nTEMP-1234567-ABCDEF,,\n\nfoo,0,S  F,1.0-2,1.0-1+deb13u1 1.0-1+deb13u2\nfoo,1,SM? ,,\n\nfoo,libfoo1 libfoo-dev\n"
	if _, err := apt.ParseFeedText([]byte(good)); err != nil {
		t.Fatalf("good: %v", err)
	}
	for name, text := range map[string]string{
		"empty":            "",
		"no last newline":  strings.TrimSuffix(good, "\n"),
		"carriage return":  strings.Replace(good, "d\n", "d\r\n", 1),
		"header":           strings.Replace(good, "VERSION 1", "VERSION 2", 1),
		"one blank":        strings.Replace(good, "\n\nfoo,libfoo1", "\nfoo,libfoo1", 1),
		"three blanks":     good + "\nbar,\n",
		"no vulnerability": "VERSION 1\n\nfoo,0,S  F,,\n\n",
		"no package":       "VERSION 1\nCVE-2026-1,,\n\n\nfoo,\n",
		"id":               strings.Replace(good, "CVE-2026-1,,d", "CVE 2026,,d", 1),
		"vuln fields":      strings.Replace(good, "CVE-2026-1,,d", "CVE-2026-1", 1),
		"vuln flags":       strings.Replace(good, "CVE-2026-1,,d", "CVE-2026-1,S,d", 1),
		"id twice":         strings.Replace(good, "TEMP-1234567-ABCDEF,,", "CVE-2026-1,,", 1),
		"4 fields":         strings.Replace(good, "foo,1,SM? ,,", "foo,1,SM? ,", 1),
		"6 fields":         strings.Replace(good, "foo,1,SM? ,,", "foo,1,SM? ,,,", 1),
		"package":          strings.Replace(good, "foo,1,SM? ,,", "Foo,1,SM? ,,", 1),
		"index range":      strings.Replace(good, "foo,1,SM? ,,", "foo,2,SM? ,,", 1),
		"index form":       strings.Replace(good, "foo,1,SM? ,,", "foo,01,SM? ,,", 1),
		"index sign":       strings.Replace(good, "foo,1,SM? ,,", "foo,-1,SM? ,,", 1),
		"flags short":      strings.Replace(good, "foo,1,SM? ,,", "foo,1,SM?,,", 1),
		"flag key":         strings.Replace(good, "foo,1,SM? ,,", "foo,1,XM? ,,", 1),
		"flag urgency":     strings.Replace(good, "foo,1,SM? ,,", "foo,1,SU? ,,", 1),
		"flag remote":      strings.Replace(good, "foo,1,SM? ,,", "foo,1,SMX ,,", 1),
		"flag fix":         strings.Replace(good, "foo,1,SM? ,,", "foo,1,SM?f,,", 1),
		"unstable version": strings.Replace(good, "1.0-2,", "1.0 2,", 1),
		"other version":    strings.Replace(good, "1.0-1+deb13u1 1.0-1+deb13u2", "1.0-1+deb13u1  1.0-1+deb13u2", 1),
		"entry twice":      strings.Replace(good, "foo,1,SM? ,,", "foo,0,SM? ,,", 1),
		"binaries form":    strings.Replace(good, "foo,libfoo1 libfoo-dev", "foo libfoo1", 1),
		"binary name":      strings.Replace(good, "libfoo1 libfoo-dev", "libfoo1 LibFoo", 1),
	} {
		if _, err := apt.ParseFeedText([]byte(text)); !errors.Is(err, apt.ErrFeed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The compressed form: not zlib, cut, and bytes after the stream.
	data := compress(t, good)
	for name, b := range map[string][]byte{
		"not zlib": []byte(good),
		"cut":      data[:len(data)-6],
		"trailing": append(slices.Clone(data), 0),
	} {
		if _, err := apt.ParseFeed(b); err == nil {
			t.Errorf("%s: parsed", name)
		}
		if _, err := apt.Count(b); err == nil {
			t.Errorf("%s: counted", name)
		}
	}
}

func TestInReleaseName(t *testing.T) {
	for _, c := range [][3]string{
		{"mirror+file:/etc/apt/mirrors/debian.list", "trixie", "_etc_apt_mirrors_debian.list_dists_trixie_InRelease"},
		{"mirror+file:/etc/apt/mirrors/debian-security.list", "trixie-security", "_etc_apt_mirrors_debian-security.list_dists_trixie-security_InRelease"},
		{"http://security.ubuntu.com/ubuntu", "jammy-security", "security.ubuntu.com_ubuntu_dists_jammy-security_InRelease"},
		{"https://user:pw@deb.example.org:8443/debian/", "trixie", "deb.example.org:8443_debian_dists_trixie_InRelease"},
		{"http://deb.example.org/my_repo~x", "buster/updates", "deb.example.org_my%5frepo%7ex_dists_buster_updates_InRelease"},
	} {
		if got := apt.InReleaseName(c[0], c[1]); got != c[2] {
			t.Errorf("InReleaseName(%q, %q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

// addLists seeds ListsDir from the recorded listing: its files, and the
// directory itself and its subdirectories (partial), each with its
// recorded mtime.
func addLists(t *testing.T, sys *hostfake.System) {
	t.Helper()
	sc := bufio.NewScanner(strings.NewReader(read(t, "apt-lists-ls-deb13")))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 9 || f[8] == ".." {
			continue
		}
		mt, err := time.Parse("2006-01-02 15:04:05.999999999 -0700", f[5]+" "+f[6]+" "+f[7])
		if err != nil {
			t.Fatal(err)
		}
		name := apt.ListsDir + "/" + f[8]
		switch {
		case f[8] == ".":
			name = apt.ListsDir
			sys.AddDir(name, 0o755, 0, 0)
		case strings.HasPrefix(f[0], "d"):
			sys.AddDir(name, 0o755, 0, 0)
		case strings.HasPrefix(f[0], "-"):
			sys.AddFile(name, nil, 0o644, 0, 0)
		default:
			continue
		}
		sys.SetModTime(name, mt)
	}
}

// addAptAge seeds the lists of a recorded aptage excerpt: ListsDir and
// partial with their mtimes, and each InRelease with its mtime, its
// recorded Date and Valid-Until lines inside a clearsigned file's frame.
func addAptAge(t *testing.T, sys *hostfake.System, name string) {
	t.Helper()
	parse := func(s string) time.Time {
		mt, err := time.Parse("2006-01-02 15:04:05.999999999 -0700", s)
		if err != nil {
			t.Fatal(err)
		}
		return mt
	}
	type inRelease struct {
		path   string
		mtime  time.Time
		fields []string
	}
	var files []*inRelease
	var section string
	for _, l := range strings.Split(strings.TrimSuffix(read(t, name), "\n"), "\n") {
		switch {
		case strings.HasPrefix(l, "====="):
			section = l
		case section == "=====stat":
			f := strings.Fields(l)
			if f[3] == apt.ListsDir || f[3] == apt.ListsPartial {
				sys.AddDir(f[3], 0o755, 0, 0)
				sys.SetModTime(f[3], parse(f[0]+" "+f[1]+" "+f[2]))
			}
		case strings.HasPrefix(l, "/"):
			files = append(files, &inRelease{path: l})
		case strings.HasPrefix(l, "  mtime "):
			files[len(files)-1].mtime = parse(strings.TrimPrefix(l, "  mtime "))
		default:
			f := files[len(files)-1]
			f.fields = append(f.fields, strings.TrimPrefix(l, "  "))
		}
	}
	for _, f := range files {
		body := "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: x\n" + strings.Join(f.fields, "\n") +
			"\nSHA256:\n 0123 1 main/Release\n-----BEGIN PGP SIGNATURE-----\n\nx\n-----END PGP SIGNATURE-----\n"
		sys.AddFile(f.path, []byte(body), 0o644, 0, 0)
		sys.SetModTime(f.path, f.mtime)
	}
}

func TestReadListsRecorded(t *testing.T) {
	ctx := context.Background()
	sys := hostfake.New(host.Options{})
	addLists(t, sys)
	addAptAge(t, sys, "aptage-deb13")
	files, err := deb.ParsePackageFiles([]byte(read(t, "policy-noarg-deb13")))
	if err != nil {
		t.Fatal(err)
	}
	l, err := apt.ReadLists(ctx, sys, files, apt.Debian)
	if err != nil {
		t.Fatal(err)
	}
	utc := func(y int, m time.Month, d, h, mi, s, ns int) time.Time {
		return time.Date(y, m, d, h, mi, s, ns, time.UTC)
	}
	// Backports' o= is "Debian Backports": not Debian's, not counted.
	want := []apt.ListFile{
		{Name: "_etc_apt_mirrors_debian-security.list_dists_trixie-security_InRelease", URI: "mirror+file:/etc/apt/mirrors/debian-security.list", Suite: "trixie-security",
			ModTime: utc(2026, 12, 12, 15, 52, 41, 0), ValidUntil: utc(2026, 12, 19, 15, 52, 40, 0)},
		{Name: "_etc_apt_mirrors_debian.list_dists_trixie-updates_InRelease", URI: "mirror+file:/etc/apt/mirrors/debian.list", Suite: "trixie-updates",
			ModTime: utc(2026, 12, 13, 2, 8, 37, 0), ValidUntil: utc(2026, 12, 20, 2, 7, 11, 0)},
		{Name: "_etc_apt_mirrors_debian.list_dists_trixie_InRelease", URI: "mirror+file:/etc/apt/mirrors/debian.list", Suite: "trixie",
			ModTime: utc(2026, 11, 21, 9, 19, 34, 0)},
	}
	checked := utc(2026, 12, 13, 7, 42, 4, 993163519)
	same := len(l.Files) == len(want)
	for i := 0; same && i < len(want); i++ {
		g, w := l.Files[i], want[i]
		same = g.Name == w.Name && g.URI == w.URI && g.Suite == w.Suite && g.ModTime.Equal(w.ModTime) && g.ValidUntil.Equal(w.ValidUntil)
	}
	if !same || len(l.Missing) != 0 || len(l.Unread) != 0 {
		t.Fatalf("files %+v, missing %q, unread %q", l.Files, l.Missing, l.Unread)
	}
	// Checked is partial's mtime, the day apt refreshed the lists, not
	// trixie's InRelease's 2026-11-21; ValidUntil the security suite's.
	if !l.Checked.Equal(checked) || l.From != apt.CheckedPartial || !l.ValidUntil.Equal(utc(2026, 12, 19, 15, 52, 40, 0)) {
		t.Errorf("checked %v from %v, valid until %v", l.Checked, l.From, l.ValidUntil)
	}

	// No partial: ListsDir's mtime.
	if err := sys.Remove(ctx, apt.ListsPartial); err != nil {
		t.Fatal(err)
	}
	sys.SetModTime(apt.ListsDir, checked.Add(-time.Hour))
	if l, err = apt.ReadLists(ctx, sys, files, apt.Debian); err != nil || !l.Checked.Equal(checked.Add(-time.Hour)) || l.From != apt.CheckedListsDir {
		t.Errorf("no partial: checked %v from %v, %v", l.Checked, l.From, err)
	}

	// A Valid-Until in another form, or twice, is Unread and not taken.
	sec := apt.ListsDir + "/_etc_apt_mirrors_debian-security.list_dists_trixie-security_InRelease"
	upd := apt.ListsDir + "/_etc_apt_mirrors_debian.list_dists_trixie-updates_InRelease"
	sys.AddFile(sec, []byte("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Debian\nValid-Until: Sat, 19 Dec 2026 15:52:40 +0000\n"), 0o644, 0, 0)
	sys.AddFile(upd, []byte("Origin: Debian\nValid-Until: Sun, 20 Dec 2026 02:07:11 UTC\nvalid-until: Sun, 20 Dec 2026 02:07:11 UTC\n"), 0o644, 0, 0)
	l, err = apt.ReadLists(ctx, sys, files, apt.Debian)
	if err != nil || !slices.Equal(l.Unread, []string{path.Base(sec), path.Base(upd)}) || !l.ValidUntil.IsZero() {
		t.Errorf("unread %q, valid until %v, %v", l.Unread, l.ValidUntil, err)
	}
	// One past the signature's start, or after the paragraph, is not the
	// release's.
	sys.AddFile(sec, []byte("Origin: Debian\n\nValid-Until: Sat, 19 Dec 2026 15:52:40 +0000\n"), 0o644, 0, 0)
	sys.AddFile(upd, []byte("Origin: Debian\n-----BEGIN PGP SIGNATURE-----\nValid-Until: x\n"), 0o644, 0, 0)
	if l, err = apt.ReadLists(ctx, sys, files, apt.Debian); err != nil || len(l.Unread) != 0 || !l.ValidUntil.IsZero() {
		t.Errorf("after the paragraph: unread %q, valid until %v, %v", l.Unread, l.ValidUntil, err)
	}

	// A suite with no InRelease is Missing; no lists directory, all are,
	// and no time is found.
	if err := sys.Remove(ctx, apt.ListsDir+"/_etc_apt_mirrors_debian.list_dists_trixie_InRelease"); err != nil {
		t.Fatal(err)
	}
	if l, _ = apt.ReadLists(ctx, sys, files, apt.Debian); !slices.Equal(l.Missing, []string{"_etc_apt_mirrors_debian.list_dists_trixie_InRelease"}) {
		t.Errorf("missing %q", l.Missing)
	}
	l, err = apt.ReadLists(ctx, hostfake.New(host.Options{}), files, apt.Debian)
	if err != nil || len(l.Missing) != 3 || !l.Checked.IsZero() || l.From != 0 {
		t.Errorf("no lists: %+v, %v", l, err)
	}
}

// TestReadListsUbuntu: ubu2204-test-123's lists, read with Ubuntu's
// vendor: no Valid-Until, Checked partial's mtime.
func TestReadListsUbuntu(t *testing.T) {
	sys := hostfake.New(host.Options{})
	addAptAge(t, sys, "aptage-ubu2204")
	files, err := deb.ParsePackageFiles([]byte(read(t, "policy-noarg-ubu2204")))
	if err != nil {
		t.Fatal(err)
	}
	l, err := apt.ReadLists(context.Background(), sys, files, apt.Ubuntu)
	if err != nil {
		t.Fatal(err)
	}
	var suites []string
	for _, f := range l.Files {
		suites = append(suites, f.Suite)
	}
	if !slices.Equal(suites, []string{"jammy-security", "jammy-updates", "jammy"}) || len(l.Missing) != 0 || len(l.Unread) != 0 ||
		!l.ValidUntil.IsZero() || !l.Checked.Equal(time.Date(2026, 12, 13, 3, 29, 51, 528648437, time.UTC)) {
		t.Errorf("%+v", l)
	}
}

func TestReadPolicyRecorded(t *testing.T) {
	sys := hostfake.New(host.Options{})
	names := []string{"openssl", "openssh-server", "libc6", "linux-image-amd64", "linux-image-generic", "linux-image-virtual", "bash"}
	sys.Respond(hostfake.Response{Stdout: read(t, "policy-sample-deb13")}, "apt-cache", append([]string{"policy"}, names...)...)
	pols, missing, err := apt.ReadPolicy(context.Background(), sys, names)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(missing, []string{"linux-image-virtual"}) || len(pols) != 6 {
		t.Fatalf("missing %q, %d blocks", missing, len(pols))
	}
	if p := pols["openssh-server"]; p.Installed != "1:10.0p1-7+deb13u4" || p.Candidate != p.Installed {
		t.Errorf("openssh-server: %+v", p)
	}
	for _, c := range sys.Calls() {
		if c.Op == "run" && c.Quiet != apt.MaxOutput {
			t.Errorf("%s: not a quiet run at the cap", c)
		}
	}
	// A name apt-cache would read as an option is refused, nothing run.
	if _, _, err := apt.ReadPolicy(context.Background(), sys, []string{"-o"}); !errors.Is(err, apt.ErrArg) {
		t.Errorf("-o: %v", err)
	}
}

func TestReadShowRecorded(t *testing.T) {
	sys := hostfake.New(host.Options{})
	wants := []apt.Want{
		{Name: "openssl", Version: "3.5.10-1~deb13u1"}, {Name: "bash", Version: "5.2.37-2+b10"},
		{Name: "libc6", Version: "2.41-12+deb13u6"}, {Name: "libc6", Version: "2.41-12+deb13u7"},
	}
	args := []string{"show"}
	for _, w := range wants {
		args = append(args, w.Name+"="+w.Version)
	}
	// apt-cache show exits 100 for the version it lacks [unverified].
	sys.Respond(hostfake.Response{Stdout: read(t, "show-full-deb13"), ExitCode: 100}, "apt-cache", args...)
	shows, missing, err := apt.ReadShow(context.Background(), sys, wants)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(missing, wants[3:]) || len(shows) != 3 {
		t.Fatalf("missing %v, shows %v", missing, shows)
	}
	if s := shows[wants[1]]; s.Source != "bash" || s.SourceVersion != "5.2.37-2" {
		t.Errorf("bash: %+v", s)
	}
	if s := shows[wants[2]]; s.Source != "glibc" || s.SourceVersion != "2.41-12+deb13u6" {
		t.Errorf("libc6: %+v", s)
	}
}

// The scenario feed: synthetic lines in the feed's form, one case each.
const scenarioFeed = `VERSION 1
CVE-2026-0001,,
CVE-2026-0002,,
CVE-2026-0003,,
TEMP-1234567-ABCDEF,,
CVE-2026-0010,,
CVE-2026-0020,,
CVE-2026-0030,,
CVE-2026-0040,,
CVE-2026-0050,,
CVE-2026-0060,,
CVE-2026-0070,,

bar,8,S  F,2.1-1,2.0-1+deb13u1
foo,7,S  F,1.0-2,1.0-1+deb13u1
glibc,4,S  F,2.42-11,2.41-12+deb13u6
gone,10,S  F,1.1-1,1.0-1+deb13u1
linux,6,S  F,6.12.122-1,
nginx,9,S  F,1.29.1-1,1.26.3-3+deb13u1
openssh,0,SH F,1:10.2p1-6,1:10.0p1-7+deb13u4
openssh,1,SM  ,1:10.2p1-6,
openssh,2,S  F,1:10.1p1-1,1:10.0p1-7+deb13u1 1:10.0p1-7+deb13u4
openssh,3,S ?F,1:10.2p1-6,1:10.0p1-7+deb13u4
openssl,5,S  F,3.5.11-1,3.5.10-1~deb13u1

openssh,openssh-client openssh-server
`

// scenarioStatus is the recorded status file, openssh at deb13u1 with
// openssh-client held, libc6 at deb13u1, openssl at a build superseded in
// the security archive, and these packages added: libfoo1 (a binNMU of
// foo), libbar1, nginx, libgone1 (which apt does not answer for),
// linux-libc-dev (a kernel source's header package) and halfpkg (half
// configured).
func scenarioStatus(t *testing.T) string {
	s := read(t, "status-deb13")
	r := strings.NewReplacer(
		"Version: 1:10.0p1-7+deb13u4", "Version: 1:10.0p1-7+deb13u1",
		"Version: 2.41-12+deb13u6", "Version: 2.41-12+deb13u1",
		"Version: 3.5.10-1~deb13u1", "Version: 3.5.9-1~deb13u1",
	)
	s = r.Replace(s)
	s = strings.Replace(s, "Package: openssh-client\nStatus: install ok installed", "Package: openssh-client\nStatus: hold ok installed", 1)
	if !strings.Contains(s, "Status: hold ok installed") {
		t.Fatal("status-deb13: openssh-client's Status not where expected")
	}
	return s + `
Package: libfoo1
Status: install ok installed
Architecture: amd64
Source: foo (1.0-1)
Version: 1.0-1+b1

Package: libbar1
Status: install ok installed
Architecture: amd64
Source: bar
Version: 2.0-1

Package: nginx
Status: install ok installed
Architecture: amd64
Version: 1.26.3-3

Package: libgone1
Status: install ok installed
Architecture: amd64
Source: gone
Version: 1.0-1

Package: linux-libc-dev
Status: install ok installed
Architecture: all
Source: linux
Version: 6.12.120-1

Package: halfpkg
Status: install ok half-configured
Architecture: amd64
Version: 2.0-1
`
}

// The index lines of the recorded package files.
const (
	idxMain      = "        500 mirror+file:/etc/apt/mirrors/debian.list trixie/main amd64 Packages\n"
	idxSecurity  = "        500 mirror+file:/etc/apt/mirrors/debian-security.list trixie-security/main amd64 Packages\n"
	idxBackports = "        100 mirror+file:/etc/apt/mirrors/debian.list trixie-backports/main amd64 Packages\n"
	idxNginx     = "        500 http://nginx.org/packages/debian trixie/nginx amd64 Packages\n"
	idxStatus    = "        100 /var/lib/dpkg/status\n"
)

// nginxFile is a third-party package file added to the recorded ones.
const nginxFile = ` 500 http://nginx.org/packages/debian trixie/nginx amd64 Packages
     release o=nginx,a=stable,n=trixie,l=nginx,c=nginx,b=amd64
     origin nginx.org
`

func packageFiles(t *testing.T) string {
	return strings.Replace(read(t, "policy-noarg-deb13"), "Pinned packages:\n", nginxFile+"Pinned packages:\n", 1)
}

// scenarioPolicy is apt-cache policy's answer for the affected set, in its
// recorded form; libgone1 has no block.
const scenarioPolicy = `libc6:
  Installed: 2.41-12+deb13u1
  Candidate: 2.41-12+deb13u1
  Version table:
 *** 2.41-12+deb13u1 500
` + idxMain + idxStatus + `openssh-client:
  Installed: 1:10.0p1-7+deb13u1
  Candidate: 1:10.0p1-7+deb13u4
  Version table:
     1:10.6p2-1~bpo13+1 100
` + idxBackports + `     1:10.0p1-7+deb13u4 500
` + idxMain + ` *** 1:10.0p1-7+deb13u1 500
` + idxSecurity + idxStatus + `openssh-server:
  Installed: 1:10.0p1-7+deb13u1
  Candidate: 1:10.0p1-7+deb13u4
  Version table:
     1:10.0p1-7+deb13u4 500
` + idxMain + ` *** 1:10.0p1-7+deb13u1 500
` + idxSecurity + idxStatus + `openssl:
  Installed: 3.5.9-1~deb13u1
  Candidate: 3.5.10-1~deb13u1
  Version table:
     3.5.10-1~deb13u1 500
` + idxSecurity + ` *** 3.5.9-1~deb13u1 100
` + idxStatus + `libfoo1:
  Installed: 1.0-1+b1
  Candidate: 1.0-1+b2
  Version table:
     1.0-1+b2 500
` + idxMain + ` *** 1.0-1+b1 100
` + idxStatus + `libbar1:
  Installed: 2.0-1
  Candidate: 2.0-1+deb13u1+b1
  Version table:
     2.0-1+deb13u1+b1 500 (phased 10%)
` + idxSecurity + ` *** 2.0-1 500
` + idxMain + idxStatus + `nginx:
  Installed: 1.26.3-3
  Candidate: 1.29.1-1~trixie
  Version table:
     1.29.1-1~trixie 500
` + idxNginx + ` *** 1.26.3-3 500
` + idxMain + idxStatus

const scenarioShow = `Package: openssh-client
Source: openssh
Version: 1:10.0p1-7+deb13u4
Architecture: amd64

Package: openssh-server
Source: openssh
Version: 1:10.0p1-7+deb13u4
Architecture: amd64

Package: openssl
Version: 3.5.10-1~deb13u1
Architecture: amd64

Package: libfoo1
Source: foo (1.0-1)
Version: 1.0-1+b2
Architecture: amd64

Package: libbar1
Source: bar (2.0-1+deb13u1)
Version: 2.0-1+deb13u1+b1
Architecture: amd64

`

func scenarioHost(t *testing.T) *hostfake.System { return scenarioHostShow(t, scenarioShow) }

func scenarioHostShow(t *testing.T, show string) *hostfake.System {
	sys := hostfake.New(host.Options{})
	sys.AddFile(deb.StatusFile, []byte(scenarioStatus(t)), 0o644, 0, 0)
	addLists(t, sys)
	sys.Respond(hostfake.Response{Stdout: packageFiles(t)}, "apt-cache", "policy")
	sys.Respond(hostfake.Response{Stdout: scenarioPolicy}, "apt-cache", "policy",
		"libc6", "openssh-client", "openssh-server", "openssl", "libfoo1", "libbar1", "nginx", "libgone1")
	sys.Respond(hostfake.Response{Stdout: show}, "apt-cache", "show",
		"openssh-client=1:10.0p1-7+deb13u4", "openssh-server=1:10.0p1-7+deb13u4", "openssl=3.5.10-1~deb13u1",
		"libfoo1=1.0-1+b2", "libbar1=2.0-1+deb13u1+b1")
	return sys
}

// TestCheckScenario covers the rule's cases on one host:
//   - openssh: a fix in the candidate, listed (CVE-2026-0001, and the TEMP
//     id apart); no F (CVE-2026-0002), not listed; installed already fixed
//     (CVE-2026-0003), not listed; openssh-client held;
//   - libc6: the candidate is the installed version, not listed;
//   - libfoo1: a binNMU candidate of the same source version, not listed;
//   - libbar1: a binNMU of the fixed source version, listed, phased;
//   - openssl: installed from a build only the status file offers, listed;
//   - nginx: its candidate from a third-party origin, NotFromVendor;
//   - libgone1: no block from apt-cache policy, Unknown;
//   - linux-image-*: a kernel image, in Kernels, not checked;
//   - linux-libc-dev: a kernel source's header package, skipped;
//   - halfpkg: half-configured, Incomplete, so not Covered.
func TestCheckScenario(t *testing.T) {
	sys := scenarioHost(t)
	r := apt.Check(context.Background(), sys, feedOf(t, scenarioFeed), apt.Debian)
	if r.Status != apt.StatusChecked {
		t.Fatalf("status %v reason %v: %v", r.Status, r.Reason, r.Err)
	}
	want := []apt.Group{
		{
			Source: "bar",
			Binaries: []apt.Binary{{
				Name: "libbar1", Installed: "2.0-1", Candidate: "2.0-1+deb13u1+b1",
				InstalledSource: "2.0-1", CandidateSource: "2.0-1+deb13u1",
				Phased: true, PhasedPercent: 10, State: deb.Installed,
			}},
			CVEs:   []apt.Advisory{{ID: "CVE-2026-0050", Kind: apt.KindCVE, Urgency: apt.UrgencyNone, Remote: apt.RemoteNo}},
			Phased: true,
		},
		{
			Source: "openssh",
			Binaries: []apt.Binary{
				{
					Name: "openssh-client", Installed: "1:10.0p1-7+deb13u1", Candidate: "1:10.0p1-7+deb13u4",
					InstalledSource: "1:10.0p1-7+deb13u1", CandidateSource: "1:10.0p1-7+deb13u4", Held: true, State: deb.Installed,
				},
				{
					Name: "openssh-server", Installed: "1:10.0p1-7+deb13u1", Candidate: "1:10.0p1-7+deb13u4",
					InstalledSource: "1:10.0p1-7+deb13u1", CandidateSource: "1:10.0p1-7+deb13u4", State: deb.Installed,
				},
			},
			CVEs:  []apt.Advisory{{ID: "CVE-2026-0001", Kind: apt.KindCVE, Urgency: apt.UrgencyHigh, Remote: apt.RemoteNo}},
			Other: []apt.Advisory{{ID: "TEMP-1234567-ABCDEF", Kind: apt.KindTEMP, Urgency: apt.UrgencyNone, Remote: apt.RemoteUnknown}},
			Held:  true,
		},
		{
			Source: "openssl",
			Binaries: []apt.Binary{{
				Name: "openssl", Installed: "3.5.9-1~deb13u1", Candidate: "3.5.10-1~deb13u1",
				InstalledSource: "3.5.9-1~deb13u1", CandidateSource: "3.5.10-1~deb13u1", State: deb.Installed,
			}},
			CVEs: []apt.Advisory{{ID: "CVE-2026-0020", Kind: apt.KindCVE, Urgency: apt.UrgencyNone, Remote: apt.RemoteNo}},
		},
	}
	if !reflect.DeepEqual(r.Groups, want) {
		t.Errorf("groups\n got %+v\nwant %+v", r.Groups, want)
	}
	if got := r.CVEs(); !slices.Equal(got, []string{"CVE-2026-0001", "CVE-2026-0020", "CVE-2026-0050"}) {
		t.Errorf("CVEs %q", got)
	}
	if len(r.NotFromVendor) != 1 || r.NotFromVendor[0].Package != "nginx" || r.NotFromVendor[0].Origin.Name != "nginx" ||
		r.NotFromVendor[0].Origin.Candidate != apt.OriginOther || r.NotFromVendor[0].Origin.Installed != apt.OriginVendor {
		t.Errorf("not from vendor %+v", r.NotFromVendor)
	}
	if !reflect.DeepEqual(r.Unknown, []apt.Unknown{{Package: "libgone1", Source: "gone", Why: apt.WhyNoPolicy}}) {
		t.Errorf("unknown %+v", r.Unknown)
	}
	if !reflect.DeepEqual(r.Incomplete, []apt.Incomplete{{Package: "halfpkg", Version: "2.0-1", State: deb.HalfConfigured}}) {
		t.Errorf("incomplete %+v", r.Incomplete)
	}
	wantK := []apt.KernelGroup{
		{Source: "linux-signed-amd64", Packages: []apt.KernelPackage{{Package: "linux-image-6.12.121+deb13-cloud-amd64", Version: "6.12.121-1", SourceVersion: "6.12.121+1", Class: apt.KernelImage, State: deb.Installed}}},
	}
	if !reflect.DeepEqual(r.Kernels, wantK) {
		t.Errorf("kernels\n got %+v\nwant %+v", r.Kernels, wantK)
	}
	if r.Covered() {
		t.Error("covered")
	}
	if !r.Lists.Checked.Equal(time.Date(2026, 12, 13, 7, 42, 4, 993163519, time.UTC)) || len(r.Lists.Missing) != 0 {
		t.Errorf("lists %+v", r.Lists)
	}
	// Three reads, every one apt-cache's, quiet: no update, no write.
	runs := sys.Runs()
	if len(runs) != 3 {
		t.Errorf("runs %q", runs)
	}
	for _, c := range sys.Calls() {
		if c.Op == "run" && (c.Argv[0] != "apt-cache" || c.Quiet != apt.MaxOutput) {
			t.Errorf("run %s", c)
		}
		if !slices.Contains([]string{"run", "read-at", "readdir", "lstat", "scan-lines"}, c.Op) {
			t.Errorf("op %s", c)
		}
	}
}

// cleanHost is the recorded host, up to date, with status its status
// file: the packages the recorded feed's lines with "F" name (libc6 and
// openssh's) are asked of apt-cache policy, and answered as recorded.
func cleanHost(t *testing.T, status string) *hostfake.System {
	sys := hostfake.New(host.Options{})
	sys.AddFile(deb.StatusFile, []byte(status), 0o644, 0, 0)
	addLists(t, sys)
	sys.Respond(hostfake.Response{Stdout: read(t, "policy-noarg-deb13")}, "apt-cache", "policy")
	sys.Respond(hostfake.Response{Stdout: read(t, "policy-clean-deb13")}, "apt-cache", "policy", "libc6", "openssh-client", "openssh-server")
	return sys
}

// TestCheckClean: the recorded host, up to date, against the recorded
// feed's lines: the packages with "F" lines are the vendor's and fixed, no
// show is read, and every package is established.
func TestCheckClean(t *testing.T) {
	sys := cleanHost(t, read(t, "status-deb13"))
	r := apt.Check(context.Background(), sys, feedOf(t, read(t, "debsecan-trixie-excerpt")), apt.Debian)
	if r.Status != apt.StatusChecked || !r.Covered() || len(r.Groups) != 0 || len(r.Kernels) != 1 {
		t.Fatalf("%+v", r)
	}
	if runs := sys.Runs(); len(runs) != 2 {
		t.Errorf("runs %q", runs)
	}
}

// TestCoveredIncompleteOnly: the clean host with one package not fully
// installed, half-configured or reinstreq: that package is the one cause
// of Covered false.
func TestCoveredIncompleteOnly(t *testing.T) {
	for name, status := range map[string]string{
		"half-configured": "Status: install ok half-configured\nPriority: required\nSection: shells\n",
		"reinstreq":       "Status: install reinstreq installed\nPriority: required\nSection: shells\n",
	} {
		s := strings.Replace(read(t, "status-deb13"), "Status: install ok installed\nPriority: required\nSection: shells\n", status, 1)
		if !strings.Contains(s, status) {
			t.Fatal("status-deb13: bash's Status not where expected")
		}
		r := apt.Check(context.Background(), cleanHost(t, s), feedOf(t, read(t, "debsecan-trixie-excerpt")), apt.Debian)
		if r.Covered() {
			t.Errorf("%s: covered", name)
		}
		if r.Status != apt.StatusChecked || len(r.Unknown) != 0 || len(r.NotFromVendor) != 0 || len(r.Lists.Missing) != 0 ||
			len(r.Lists.Unread) != 0 || r.Lists.Checked.IsZero() || len(r.Incomplete) != 1 || r.Incomplete[0].Package != "bash" {
			t.Errorf("%s: another cause: %+v", name, r)
		}
		r.Incomplete = nil
		if !r.Covered() {
			t.Errorf("%s: not covered without it", name)
		}
	}
}

// TestCoveredLists: an InRelease missing or unread, or no time apt
// refreshed the lists, keeps Covered false.
func TestCoveredLists(t *testing.T) {
	ok := apt.Result{Status: apt.StatusChecked, Lists: apt.Lists{Checked: time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)}}
	if !ok.Covered() {
		t.Fatal("not covered")
	}
	for name, r := range map[string]apt.Result{
		"missing":    {Status: apt.StatusChecked, Lists: apt.Lists{Checked: ok.Lists.Checked, Missing: []string{"x_InRelease"}}},
		"unread":     {Status: apt.StatusChecked, Lists: apt.Lists{Checked: ok.Lists.Checked, Unread: []string{"x_InRelease"}}},
		"no time":    {Status: apt.StatusChecked},
		"unknown":    {Status: apt.StatusUnknown, Lists: ok.Lists},
		"incomplete": {Status: apt.StatusChecked, Lists: ok.Lists, Incomplete: []apt.Incomplete{{Package: "bash"}}},
	} {
		if r.Covered() {
			t.Errorf("%s: covered", name)
		}
	}
	// On a host: no lists directory, so no time.
	sys := cleanHost(t, read(t, "status-deb13"))
	if err := sys.RemoveAll(context.Background(), apt.ListsDir); err != nil {
		t.Fatal(err)
	}
	r := apt.Check(context.Background(), sys, feedOf(t, read(t, "debsecan-trixie-excerpt")), apt.Debian)
	if r.Status != apt.StatusChecked || r.Covered() || len(r.Lists.Missing) != 3 {
		t.Errorf("no lists: %+v", r)
	}
}

func TestCheckFailures(t *testing.T) {
	ctx := context.Background()
	feed := feedOf(t, scenarioFeed)
	if r := apt.Check(ctx, scenarioHost(t), nil, apt.Debian); r.Status != apt.StatusUnknown || r.Reason != apt.ReasonNoData {
		t.Errorf("no feed: %+v", r)
	}
	if r := apt.Check(ctx, hostfake.New(host.Options{}), feed, apt.Debian); r.Reason != apt.ReasonInventory || !errors.Is(r.Err, fs.ErrNotExist) {
		t.Errorf("no status: %+v", r)
	}
	sys2 := hostfake.New(host.Options{})
	sys2.AddFile(deb.StatusFile, []byte(scenarioStatus(t)), 0o644, 0, 0)
	sys2.Respond(hostfake.Response{Stdout: "Package files:\n"}, "apt-cache", "policy")
	if r := apt.Check(ctx, sys2, feed, apt.Debian); r.Reason != apt.ReasonPackageFiles {
		t.Errorf("package files cut: %+v", r)
	}
	sys3 := hostfake.New(host.Options{})
	sys3.AddFile(deb.StatusFile, []byte(scenarioStatus(t)), 0o644, 0, 0)
	sys3.Respond(hostfake.Response{Stdout: packageFiles(t)}, "apt-cache", "policy")
	sys3.Handler = func(argv []string, _ []byte) hostfake.Response {
		return hostfake.Response{Stdout: scenarioPolicy, ExitCode: 100}
	}
	if r := apt.Check(ctx, sys3, feed, apt.Debian); r.Reason != apt.ReasonPolicy {
		t.Errorf("policy exit 100: %+v", r)
	}
	sys4 := hostfake.New(host.Options{})
	sys4.AddFile(deb.StatusFile, []byte(scenarioStatus(t)), 0o644, 0, 0)
	sys4.Respond(hostfake.Response{Stdout: packageFiles(t)}, "apt-cache", "policy")
	sys4.Handler = func(argv []string, _ []byte) hostfake.Response {
		if argv[1] == "policy" {
			return hostfake.Response{Stdout: scenarioPolicy}
		}
		return hostfake.Response{Stdout: strings.Repeat("x", apt.MaxOutput+1)}
	}
	if r := apt.Check(ctx, sys4, feed, apt.Debian); r.Reason != apt.ReasonShow || !errors.Is(r.Err, host.ErrOutputLimit) {
		t.Errorf("show past the cap: %+v", r)
	}
}

// TestCheckShowMissing: a candidate apt-cache show does not print is
// Unknown, its CVEs not listed; the other packages are listed.
func TestCheckShowMissing(t *testing.T) {
	show := strings.Replace(scenarioShow, "Package: openssl\nVersion: 3.5.10-1~deb13u1\nArchitecture: amd64\n\n", "", 1)
	sys := scenarioHostShow(t, show)
	r := apt.Check(context.Background(), sys, feedOf(t, scenarioFeed), apt.Debian)
	if got := r.CVEs(); !slices.Equal(got, []string{"CVE-2026-0001", "CVE-2026-0050"}) {
		t.Errorf("CVEs %q", got)
	}
	if !slices.Contains(r.Unknown, apt.Unknown{Package: "openssl", Source: "openssl", Version: "3.5.10-1~deb13u1", Why: apt.WhyNoShow}) {
		t.Errorf("unknown %+v", r.Unknown)
	}
}

func TestCheckOrigin(t *testing.T) {
	files, err := deb.ParsePackageFiles([]byte(packageFiles(t)))
	if err != nil {
		t.Fatal(err)
	}
	pol := func(text string) deb.Policy {
		ps, err := deb.ParsePolicy([]byte(text))
		if err != nil || len(ps) != 1 {
			t.Fatalf("%v %v", ps, err)
		}
		return ps[0]
	}
	for _, c := range []struct {
		name  string
		block string
		want  apt.OriginCheck
	}{
		{"both Debian", "pk:\n  Installed: 1.0-1\n  Candidate: 1.0-2\n  Version table:\n     1.0-2 500\n" + idxSecurity + " *** 1.0-1 500\n" + idxMain + idxStatus,
			apt.OriginCheck{Installed: apt.OriginVendor, Candidate: apt.OriginVendor, Vendor: true}},
		{"status only, no other origin", "pk:\n  Installed: 1.0-1\n  Candidate: 1.0-2\n  Version table:\n     1.0-2 500\n" + idxSecurity + " *** 1.0-1 100\n" + idxStatus,
			apt.OriginCheck{Installed: apt.OriginStatusOnly, Candidate: apt.OriginVendor, Vendor: true}},
		{"status only, candidate itself", "pk:\n  Installed: 1.0-1\n  Candidate: 1.0-1\n  Version table:\n *** 1.0-1 100\n" + idxStatus,
			apt.OriginCheck{Installed: apt.OriginStatusOnly, Candidate: apt.OriginStatusOnly, Vendor: true}},
		{"status only, a third party offers the package", "pk:\n  Installed: 1.0-1\n  Candidate: 1.0-2\n  Version table:\n     1.0-3 100\n" + idxNginx + "     1.0-2 500\n" + idxSecurity + " *** 1.0-1 100\n" + idxStatus,
			apt.OriginCheck{Installed: apt.OriginStatusOnly, Candidate: apt.OriginVendor, Name: "nginx"}},
		{"status only, backports (kin) offers the package", "pk:\n  Installed: 1.0-1\n  Candidate: 1.0-1\n  Version table:\n     1.1-1~bpo13+1 100\n" + idxBackports + " *** 1.0-1 100\n" + idxStatus,
			apt.OriginCheck{Installed: apt.OriginStatusOnly, Candidate: apt.OriginStatusOnly, Vendor: true}},
		{"installed from backports", "pk:\n  Installed: 1.1-1~bpo13+1\n  Candidate: 1.1-1~bpo13+1\n  Version table:\n *** 1.1-1~bpo13+1 100\n" + idxBackports + idxStatus + "     1.0-1 500\n" + idxMain,
			apt.OriginCheck{Installed: apt.OriginOther, Candidate: apt.OriginOther, Name: "Debian Backports"}},
		{"same version from Debian and a third party", "pk:\n  Installed: 1.0-1\n  Candidate: 1.0-1\n  Version table:\n *** 1.0-1 500\n" + idxMain + idxNginx + idxStatus,
			apt.OriginCheck{Installed: apt.OriginOther, Candidate: apt.OriginOther, Name: "nginx"}},
		{"an index with no package file", "pk:\n  Installed: 1.0-1\n  Candidate: 1.0-2\n  Version table:\n     1.0-2 500\n        500 http://example.org/debian trixie/main amd64 Packages\n *** 1.0-1 500\n" + idxMain + idxStatus,
			apt.OriginCheck{Installed: apt.OriginVendor, Candidate: apt.OriginUnknown}},
		{"no candidate", "pk:\n  Installed: 1.0-1\n  Candidate: (none)\n  Version table:\n *** 1.0-1 100\n" + idxStatus,
			apt.OriginCheck{Installed: apt.OriginAbsent, Candidate: apt.OriginAbsent}},
	} {
		if got := apt.Debian.CheckOrigin(files, pol(c.block)); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestInventory(t *testing.T) {
	st, err := deb.ParseStatus([]byte(scenarioStatus(t)))
	if err != nil {
		t.Fatal(err)
	}
	inv := apt.InventoryOf(st)
	if inv.Native != "amd64" || len(inv.OnDisk) != 13 || len(inv.Incomplete) != 1 {
		t.Fatalf("%+v", inv)
	}
	for _, c := range []struct {
		p    deb.Package
		want string
	}{
		{deb.Package{Name: "libc6", Arch: "amd64"}, "libc6"},
		{deb.Package{Name: "tzdata", Arch: "all"}, "tzdata"},
		{deb.Package{Name: "libc6", Arch: "i386"}, "libc6:i386"},
	} {
		if got := inv.AptName(c.p); got != c.want {
			t.Errorf("AptName(%v) = %q", c.p, got)
		}
	}
}

func TestClassOf(t *testing.T) {
	for name, want := range map[string]apt.KernelClass{
		"linux-image-6.12.121+deb13-cloud-amd64": apt.KernelImage,
		"linux-image-cloud-amd64":                apt.KernelImage,
		"linux-modules-7.0.0-48-generic":         apt.KernelImage,
		"linux-headers-6.12.121-common":          apt.KernelHeaders,
		"linux-libc-dev":                         apt.KernelHeaders,
		"linux-kbuild-6.12":                      apt.KernelOther,
		"bpftool":                                apt.KernelOther,
	} {
		if got := apt.ClassOf(name); got != want {
			t.Errorf("ClassOf(%s) = %v", name, got)
		}
	}
	for src, want := range map[string]bool{"linux": true, "linux-signed-amd64": true, "linux-signed-arm64": true, "linux-meta": false, "linuxdoc-tools": false} {
		if apt.DebianKernel(src) != want {
			t.Errorf("DebianKernel(%s)", src)
		}
	}
}
