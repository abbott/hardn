package apk_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/cve/apk"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/alpine"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

func read(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestCompareVersionCorpus runs alpine.CompareVersion over every pair real
// apk ordered with apk version -t (apk-tools 3.0.8 and 3.0.9, the same on
// both hosts): "<a> <b> <relation> [<exit>]", the relation empty where apk
// found a version invalid. Where apk orders a pair, CompareVersion orders
// it the same or refuses it; where apk found it invalid, it refuses it. It
// refuses only the "~" form, every leading zero included in what it orders.
func TestCompareVersionCorpus(t *testing.T) {
	sc := bufio.NewScanner(bytes.NewReader(read(t, "apk-compare")))
	var refused, invalid []string
	n := 0
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 {
			t.Fatalf("corpus line %q", sc.Text())
		}
		pair := f[0] + " " + f[1]
		got, err := alpine.CompareVersion(f[0], f[1])
		switch {
		case len(f) == 3 && f[2] == "[1]":
			invalid = append(invalid, pair)
			if err == nil {
				t.Errorf("CompareVersion(%s) = %d; apk found it invalid", pair, got)
			}
			continue
		case len(f) != 4 || f[3] != "[0]":
			t.Fatalf("corpus line %q", sc.Text())
		case err != nil:
			refused = append(refused, pair)
			continue
		}
		want, ok := map[string]int{"<": -1, "=": 0, ">": 1}[f[2]]
		if !ok {
			t.Fatalf("corpus line %q", sc.Text())
		}
		n++
		if got != want {
			t.Errorf("CompareVersion(%s) = %d, apk says %s", pair, got, f[2])
		}
	}
	if n != 78 || len(invalid) != 3 || !slices.Equal(refused, []string{"1.0~1 1.0"}) {
		t.Errorf("compared %d, invalid %q, refused %q", n, invalid, refused)
	}
}

func mainDB(t *testing.T) *apk.Secdb {
	t.Helper()
	s, err := apk.ParseSecdb(read(t, "secdb-v3.23-main.json"), "v3.23", "main")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func communityDB(t *testing.T) *apk.Secdb {
	t.Helper()
	s, err := apk.ParseSecdb(read(t, "secdb-v3.23-community.json"), "v3.23", "community")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func find(as []apk.Advisory, id string) (apk.Advisory, bool) {
	for _, a := range as {
		if a.ID == id {
			return a, true
		}
	}
	return apk.Advisory{}, false
}

func TestParseSecdb(t *testing.T) {
	m, c := mainDB(t), communityDB(t)
	if m.Branch != "v3.23" || m.Repo != "main" || len(m.Origins) != 10 || c.Repo != "community" {
		t.Fatalf("main %s %s %d origins; community %s", m.Branch, m.Repo, len(m.Origins), c.Repo)
	}
	n, err := apk.CountEntries(read(t, "secdb-v3.23-main.json"))
	if err != nil || n != m.Entries() || n < 100 {
		t.Errorf("CountEntries = %d, %v; Entries %d", n, err, m.Entries())
	}
	xen := m.Origins["xen"]
	// "0": not affected, left out, though counted.
	for _, a := range xen {
		if a.Fixed == "0" {
			t.Errorf("a 0 key kept: %+v", a)
		}
	}
	if _, ok := find(xen, "CVE-2020-29568"); ok {
		t.Error("CVE-2020-29568, under 0 only, kept")
	}
	// An entry with two CVEs and an alias is two CVEs, each with the alias.
	for _, id := range []string{"CVE-2019-17349", "CVE-2019-17350"} {
		if a, ok := find(xen, id); !ok || !a.CVE || a.Fixed != "4.12.1-r0" || !slices.Equal(a.Aliases, []string{"XSA-295"}) {
			t.Errorf("%s: %+v", id, a)
		}
	}
	// An entry with no CVE id is reported as it is, not as a CVE.
	if a, ok := find(xen, "XSA-238"); !ok || a.CVE || a.Fixed != "4.9.0-r6" {
		t.Errorf("XSA-238: %+v %v", a, ok)
	}
	if a, ok := find(c.Origins["prosody"], "CVE pending (#2039)"); !ok || a.CVE {
		t.Errorf("CVE pending: %+v %v", a, ok)
	}
	if a, ok := find(c.Origins["tailscale"], "CVE-????-????? TS-2024-005"); !ok || a.CVE {
		t.Errorf("CVE-????: %+v %v", a, ok)
	}
	// A key CompareVersion refuses is kept as it is: Check makes it Unknown.
	if a, ok := find(c.Origins["quickjs"], "CVE-2023-31922"); !ok || a.Fixed != "2021-03-27-r5" {
		t.Errorf("quickjs: %+v %v", a, ok)
	}
	// Under "0" and under a version: the version's stays.
	if a, ok := find(m.Origins["postgresql17"], "CVE-2026-14681"); !ok || a.Fixed != "17.11-r0" {
		t.Errorf("postgresql17: %+v %v", a, ok)
	}
}

func TestParseSecdbRefuses(t *testing.T) {
	good := string(read(t, "secdb-v3.23-community.json"))
	const head = `{"distroversion":"v3.23","reponame":"main","packages":`
	cases := map[string]struct {
		data         string
		branch, repo string
	}{
		"other branch":       {good, "v3.24", "community"},
		"other repo":         {good, "v3.23", "main"},
		"edge":               {strings.Replace(good, `"v3.23"`, `"edge"`, 1), "edge", "community"},
		"unknown key":        {head + `[],"extra":1}`, "v3.23", "main"},
		"key twice":          {head + `[],"reponame":"main"}`, "v3.23", "main"},
		"no packages":        {`{"distroversion":"v3.23","reponame":"main"}`, "v3.23", "main"},
		"packages null":      {head + `null}`, "v3.23", "main"},
		"after the object":   {head + `[]}{}`, "v3.23", "main"},
		"not json":           {head + `[`, "v3.23", "main"},
		"origin twice":       {head + `[{"pkg":{"name":"a","secfixes":{}}},{"pkg":{"name":"a","secfixes":{}}}]}`, "v3.23", "main"},
		"no secfixes":        {head + `[{"pkg":{"name":"a"}}]}`, "v3.23", "main"},
		"unknown pkg key":    {head + `[{"pkg":{"name":"a","secfixes":{},"unfixed":{}}}]}`, "v3.23", "main"},
		"name an option":     {head + `[{"pkg":{"name":"-a","secfixes":{}}}]}`, "v3.23", "main"},
		"secfixes key twice": {head + `[{"pkg":{"name":"a","secfixes":{"1-r0":["CVE-2020-1234"],"1-r0":[]}}}]}`, "v3.23", "main"},
		"ids not a list":     {head + `[{"pkg":{"name":"a","secfixes":{"1-r0":"CVE-2020-1234"}}}]}`, "v3.23", "main"},
		"id null":            {head + `[{"pkg":{"name":"a","secfixes":{"1-r0":[null]}}}]}`, "v3.23", "main"},
		"id a control":       {head + `[{"pkg":{"name":"a","secfixes":{"1-r0":["CVE-2020-1234\u001b[2J"]}}}]}`, "v3.23", "main"},
		"oversize":           {head + `[],"apkurl":"` + strings.Repeat("x", apk.MaxSecdb) + `"}`, "v3.23", "main"},
	}
	for name, c := range cases {
		if _, err := apk.ParseSecdb([]byte(c.data), c.branch, c.repo); !errors.Is(err, detect.ErrUnrecognised) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := apk.CountEntries([]byte(head + `[}`)); err == nil {
		t.Error("CountEntries read a broken file")
	}
}

func TestParseInventory(t *testing.T) {
	for _, h := range []string{"alpine323", "alpine324"} {
		data := read(t, h+"-installed")
		got, err := apk.ParseInventory(data)
		if err != nil {
			t.Fatal(err)
		}
		pv, err := alpine.ParseInstalled(data)
		if err != nil || len(pv) != len(got) {
			t.Fatalf("%s: %d against ParseInstalled's %d, %v", h, len(got), len(pv), err)
		}
		for _, p := range got {
			if pv[p.Name] != p.Version || p.Origin == "" {
				t.Errorf("%s: %+v", h, p)
			}
		}
		if i := slices.IndexFunc(got, func(p apk.Installed) bool { return p.Name == "busybox-binsh" }); i < 0 || got[i].Origin != "busybox" {
			t.Errorf("%s: busybox-binsh's origin", h)
		}
	}
	if got, err := apk.ParseInventory([]byte("P:a\nV:1-r0\n\n")); err != nil || got[0].Origin != "" {
		t.Errorf("no o:: %+v %v", got, err)
	}
	for name, data := range map[string]string{
		"no V":         "P:a\no:a\n\n",
		"no P":         "V:1\n\n",
		"P twice":      "P:a\nP:b\nV:1\n\n",
		"o twice":      "P:a\nV:1\no:a\no:b\n\n",
		"name twice":   "P:a\nV:1\n\nP:a\nV:2\n",
		"not a field":  "P:a\nV:1\nfoo\n",
		"digit letter": "P:a\nV:1\n1:x\n",
	} {
		if _, err := apk.ParseInventory([]byte(data)); !errors.Is(err, detect.ErrUnrecognised) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParseVersionList(t *testing.T) {
	inst := map[string]string{"openssl": "3.5.10-r0", "openssh-server": "10.2_p1-r1", "busybox": "1.37.0-r30", "musl": "1.2.5-r23"}
	got, err := apk.ParseVersionList(read(t, "alpine323-apk-version-l-named"), inst)
	if want := map[string]string{"busybox": "1.37.0-r31", "musl": "1.2.5-r24"}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("3.23: %v, %v", got, err)
	}
	got, err = apk.ParseVersionList(read(t, "alpine324-apk-version-l-named"), map[string]string{"busybox": "1.37.0-r31", "musl": "1.2.6-r3"})
	if want := map[string]string{"busybox": "1.37.0-r32"}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("3.24: %v, %v", got, err)
	}
	// A name with hyphens, split at the right one.
	got, err = apk.ParseVersionList([]byte("busybox-mdev-openrc-1.37.0-r30  < 1.37.0-r31 \n"), map[string]string{"busybox": "x", "busybox-mdev-openrc": "1.37.0-r30"})
	if err != nil || got["busybox-mdev-openrc"] != "1.37.0-r31" {
		t.Errorf("hyphens: %v, %v", got, err)
	}
	if got, err := apk.ParseVersionList(nil, inst); err != nil || len(got) != 0 {
		t.Errorf("empty: %v, %v", got, err)
	}
	for name, out := range map[string]string{
		"equal":           "busybox-1.37.0-r30 = 1.37.0-r30\n",
		"extra column":    "busybox-1.37.0-r30 < 1.37.0-r31 @edge\n",
		"not asked":       "zlib-1.3.2-r0 < 1.4-r0\n",
		"other version":   "busybox-1.37.0-r29 < 1.37.0-r31\n",
		"twice":           "busybox-1.37.0-r30 < 1.37.0-r31\nbusybox-1.37.0-r30 < 1.37.0-r32\n",
		"header later":    "busybox-1.37.0-r30 < 1.37.0-r31\nInstalled: Available:\n",
		"a warning":       "WARNING: opening x: No such file or directory\n",
		"no version part": "busybox < 1.37.0-r31\n",
	} {
		if _, err := apk.ParseVersionList([]byte(out), inst); !errors.Is(err, detect.ErrUnrecognised) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestBranch(t *testing.T) {
	for in, want := range map[string]string{"3.23.6": "v3.23", "3.24.4": "v3.24", "3.25.1": "v3.25", "3.25.0_alpha20261001": "", "3.23": "", "": "", "3.23.6.1": "", "3.x.1": ""} {
		if got, ok := apk.Branch(in); got != want || ok != (want != "") {
			t.Errorf("Branch(%q) = %q, %v", in, got, ok)
		}
	}
}

func TestParseRepositories(t *testing.T) {
	got, err := apk.ParseRepositories(read(t, "alpine323-repositories"))
	want := []apk.Repository{
		{URL: "https://dl-cdn.alpinelinux.org/alpine/v3.23/main", Branch: "v3.23", Name: "main"},
		{URL: "https://dl-cdn.alpinelinux.org/alpine/v3.23/community", Branch: "v3.23", Name: "community"},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("3.23: %+v, %v", got, err)
	}
	got, err = apk.ParseRepositories([]byte("@edge https://m/alpine/edge/testing\n/media/cdrom/apks\nhttps://m/alpine/latest-stable/main/\nhttps://m/v3.22/x/y\nhttps://cdn.alpinelinux.org/v3.25/main\n"))
	want = []apk.Repository{
		{Tag: "edge", URL: "https://m/alpine/edge/testing", Branch: "edge", Name: "testing"},
		{URL: "/media/cdrom/apks"},
		{URL: "https://m/alpine/latest-stable/main/", Branch: "latest-stable", Name: "main"},
		{URL: "https://m/v3.22/x/y", Branch: "v3.22"},
		{URL: "https://cdn.alpinelinux.org/v3.25/main", Branch: "v3.25", Name: "main"}, // 3.25's default mirror
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("forms: %+v, %v", got, err)
	}
	for _, bad := range []string{"https://a b\n", "@ https://a\n", "@t @u\n", "https://a/\x01\n"} {
		if _, err := apk.ParseRepositories([]byte(bad)); !errors.Is(err, detect.ErrUnrecognised) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// The cached index names of alpine323-vm (apk-cache-ls, 2026-12-13): main
// and community of v3.23 on x86_64, and two of repositories it no longer
// lists.
const (
	idxMain      = "APKINDEX.3ebb674c.tar.gz"
	idxCommunity = "APKINDEX.ab19bef5.tar.gz"
	idxOld1      = "APKINDEX.514c1d23.tar.gz"
	idxOld2      = "APKINDEX.ffaeca39.tar.gz"
)

func at(s string) time.Time {
	t, err := time.Parse("2006-01-02 15:04:05", s)
	if err != nil {
		panic(err)
	}
	return t
}

// alpine323 is a fake of alpine323-vm: its repositories, installed
// database (trimmed), architecture and cached indexes with their times.
// apk version answers as the VM's did, from its whole apk version -l '<'
// listing, filtered to the packages named.
func alpine323(t *testing.T) *hostfake.System {
	t.Helper()
	h := hostfake.New(host.Options{})
	h.AddFile(apk.Repositories, read(t, "alpine323-repositories"), 0o644, 0, 0)
	h.AddFile(alpine.InstalledDB, read(t, "alpine323-installed"), 0o644, 0, 0)
	h.AddFile(apk.ArchFile, []byte("x86_64\n"), 0o644, 0, 0)
	for name, mtime := range map[string]string{idxMain: "2026-12-09 19:25:19", idxCommunity: "2026-12-09 19:25:19", idxOld1: "2026-12-09 19:25:15", idxOld2: "2026-12-09 17:13:04"} {
		p := apk.IndexCache + "/" + name
		h.AddFile(p, []byte("index"), 0o644, 0, 0)
		h.SetModTime(p, at(mtime))
	}
	listing := read(t, "alpine323-apk-version-l")
	h.Handler = func(argv []string, _ []byte) hostfake.Response {
		if len(argv) < 5 || !slices.Equal(argv[:4], []string{"apk", "version", "-l", "<"}) {
			return hostfake.Response{ExitCode: 99, Stderr: "unexpected"}
		}
		return hostfake.Response{Stdout: filterListing(listing, argv[4:])}
	}
	return h
}

// filterListing keeps the header and the lines of listing naming one of
// names at any version, as apk version does for named packages.
func filterListing(listing []byte, names []string) string {
	lines := strings.Split(string(listing), "\n")
	out := lines[0] + "\n"
	for _, l := range lines[1:] {
		f := strings.Fields(l)
		if len(f) != 3 {
			continue
		}
		for _, n := range names {
			if rest, ok := strings.CutPrefix(f[0], n+"-"); ok && rest != "" && rest[0] >= '0' && rest[0] <= '9' && strings.Count(rest, "-") == 1 {
				out += l + "\n"
			}
		}
	}
	return out
}

func apkRuns(h *hostfake.System) [][]string {
	var out [][]string
	for _, r := range h.Runs() {
		if r[0] == "apk" {
			out = append(out, r)
		}
	}
	return out
}

func TestCheckAlpine323(t *testing.T) {
	h := alpine323(t)
	r := apk.Check(context.Background(), h, "3.23.6", []*apk.Secdb{mainDB(t), communityDB(t)})
	if r.Status != apk.StatusChecked || r.Reason != apk.ReasonNone || r.Branch != "v3.23" {
		t.Fatalf("%+v", r)
	}
	// Only the affected packages are named.
	wantRun := []string{"apk", "version", "-l", "<", "busybox", "busybox-binsh", "busybox-mdev-openrc", "busybox-openrc", "busybox-suid", "libexpat", "musl", "musl-utils", "ssl_client", "zlib"}
	if runs := apkRuns(h); len(runs) != 1 || !slices.Equal(runs[0], wantRun) {
		t.Errorf("runs %q", runs)
	}
	type row struct {
		origin, binaries, cand string
		ids                    []string
	}
	var got []row
	for _, g := range r.Groups {
		var names []string
		for _, b := range g.Binaries {
			names = append(names, b.Name)
		}
		var ids []string
		for _, a := range g.Advisories {
			ids = append(ids, a.ID+"@"+a.Fixed)
		}
		got = append(got, row{g.Origin, strings.Join(names, " "), g.Binaries[0].Candidate, ids})
	}
	want := []row{
		{"busybox", "busybox busybox-binsh busybox-mdev-openrc busybox-openrc busybox-suid ssl_client", "1.37.0-r31", []string{"CVE-2026-140044@1.37.0-r31"}},
		{"expat", "libexpat", "2.11.0-r0", []string{
			"CVE-2026-102633@2.9.0-r0", "CVE-2026-113351@2.10.0-r0", "CVE-2026-115506@2.10.0-r0", "CVE-2026-117610@2.10.0-r0", "CVE-2026-118370@2.10.0-r0",
			"CVE-2026-124317@2.11.0-r0", "CVE-2026-128241@2.11.0-r0", "CVE-2026-134703@2.11.0-r0", "CVE-2026-77214@2.9.0-r0",
		}},
		{"musl", "musl musl-utils", "1.2.5-r24", []string{"CVE-2026-107891@1.2.5-r24"}},
		{"zlib", "zlib", "1.4-r0", []string{"CVE-2026-4738@1.4-r0", "CVE-2026-85091@1.3.2-r1"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("groups\n got %+v\nwant %+v", got, want)
	}
	if b := r.Groups[0].Binaries[0]; b.Installed != "1.37.0-r30" {
		t.Errorf("installed %+v", b)
	}
	if len(r.Unknown) != 0 || len(r.Other) != 0 {
		t.Errorf("unknown %+v other %+v", r.Unknown, r.Other)
	}
	if n := len(r.CVEs()); n != 13 {
		t.Errorf("CVEs %v", r.CVEs())
	}
	// Only main's and community's indexes count, not the leftovers.
	if !r.Lists.Oldest.Equal(at("2026-12-09 19:25:19")) || r.Lists.Arch != "x86_64" || len(r.Lists.Missing) != 0 {
		t.Errorf("lists %+v", r.Lists)
	}
}

// small is a fake host on v3.23 with one installed package a of origin o at
// version, repos listed, no arch file and main's index cached.
func small(t *testing.T, repos, version string) *hostfake.System {
	t.Helper()
	return fake(t, repos, "P:a\nV:"+version+"\no:o\n\nP:b\nV:2.0-r0\no:other\n\n")
}

// fake is small with the installed database installed.
func fake(t *testing.T, repos, installed string) *hostfake.System {
	t.Helper()
	h := hostfake.New(host.Options{})
	h.AddFile(apk.Repositories, []byte(repos), 0o644, 0, 0)
	h.AddFile(alpine.InstalledDB, []byte(installed), 0o644, 0, 0)
	h.AddFile(apk.IndexCache+"/"+idxMain, nil, 0o644, 0, 0)
	h.SetModTime(apk.IndexCache+"/"+idxMain, at("2026-12-09 19:25:19"))
	return h
}

const v323 = "https://dl-cdn.alpinelinux.org/alpine/v3.23/main\nhttps://dl-cdn.alpinelinux.org/alpine/v3.23/community\n"

func db(t *testing.T, repo, secfixes string) *apk.Secdb {
	t.Helper()
	s, err := apk.ParseSecdb([]byte(`{"distroversion":"v3.23","reponame":"`+repo+`","packages":[{"pkg":{"name":"o","secfixes":`+secfixes+`}}]}`), "v3.23", repo)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func empty(t *testing.T) *apk.Secdb {
	t.Helper()
	s, err := apk.ParseSecdb([]byte(`{"distroversion":"v3.23","reponame":"community","packages":[]}`), "v3.23", "community")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func listing(lines ...string) hostfake.Response {
	return hostfake.Response{Stdout: "Installed:                                Available:\n" + strings.Join(lines, "")}
}

func ids(r apk.Result) []string {
	var out []string
	for _, g := range r.Groups {
		for _, a := range g.Advisories {
			out = append(out, a.ID)
		}
	}
	return out
}

func TestCheckRule(t *testing.T) {
	ctx := context.Background()
	const fixes = `{"0":["CVE-2020-0001"],"1.0-r1":["CVE-2020-0002"],"1.0-r3":["CVE-2020-0003 XSA-1","XSA-2"]}`
	cases := []struct {
		name, installed string
		apk             *hostfake.Response // nil: apk must not run
		want            []string
	}{
		// Above every key: not affected, apk not asked.
		{"fixed", "1.0-r3", nil, nil},
		// Affected, apk offers nothing newer: the candidate is the installed
		// version, below the keys, so nothing is listed.
		{"candidate equal", "1.0-r0", ptr(listing()), nil},
		// The candidate has the first fix only.
		{"part fixed", "1.0-r0", ptr(listing("a-1.0-r0 < 1.0-r2\n")), []string{"CVE-2020-0002"}},
		// The fix is only in the newer candidate: listed, the non-CVE id too.
		{"newer candidate", "1.0-r2", ptr(listing("a-1.0-r2 < 1.0-r3\n")), []string{"CVE-2020-0003", "XSA-2"}},
	}
	for _, c := range cases {
		h := small(t, v323, c.installed)
		if c.apk != nil {
			h.Respond(*c.apk, "apk", "version", "-l", "<", "a")
		}
		r := apk.Check(ctx, h, "3.23.6", []*apk.Secdb{db(t, "main", fixes), empty(t)})
		if r.Status != apk.StatusChecked || len(r.Unknown) != 0 {
			t.Errorf("%s: %+v", c.name, r)
			continue
		}
		if got := ids(r); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		if ran := len(apkRuns(h)) > 0; ran != (c.apk != nil) {
			t.Errorf("%s: apk ran %v", c.name, ran)
		}
	}
	// The "0" key never makes a package affected.
	h0 := small(t, v323, "0.1-r0")
	if r := apk.Check(ctx, h0, "3.23.6", []*apk.Secdb{db(t, "main", `{"0":["CVE-2020-0001"]}`), empty(t)}); r.Status != apk.StatusChecked || len(r.Groups) != 0 || len(r.Unknown) != 0 || len(apkRuns(h0)) != 0 {
		t.Errorf("only 0: %+v", r)
	}
	// The fuller fix's key wins for a CVE named under two.
	h := small(t, v323, "1.0-r0")
	h.Respond(listing("a-1.0-r0 < 1.0-r2\n"), "apk", "version", "-l", "<", "a")
	r := apk.Check(ctx, h, "3.23.6", []*apk.Secdb{db(t, "main", `{"1.0-r1":["CVE-2020-0002"],"1.0-r3":["CVE-2020-0002"]}`), empty(t)})
	if r.Status != apk.StatusChecked || len(r.Groups) != 0 {
		t.Errorf("two keys: %+v", r)
	}
}

func ptr[T any](v T) *T { return &v }

func TestCheckUnknown(t *testing.T) {
	ctx := context.Background()
	dbs := func(t *testing.T) []*apk.Secdb {
		return []*apk.Secdb{db(t, "main", `{"1.0-r1":["CVE-2020-0002"]}`), empty(t)}
	}
	for _, c := range []struct {
		name, versionID, repos string
		dbs                    []*apk.Secdb
		reason                 apk.Reason
	}{
		{"edge", "3.25.0_alpha20261001", "https://m/alpine/edge/main\n", dbs(t), apk.ReasonNotStable},
		{"other branch", "3.23.6", v323 + "https://m/alpine/v3.24/main\n", dbs(t), apk.ReasonOtherBranch},
		{"tagged edge", "3.23.6", v323 + "@edge https://m/alpine/edge/testing\n", dbs(t), apk.ReasonOtherBranch},
		{"latest-stable", "3.23.6", "https://m/alpine/latest-stable/main\n", dbs(t), apk.ReasonOtherBranch},
		{"no branch repository", "3.23.6", "/media/cdrom/apks\n", dbs(t), apk.ReasonNoRepository},
		{"repositories unknown", "3.23.6", "https://a b c\n", dbs(t), apk.ReasonRepositories},
		{"no community data", "3.23.6", v323, dbs(t)[:1], apk.ReasonNoData},
		{"data of another branch", "3.24.4", "https://m/alpine/v3.24/main\n", dbs(t), apk.ReasonNoData},
	} {
		h := small(t, c.repos, "1.0-r0")
		r := apk.Check(ctx, h, c.versionID, c.dbs)
		if r.Status != apk.StatusUnknown || r.Reason != c.reason || len(r.Groups) != 0 {
			t.Errorf("%s: %+v", c.name, r)
		}
		if runs := apkRuns(h); len(runs) != 0 {
			t.Errorf("%s: ran %q", c.name, runs)
		}
	}

	// The zero Result never reads as checked.
	if (apk.Result{}).Status != apk.StatusUnknown {
		t.Error("zero Result checked")
	}

	// No installed database.
	h := small(t, v323, "1.0-r0")
	if err := h.Remove(ctx, alpine.InstalledDB); err != nil {
		t.Fatal(err)
	}
	if r := apk.Check(ctx, h, "3.23.6", dbs(t)); r.Status != apk.StatusUnknown || r.Reason != apk.ReasonInventory {
		t.Errorf("no inventory: %+v", r)
	}

	// apk version fails, warns, or prints what is not known: the whole
	// host is Unknown, never clean.
	for name, resp := range map[string]hostfake.Response{
		"exit":    {ExitCode: 1, Stderr: "ERROR: x"},
		"warning": {Stdout: "Installed: Available:\n", Stderr: "WARNING: opening https://m: No such file or directory\n"},
		"form":    {Stdout: "a-1.0-r0 ? 1.0-r1\n"},
	} {
		h := small(t, v323, "1.0-r0")
		h.Respond(resp, "apk", "version", "-l", "<", "a")
		if r := apk.Check(ctx, h, "3.23.6", dbs(t)); r.Status != apk.StatusUnknown || r.Reason != apk.ReasonCandidates || r.Err == nil {
			t.Errorf("%s: %+v", name, r)
		}
	}

	// Per package: a version CompareVersion refuses is that package's
	// Unknown, the rest still checked.
	for _, c := range []struct {
		name, installed, fixes string
		resp                   *hostfake.Response
		want                   apk.Unknown
	}{
		{"installed", "6.6.2p1-r0", `{"1.0-r1":["CVE-2020-0002"]}`, nil, apk.Unknown{Package: "a", Origin: "o", Version: "6.6.2p1-r0", Why: apk.WhyInstalled}},
		{"key", "1.0-r0", `{"2021-03-27-r5":["CVE-2020-0002"]}`, nil, apk.Unknown{Package: "a", Origin: "o", Version: "2021-03-27-r5", Why: apk.WhyFixed}},
		{"candidate", "1.0-r0", `{"1.0-r1":["CVE-2020-0002"]}`, ptr(listing("a-1.0-r0 < 1.0~abc\n")), apk.Unknown{Package: "a", Origin: "o", Version: "1.0~abc", Why: apk.WhyCandidate}},
		{"disagree", "1.0-r0", `{"1.0-r1":["CVE-2020-0002"]}`, ptr(listing("a-1.0-r0 < 0.9-r0\n")), apk.Unknown{Package: "a", Origin: "o", Version: "0.9-r0", Why: apk.WhyDisagree}},
	} {
		h := small(t, v323, c.installed)
		if c.resp != nil {
			h.Respond(*c.resp, "apk", "version", "-l", "<", "a")
		}
		r := apk.Check(ctx, h, "3.23.6", []*apk.Secdb{db(t, "main", c.fixes), empty(t)})
		if r.Status != apk.StatusChecked || len(r.Groups) != 0 || !slices.Equal(r.Unknown, []apk.Unknown{c.want}) {
			t.Errorf("%s: %+v", c.name, r)
		}
	}

	// A record with no origin.
	h = fake(t, v323, "P:a\nV:1.0-r0\n\n")
	if r := apk.Check(ctx, h, "3.23.6", dbs(t)); r.Status != apk.StatusChecked || !slices.Equal(r.Unknown, []apk.Unknown{{Package: "a", Why: apk.WhyNoOrigin}}) {
		t.Errorf("no origin: %+v", r)
	}
}

func TestReadLists(t *testing.T) {
	ctx := context.Background()
	repos, err := apk.ParseRepositories([]byte(v323 + "/media/cdrom/apks\n"))
	if err != nil {
		t.Fatal(err)
	}
	// alpine323-vm's cache: the community index's name is the one apk
	// gave it, so it is not missing; the local repository has none cached.
	// The two leftovers of removed repositories, older, do not count.
	h := alpine323(t)
	l, err := apk.ReadLists(ctx, h, repos)
	if err != nil || len(l.Missing) != 0 || !l.Oldest.Equal(at("2026-12-09 19:25:19")) {
		t.Errorf("%+v %v", l, err)
	}
	// community's index gone: missing.
	if err := h.Remove(ctx, apk.IndexCache+"/"+idxCommunity); err != nil {
		t.Fatal(err)
	}
	if l, _ := apk.ReadLists(ctx, h, repos); !slices.Equal(l.Missing, []string{repos[1].URL}) || !l.Oldest.Equal(at("2026-12-09 19:25:19")) {
		t.Errorf("missing %+v", l)
	}
	// With no arch, or one that is not a name: every cached index counts,
	// the leftovers too, and Missing is not established.
	for _, arch := range []string{"", "x86 64\n"} {
		if arch == "" {
			if err := h.Remove(ctx, apk.ArchFile); err != nil {
				t.Fatal(err)
			}
		} else {
			h.AddFile(apk.ArchFile, []byte(arch), 0o644, 0, 0)
		}
		if l, _ := apk.ReadLists(ctx, h, repos); l.Arch != "" || l.Missing != nil || !l.Network || !l.Oldest.Equal(at("2026-12-09 17:13:04")) {
			t.Errorf("arch %q: %+v", arch, l)
		}
	}
	// The local repository alone: no network repository.
	if l, _ := apk.ReadLists(ctx, h, repos[2:]); l.Network {
		t.Errorf("local only: %+v", l)
	}
	// Only leftovers cached, the arch known: nothing counts.
	h = alpine323(t)
	for _, n := range []string{idxMain, idxCommunity} {
		if err := h.Remove(ctx, apk.IndexCache+"/"+n); err != nil {
			t.Fatal(err)
		}
	}
	if l, _ := apk.ReadLists(ctx, h, repos); !l.Oldest.IsZero() || !slices.Equal(l.Missing, []string{repos[0].URL, repos[1].URL}) {
		t.Errorf("leftovers only %+v", l)
	}
	// No cache at all: no time.
	if l, err := apk.ReadLists(ctx, hostfake.New(host.Options{}), repos); err != nil || !l.Oldest.IsZero() {
		t.Errorf("no cache %+v %v", l, err)
	}
}

// TestCheckLists: with network repositories, no cached index that counts
// is Unknown, never clean; with the arch unknown, any cached index counts.
func TestCheckLists(t *testing.T) {
	ctx := context.Background()
	dbs := []*apk.Secdb{mainDB(t), communityDB(t)}
	rm := func(t *testing.T, h *hostfake.System, names ...string) {
		t.Helper()
		for _, n := range names {
			if err := h.Remove(ctx, n); err != nil {
				t.Fatal(err)
			}
		}
	}
	idx := func(n string) string { return apk.IndexCache + "/" + n }
	for _, c := range []struct {
		name string
		gone []string
	}{
		{"no cache", []string{idx(idxMain), idx(idxCommunity), idx(idxOld1), idx(idxOld2)}},
		{"leftovers only", []string{idx(idxMain), idx(idxCommunity)}},
		{"no arch, no cache", []string{apk.ArchFile, idx(idxMain), idx(idxCommunity), idx(idxOld1), idx(idxOld2)}},
	} {
		h := alpine323(t)
		rm(t, h, c.gone...)
		r := apk.Check(ctx, h, "3.23.6", dbs)
		if r.Status != apk.StatusUnknown || r.Reason != apk.ReasonNoLists || r.Err == nil || len(r.Groups) != 0 {
			t.Errorf("%s: %+v", c.name, r)
		}
		if runs := apkRuns(h); len(runs) != 0 {
			t.Errorf("%s: ran %q", c.name, runs)
		}
	}
	// No arch, a leftover cached: checked, the arch unknown, its time the
	// oldest.
	h := alpine323(t)
	rm(t, h, apk.ArchFile, idx(idxMain), idx(idxCommunity), idx(idxOld2))
	if r := apk.Check(ctx, h, "3.23.6", dbs); r.Status != apk.StatusChecked || r.Lists.Arch != "" || !r.Lists.Oldest.Equal(at("2026-12-09 19:25:15")) || len(r.Groups) != 4 {
		t.Errorf("no arch: %+v", r)
	}
}

// TestCheckDecisions: an extra local or third-party repository beside main
// and community, a package name not passed to apk, one CVE under main and
// community, and a repositories.d list.
func TestCheckDecisions(t *testing.T) {
	ctx := context.Background()
	fixes := func(t *testing.T) []*apk.Secdb {
		return []*apk.Secdb{db(t, "main", `{"1.0-r1":["CVE-2020-0002"]}`), empty(t)}
	}
	for _, extra := range []string{"/media/cdrom/apks", "https://pkgs.example.org/alpine/custom"} {
		h := small(t, v323+extra+"\n", "1.0-r0")
		h.Respond(listing("a-1.0-r0 < 1.0-r1\n"), "apk", "version", "-l", "<", "a")
		r := apk.Check(ctx, h, "3.23.6", fixes(t))
		if r.Status != apk.StatusChecked || !slices.Equal(ids(r), []string{"CVE-2020-0002"}) || !slices.Equal(r.Other, []apk.Repository{{URL: extra}}) {
			t.Errorf("%s: %+v", extra, r)
		}
	}

	// A name hardn does not pass to apk: that package Unknown, apk not run.
	h := fake(t, v323, "P:-a\nV:1.0-r0\no:o\n\n")
	if r := apk.Check(ctx, h, "3.23.6", fixes(t)); r.Status != apk.StatusChecked || len(r.Groups) != 0 || !slices.Equal(r.Unknown, []apk.Unknown{{Package: "-a", Origin: "o", Why: apk.WhyName}}) || len(apkRuns(h)) != 0 {
		t.Errorf("name: %+v", r)
	}

	// One CVE under main and community: once, at the higher key; a
	// candidate below that key does not list it.
	both := func(t *testing.T) []*apk.Secdb {
		return []*apk.Secdb{db(t, "main", `{"1.0-r1":["CVE-2020-0002"]}`), db(t, "community", `{"1.0-r3":["CVE-2020-0002"]}`)}
	}
	for cand, want := range map[string][]string{"1.0-r3": {"CVE-2020-0002@1.0-r3"}, "1.0-r2": nil} {
		h := small(t, v323, "1.0-r0")
		h.Respond(listing("a-1.0-r0 < "+cand+"\n"), "apk", "version", "-l", "<", "a")
		r := apk.Check(ctx, h, "3.23.6", both(t))
		var got []string
		for _, g := range r.Groups {
			for _, a := range g.Advisories {
				got = append(got, a.ID+"@"+a.Fixed)
			}
		}
		if r.Status != apk.StatusChecked || !slices.Equal(got, want) {
			t.Errorf("candidate %s: %q %+v", cand, got, r)
		}
	}

	// A repositories.d list is read, any other file there is not: community
	// named only in it needs community's data.
	const mainOnly = "https://dl-cdn.alpinelinux.org/alpine/v3.23/main\n"
	withDir := func(t *testing.T) *hostfake.System {
		h := small(t, mainOnly, "1.0-r0")
		h.AddFile(apk.RepositoriesDir+"/community.list", []byte("https://dl-cdn.alpinelinux.org/alpine/v3.23/community\n"), 0o644, 0, 0)
		h.AddFile(apk.RepositoriesDir+"/notes.txt", []byte("@ @ @\n"), 0o644, 0, 0)
		h.Respond(listing("a-1.0-r0 < 1.0-r1\n"), "apk", "version", "-l", "<", "a")
		return h
	}
	if r := apk.Check(ctx, withDir(t), "3.23.6", fixes(t)[:1]); r.Status != apk.StatusUnknown || r.Reason != apk.ReasonNoData {
		t.Errorf("list, no community data: %+v", r)
	}
	if r := apk.Check(ctx, withDir(t), "3.23.6", fixes(t)); r.Status != apk.StatusChecked || !slices.Equal(ids(r), []string{"CVE-2020-0002"}) || len(r.Other) != 0 {
		t.Errorf("list: %+v", r)
	}
}
