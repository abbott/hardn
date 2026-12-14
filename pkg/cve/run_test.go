package cve

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/cve/apk"
	"github.com/abbott/hardn/pkg/cve/apt"
	"github.com/abbott/hardn/pkg/cve/deb"
	"github.com/abbott/hardn/pkg/cve/dnf"
	"github.com/abbott/hardn/pkg/cve/fetch"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/alpine"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

// Run end to end, one fake host per family, the fetcher on a fake network
// and a fake clock, the data the family packages' checked-in excerpts: no
// test makes a network request or reads this machine's clock.

var runNow = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

// reply is one answer of the fake network.
type reply struct {
	status       int
	body         []byte
	lastModified string
	err          error
}

// fakeNet stands for the vendors: each URL's reply, 404 for any other.
type fakeNet struct {
	mu      sync.Mutex
	replies map[string]reply
	urls    []string
}

func newNet() *fakeNet { return &fakeNet{replies: map[string]reply{}} }

func (n *fakeNet) on(url string, r reply) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.replies[url] = r
}

func (n *fakeNet) RoundTrip(req *http.Request) (*http.Response, error) {
	n.mu.Lock()
	n.urls = append(n.urls, req.URL.String())
	r, ok := n.replies[req.URL.String()]
	n.mu.Unlock()
	if !ok {
		r = reply{status: http.StatusNotFound}
	}
	if r.err != nil {
		return nil, r.err
	}
	h := http.Header{}
	if r.lastModified != "" {
		h.Set("Last-Modified", r.lastModified)
	}
	return &http.Response{StatusCode: r.status, Header: h, Body: io.NopCloser(bytes.NewReader(r.body)),
		ContentLength: int64(len(r.body)), Request: req}, nil
}

func (n *fakeNet) requests() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.urls)
}

// env is one host, its network and the clock.
type env struct {
	host *hostfake.System
	net  *fakeNet
	now  time.Time
	f    *fetch.Fetcher
}

func newEnv(t *testing.T) *env {
	t.Helper()
	lowFloors(t)
	e := &env{host: hostfake.New(host.Options{}), net: newNet(), now: runNow}
	e.host.AddDir("/var/lib/hardn", 0o700, 0, 0)
	e.f = &fetch.Fetcher{Version: "v0.9.0", System: e.host, Transport: e.net, Now: func() time.Time { return e.now }}
	return e
}

func (e *env) run(facts detect.Facts) Result {
	return Run(context.Background(), e.host, facts, e.f, true)
}

// lowFloors sets every source's minimum to 1 until the test ends: the
// checked-in excerpts are a few entries each.
func lowFloors(t *testing.T) {
	t.Helper()
	was := minimums
	t.Cleanup(func() { minimums = was })
	minimums = map[fetch.File]int{fetch.SecdbMain: 1, fetch.SecdbCommunity: 1, fetch.Debsecan: 1, fetch.OVAL: 1}
}

func testdata(t *testing.T, pkg, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(pkg, "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func httpTime(t time.Time) string { return t.UTC().Format(http.TimeFormat) }

// summary is a group as "title packages installed>update reboot cves [held]".
func summary(gs []Group) []string {
	var out []string
	for _, g := range gs {
		s := fmt.Sprintf("%s %s %s>%s %s %s", g.Title, strings.Join(g.Packages, ","), g.Installed, g.Update, g.Reboot, strings.Join(append(slices.Clone(g.CVEs), g.Other...), ","))
		if g.Held {
			s += " held"
		}
		out = append(out, s)
	}
	return out
}

// --- Alpine ---

const (
	secdbLastUpdate = "https://secdb.alpinelinux.org/last-update"
	secdbMain       = "https://secdb.alpinelinux.org/v3.23/main.json"
	secdbCommunity  = "https://secdb.alpinelinux.org/v3.23/community.json"
)

func alpineFacts() detect.Facts {
	return detect.Facts{OS: detect.OSRelease{ID: "alpine", VersionID: "3.23.6", PrettyName: "Alpine Linux v3.23"},
		Platform: detect.Platform{Distro: detect.DistroAlpine, Version: "3.23", Support: detect.Supported, Ends: "2027-11-01"}}
}

// alpineGenerated is the last-update epoch the fake secdb serves.
var alpineGenerated = runNow.Add(-2 * time.Hour)

// alpineNet serves secdb's v3.23 excerpts.
func alpineNet(t *testing.T, n *fakeNet) {
	n.on(secdbLastUpdate, reply{status: 200, body: fmt.Appendf(nil, "%d\n", alpineGenerated.Unix())})
	n.on(secdbMain, reply{status: 200, body: testdata(t, "apk", "secdb-v3.23-main.json"), lastModified: httpTime(alpineGenerated)})
	n.on(secdbCommunity, reply{status: 200, body: testdata(t, "apk", "secdb-v3.23-community.json"), lastModified: httpTime(alpineGenerated)})
}

// alpineHost is alpine323-vm as pkg/cve/apk's fixtures recorded it: its
// repositories, installed database, arch, cached indexes, and apk version
// answering from its whole listing, filtered to the names asked.
func alpineHost(t *testing.T, h *hostfake.System) {
	h.AddFile(apk.Repositories, testdata(t, "apk", "alpine323-repositories"), 0o644, 0, 0)
	h.AddFile(alpine.InstalledDB, testdata(t, "apk", "alpine323-installed"), 0o644, 0, 0)
	h.AddFile(apk.ArchFile, []byte("x86_64\n"), 0o644, 0, 0)
	for name, mtime := range map[string]time.Time{"APKINDEX.3ebb674c.tar.gz": time.Date(2026, 12, 9, 19, 25, 19, 0, time.UTC),
		"APKINDEX.ab19bef5.tar.gz": time.Date(2026, 12, 9, 19, 25, 19, 0, time.UTC)} {
		h.AddFile(apk.IndexCache+"/"+name, []byte("index"), 0o644, 0, 0)
		h.SetModTime(apk.IndexCache+"/"+name, mtime)
	}
	listing := strings.Split(string(testdata(t, "apk", "alpine323-apk-version-l")), "\n")
	h.Handler = func(argv []string, _ []byte) hostfake.Response {
		if len(argv) < 5 || !slices.Equal(argv[:4], []string{"apk", "version", "-l", "<"}) {
			return hostfake.Response{ExitCode: 99, Stderr: "unexpected"}
		}
		out := listing[0] + "\n"
		for _, l := range listing[1:] {
			f := strings.Fields(l)
			for _, n := range argv[4:] {
				if rest, ok := strings.CutPrefix(f0(f), n+"-"); ok && rest != "" && rest[0] >= '0' && rest[0] <= '9' && strings.Count(rest, "-") == 1 {
					out += l + "\n"
				}
			}
		}
		return hostfake.Response{Stdout: out}
	}
}

func f0(f []string) string {
	if len(f) != 3 {
		return ""
	}
	return f[0]
}

// TestRunAlpine: alpine323-vm against secdb's v3.23 excerpts: the four
// origins an update fixes, by origin, no reboot, nothing not checked; the
// lists' time the cached indexes', the data's last-update's.
func TestRunAlpine(t *testing.T) {
	e := newEnv(t)
	alpineHost(t, e.host)
	alpineNet(t, e.net)
	r := e.run(alpineFacts())
	if r.State != Listed || r.Family != FamilyAlpine {
		t.Fatalf("%+v", r)
	}
	want := []string{
		"busybox busybox,busybox-binsh,busybox-mdev-openrc,busybox-openrc,busybox-suid,ssl_client 1.37.0-r30>1.37.0-r31 none CVE-2026-140044",
		"expat libexpat 2.8.5-r0>2.11.0-r0 none CVE-2026-77214,CVE-2026-102633,CVE-2026-113351,CVE-2026-115506,CVE-2026-117610,CVE-2026-118370,CVE-2026-124317,CVE-2026-128241,CVE-2026-134703",
		"musl musl,musl-utils 1.2.5-r23>1.2.5-r24 none CVE-2026-107891",
		"zlib zlib 1.3.2-r0>1.4-r0 none CVE-2026-4738,CVE-2026-85091",
	}
	if got := summary(r.Groups); !reflect.DeepEqual(got, want) {
		t.Errorf("groups\n got %q\nwant %q", got, want)
	}
	if len(r.NotChecked) != 0 || r.CVEs() != 13 {
		t.Errorf("not checked %+v, CVEs %d", r.NotChecked, r.CVEs())
	}
	if !r.ListsRefreshed.Equal(time.Date(2026, 12, 9, 19, 25, 19, 0, time.UTC)) || !r.DataGenerated.Equal(alpineGenerated.Truncate(time.Second)) ||
		!r.Checked.Equal(runNow) || r.Release != (Release{Distro: "alpine", Name: "Alpine", Version: "3.23"}) {
		t.Errorf("times %v %v %v, release %+v", r.ListsRefreshed, r.DataGenerated, r.Checked, r.Release)
	}
	if got := e.net.requests(); !slices.Equal(got, []string{secdbLastUpdate, secdbMain, secdbCommunity}) {
		t.Errorf("requests %q", got)
	}
	if err := Save(context.Background(), e.host, "", r); err != nil {
		t.Fatal(err)
	}
	if got, ok := Load(context.Background(), e.host, ""); !ok || !reflect.DeepEqual(got, r) {
		t.Errorf("Load %v %+v", ok, got)
	}
	if d := View(&r, alpineFacts(), runNow, true); d != (Display{Show: ShowCount, CVEs: 13, Groups: 4, UpdateCVEs: 13}) {
		t.Errorf("view %+v", d)
	}
}

// TestRunAlpineArchUnknown: alpine323-vm with no apk arch: which of its
// network repositories have lists is not established, so the list carries
// apk's arch file not checked and never reads as covering them all.
func TestRunAlpineArchUnknown(t *testing.T) {
	e := newEnv(t)
	alpineHost(t, e.host)
	alpineNet(t, e.net)
	if err := e.host.Remove(context.Background(), apk.ArchFile); err != nil {
		t.Fatal(err)
	}
	r := e.run(alpineFacts())
	if r.State != Listed || len(r.Groups) != 4 || !reflect.DeepEqual(r.NotChecked, []NotChecked{{Name: apk.ArchFile, Reason: Other}}) {
		t.Errorf("%+v", r)
	}
	if d := View(&r, alpineFacts(), runNow, true); d != (Display{Show: ShowCount, CVEs: 13, Groups: 4, NotChecked: 1, UpdateCVEs: 13}) {
		t.Errorf("view %+v", d)
	}
}

// TestRunFetchFails: a failed fetch with no cached file is Failed,
// FailFetch; with the files of an earlier fetch cached, they are read: the
// list as before, its data's time the cached one's.
func TestRunFetchFails(t *testing.T) {
	e := newEnv(t)
	alpineHost(t, e.host)
	e.net.on(secdbLastUpdate, reply{err: errors.New("no route to host")})
	r := e.run(alpineFacts())
	if r.State != Failed || r.Fail != FailFetch || r.Family != FamilyAlpine || r.Groups != nil || r.Error == "" {
		t.Errorf("no cache: %+v", r)
	}

	e = newEnv(t)
	alpineHost(t, e.host)
	alpineNet(t, e.net)
	first := e.run(alpineFacts())
	if first.State != Listed {
		t.Fatalf("first: %+v", first)
	}
	e.now = e.now.Add(fetch.Every + time.Hour)
	for _, u := range []string{secdbLastUpdate, secdbMain, secdbCommunity} {
		e.net.on(u, reply{status: http.StatusServiceUnavailable})
	}
	r = e.run(alpineFacts())
	if r.State != Listed || !reflect.DeepEqual(r.Groups, first.Groups) || !r.DataGenerated.Equal(first.DataGenerated) || !r.Checked.Equal(e.now) {
		t.Errorf("cached: %+v", r)
	}
	if n := len(e.net.requests()); n != 4 {
		t.Errorf("%d requests: %q", n, e.net.requests())
	}
	// Within the day, no request: the cache alone.
	e.now = e.now.Add(time.Hour)
	if r := e.run(alpineFacts()); r.State != Listed || len(e.net.requests()) != 4 {
		t.Errorf("not due: %+v, %d requests", r, len(e.net.requests()))
	}
}

// TestRunNotCovered: Alpine edge, an Alpine host with another branch's
// repository, Proxmox VE, CentOS Stream and a distribution hardn does not
// know are NotCovered, with no request; but the repositories file, not
// one family command is run.
func TestRunNotCovered(t *testing.T) {
	edge := alpineFacts()
	edge.OS.VersionID = "3.25.0_alpha20261001"
	pve := detect.Facts{OS: detect.OSRelease{ID: "debian", VersionCodename: "trixie"}, Platform: detect.Platform{Distro: detect.DistroProxmox, Version: "9", Support: detect.Supported}}
	centos := detect.Facts{OS: detect.OSRelease{ID: "centos", VersionID: "10"}, Platform: detect.Platform{Distro: detect.DistroCentOS, Version: "10", Support: detect.Supported, Ends: "2030-05-31"}}
	arch := detect.Facts{OS: detect.OSRelease{ID: "arch", PrettyName: "Arch Linux"}, Platform: detect.Platform{Distro: detect.DistroOther, Support: detect.Unlisted}}
	for _, tc := range []struct {
		name  string
		facts detect.Facts
		mixed bool
		rel   Release
	}{
		{"edge", edge, false, Release{Distro: "alpine", Name: "Alpine", Version: "3.23"}},
		{"mixed branches", alpineFacts(), true, Release{Distro: "alpine", Name: "Alpine", Version: "3.23"}},
		{"Proxmox VE", pve, false, Release{Distro: "proxmox", Name: "Proxmox VE", Version: "9"}},
		{"CentOS Stream", centos, false, Release{Distro: "centos", Name: "CentOS Stream", Version: "10"}},
		{"Arch", arch, false, Release{Distro: "other", Pretty: "Arch Linux"}},
	} {
		e := newEnv(t)
		alpineNet(t, e.net)
		if tc.mixed {
			e.host.AddFile(apk.Repositories, []byte("https://dl-cdn.alpinelinux.org/alpine/v3.23/main\n@edge https://dl-cdn.alpinelinux.org/alpine/edge/testing\n"), 0o644, 0, 0)
		}
		r := e.run(tc.facts)
		if r.State != NotCovered || r.Release != tc.rel || r.Groups != nil {
			t.Errorf("%s: %+v", tc.name, r)
		}
		if n := e.net.requests(); len(n) != 0 {
			t.Errorf("%s: requests %q", tc.name, n)
		}
		if runs := e.host.Runs(); len(runs) != 0 {
			t.Errorf("%s: ran %q", tc.name, runs)
		}
	}
}

// TestRunNoData: the vendor's 404 for the release's file is NoData; so is a
// release past its end of support, with no request and nothing read.
func TestRunNoData(t *testing.T) {
	e := newEnv(t)
	debianHost(t, e.host)
	r := e.run(debianFacts())
	if r.State != NoData || r.Family != FamilyDebian || len(e.net.requests()) != 1 {
		t.Errorf("not served: %+v, requests %q", r, e.net.requests())
	}

	e = newEnv(t)
	alpineNet(t, e.net)
	old := alpineFacts()
	old.OS.VersionID, old.Platform.Version, old.Platform.Support, old.Platform.Ends = "3.21.4", "3.21", detect.OutOfScope, "2026-11-01"
	r = e.run(old)
	if r.State != NoData || r.Release.Version != "3.21" {
		t.Errorf("ended: %+v", r)
	}
	if len(e.net.requests()) != 0 || len(e.host.Calls()) != 0 {
		t.Errorf("ended: requests %q, calls %v", e.net.requests(), e.host.Calls())
	}
}

// TestRunOff: off, nothing is read or asked, and the Result is the zero
// one, which Save refuses.
func TestRunOff(t *testing.T) {
	e := newEnv(t)
	alpineNet(t, e.net)
	r := Run(context.Background(), e.host, alpineFacts(), e.f, false)
	if !reflect.DeepEqual(r, Result{}) || len(e.net.requests()) != 0 || len(e.host.Calls()) != 0 {
		t.Errorf("%+v, requests %q, calls %v", r, e.net.requests(), e.host.Calls())
	}
	if err := Save(context.Background(), e.host, "", r); !errors.Is(err, ErrInvalid) {
		t.Errorf("Save: %v", err)
	}
}

// TestRunCancelled: a run whose context is done is Failed, FailCancelled,
// never Listed; a release not established is FailRelease.
func TestRunCancelled(t *testing.T) {
	e := newEnv(t)
	alpineHost(t, e.host)
	alpineNet(t, e.net)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := Run(ctx, e.host, alpineFacts(), e.f, true); r.State != Failed || r.Fail != FailCancelled || r.Groups != nil {
		t.Errorf("%+v", r)
	}
	unknown := detect.Facts{Platform: detect.Platform{Err: detect.ErrNoSignal}}
	if r := e.run(unknown); r.State != Failed || r.Fail != FailRelease {
		t.Errorf("%+v", r)
	}
}

// --- Debian ---

const debsecanURL = "https://security-tracker.debian.org/tracker/debsecan/release/1/trixie"

func debianFacts() detect.Facts {
	return detect.Facts{OS: detect.OSRelease{ID: "debian", VersionID: "13", VersionCodename: "trixie"},
		Platform: detect.Platform{Distro: detect.DistroDebian, Version: "13", Support: detect.Supported, Ends: "2030-06-30"}}
}

var debianGenerated = time.Date(2026, 12, 13, 6, 0, 0, 0, time.UTC)

// debianFeed is the checked-in feed excerpt with one line for linux added,
// CVE-2026-99988, fixed in 6.12.121-1 (pkg/cve/apt's debsecan-trixie-linux
// line), zlib-compressed as served.
func debianFeed(t *testing.T) []byte {
	t.Helper()
	blocks := strings.Split(string(testdata(t, "apt", "debsecan-trixie-excerpt")), "\n\n")
	if len(blocks) != 3 {
		t.Fatalf("the excerpt has %d blocks", len(blocks))
	}
	index := strings.Count(blocks[0], "\n") // the header is line 0
	blocks[0] += "\nCVE-2026-99988,,"
	blocks[1] += fmt.Sprintf("\nlinux,%d,S  F,7.3.4-1,6.1.194-1 6.12.118-1 6.12.121-1", index)
	blocks[2] = strings.TrimSuffix(blocks[2], "\n") + "\nlinux,\n"
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	if _, err := w.Write([]byte(strings.Join(blocks, "\n\n"))); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// The index lines of deb13-vm's package files.
const (
	idxMain     = "        500 mirror+file:/etc/apt/mirrors/debian.list trixie/main amd64 Packages\n"
	idxSecurity = "        500 mirror+file:/etc/apt/mirrors/debian-security.list trixie-security/main amd64 Packages\n"
	idxStatus   = "        100 /var/lib/dpkg/status\n"
)

// blocksOf splits apt-cache policy's output into its blocks, by name.
func blocksOf(text string) map[string]string {
	out := map[string]string{}
	var name string
	for _, l := range strings.SplitAfter(text, "\n") {
		if l != "" && l[0] != ' ' {
			name = strings.TrimSuffix(strings.TrimSuffix(l, "\n"), ":")
		}
		out[name] += l
	}
	return out
}

// aptHandler answers apt-cache: policy with no argument with files,
// policy and show with each argument's block or paragraph.
func aptHandler(files string, blocks, shows map[string]string) func([]string, []byte) hostfake.Response {
	return func(argv []string, _ []byte) hostfake.Response {
		if len(argv) < 2 || argv[0] != "apt-cache" {
			return hostfake.Response{ExitCode: 99, Stderr: "unexpected"}
		}
		if argv[1] == "policy" && len(argv) == 2 {
			return hostfake.Response{Stdout: files}
		}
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
}

// addAptLists puts deb13-vm's /var/lib/apt/lists in h, from its ls
// listing (pkg/cve/apt's apt-lists-ls-deb13).
func addAptLists(t *testing.T, h *hostfake.System) {
	t.Helper()
	sc := bufio.NewScanner(bytes.NewReader(testdata(t, "apt", "apt-lists-ls-deb13")))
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
			h.AddDir(name, 0o755, 0, 0)
		case strings.HasPrefix(f[0], "d"):
			h.AddDir(name, 0o755, 0, 0)
		case strings.HasPrefix(f[0], "-"):
			h.AddFile(name, nil, 0o644, 0, 0)
		default:
			continue
		}
		h.SetModTime(name, mt)
	}
}

// debianHost is deb13-vm as recorded (pkg/cve/apt's fixtures) with
// openssh at 1:10.0p1-7+deb13u1, openssh-client held, and its kernels:
// running 6.12.116, 6.12.121 installed and the metapackage's.
func debianHost(t *testing.T, h *hostfake.System) {
	status := strings.ReplaceAll(string(testdata(t, "apt", "status-deb13")), "Version: 1:10.0p1-7+deb13u4", "Version: 1:10.0p1-7+deb13u1")
	status = strings.Replace(status, "Package: openssh-client\nStatus: install ok installed", "Package: openssh-client\nStatus: hold ok installed", 1)
	kernels := string(testdata(t, "apt", "kernel-status-deb13"))
	h.AddFile(deb.StatusFile, []byte(status+"\n"+kernels), 0o644, 0, 0)
	h.AddFile(detect.KernelRelease, []byte("6.12.116+deb13-cloud-amd64\n"), 0o444, 0, 0)
	addAptLists(t, h)
	openssh := func(name string) string {
		return name + ":\n  Installed: 1:10.0p1-7+deb13u1\n  Candidate: 1:10.0p1-7+deb13u4\n  Version table:\n     1:10.0p1-7+deb13u4 500\n" +
			idxMain + " *** 1:10.0p1-7+deb13u1 500\n" + idxSecurity + idxStatus
	}
	blocks := blocksOf(string(testdata(t, "apt", "kernel-policy-deb13")))
	blocks["libc6"] = blocksOf(string(testdata(t, "apt", "policy-clean-deb13")))["libc6"]
	blocks["openssh-client"], blocks["openssh-server"] = openssh("openssh-client"), openssh("openssh-server")
	var meta string
	for _, p := range strings.Split(kernels, "\n\n") {
		if p = strings.Trim(p, "\n"); strings.HasPrefix(p, "Package: linux-image-cloud-amd64\n") {
			for _, l := range strings.SplitAfter(p+"\n", "\n") {
				if !strings.HasPrefix(l, "Status: ") {
					meta += l
				}
			}
		}
	}
	shows := map[string]string{
		"openssh-client=1:10.0p1-7+deb13u4":  "Package: openssh-client\nSource: openssh\nVersion: 1:10.0p1-7+deb13u4\nArchitecture: amd64\n\n",
		"openssh-server=1:10.0p1-7+deb13u4":  "Package: openssh-server\nSource: openssh\nVersion: 1:10.0p1-7+deb13u4\nArchitecture: amd64\n\n",
		"linux-image-cloud-amd64=6.12.121-1": meta + "\n",
	}
	h.Handler = aptHandler(string(testdata(t, "apt", "policy-noarg-deb13")), blocks, shows)
}

// TestRunDebian: deb13-vm against the feed excerpt: openssh's
// CVE-2026-3497, which the candidate fixes, held; the kernel's
// CVE-2026-99988, fixed by the installed 6.12.121 once it runs; nothing
// not checked.
func TestRunDebian(t *testing.T) {
	e := newEnv(t)
	debianHost(t, e.host)
	e.net.on(debsecanURL, reply{status: 200, body: debianFeed(t), lastModified: httpTime(debianGenerated)})
	r := e.run(debianFacts())
	if r.State != Listed || r.Family != FamilyDebian {
		t.Fatalf("%+v", r)
	}
	want := []string{
		"linux linux-image-6.12.116+deb13-cloud-amd64 6.12.116-1>6.12.121-1 needed CVE-2026-99988",
		"openssh openssh-client,openssh-server 1:10.0p1-7+deb13u1>1:10.0p1-7+deb13u4 none CVE-2026-3497 held",
	}
	if got := summary(r.Groups); !reflect.DeepEqual(got, want) {
		t.Errorf("groups\n got %q\nwant %q", got, want)
	}
	if len(r.NotChecked) != 0 {
		t.Errorf("not checked %+v", r.NotChecked)
	}
	if !r.ListsRefreshed.Equal(time.Date(2026, 12, 13, 7, 42, 4, 993163519, time.UTC)) || !r.DataGenerated.Equal(debianGenerated) || !r.ValidUntil.IsZero() {
		t.Errorf("times %v %v %v", r.ListsRefreshed, r.DataGenerated, r.ValidUntil)
	}
	if err := Save(context.Background(), e.host, "", r); err != nil {
		t.Fatal(err)
	}
}

// TestRunDebianUnknowns: what the Debian check does not establish is
// carried: a package apt names no block for, and a running kernel of a
// form not mapped (Debian 12's); the count shows with them.
func TestRunDebianUnknowns(t *testing.T) {
	e := newEnv(t)
	debianHost(t, e.host)
	e.host.AddFile(detect.KernelRelease, []byte("6.1.0-18-amd64\n"), 0o444, 0, 0)
	status, _ := e.host.Entry(deb.StatusFile)
	extra := "\nPackage: libgone1\nStatus: install ok installed\nArchitecture: amd64\nSource: glibc\nVersion: 2.41-12+deb13u1\n"
	e.host.AddFile(deb.StatusFile, append(status.Data, extra...), 0o644, 0, 0)
	e.net.on(debsecanURL, reply{status: 200, body: debianFeed(t), lastModified: httpTime(debianGenerated)})
	r := e.run(debianFacts())
	if r.State != Listed {
		t.Fatalf("%+v", r)
	}
	want := []NotChecked{{Name: "kernel", Reason: KernelNotRecognised}, {Name: "libgone1", Reason: VersionNotRead}}
	if !reflect.DeepEqual(r.NotChecked, want) {
		t.Errorf("not checked %+v", r.NotChecked)
	}
	if got := summary(r.Groups); len(got) != 1 || !strings.HasPrefix(got[0], "openssh ") {
		t.Errorf("groups %q", got)
	}
	if d := View(&r, debianFacts(), runNow, true); d != (Display{Show: ShowCount, CVEs: 1, Groups: 1, NotChecked: 2, UpdateCVEs: 1}) {
		t.Errorf("view %+v", d)
	}
}

// TestRunDebianNoKernelImage: deb13-vm with no kernel image installed: the
// kernel is not checked, KernelNotRecognised, unless detect found a
// container, which runs its host's kernel.
func TestRunDebianNoKernelImage(t *testing.T) {
	// debianHost's status, its kernel images left out.
	full := strings.ReplaceAll(string(testdata(t, "apt", "status-deb13")), "Version: 1:10.0p1-7+deb13u4", "Version: 1:10.0p1-7+deb13u1")
	var status []string
	for _, p := range strings.Split(full, "\n\n") {
		if !strings.HasPrefix(strings.TrimLeft(p, "\n"), "Package: linux-image-") {
			status = append(status, p)
		}
	}
	for _, tc := range []struct {
		container detect.Tri
		want      []NotChecked
	}{
		{detect.Unknown, []NotChecked{{Name: "kernel", Reason: KernelNotRecognised}}},
		{detect.No, []NotChecked{{Name: "kernel", Reason: KernelNotRecognised}}},
		{detect.Yes, nil},
	} {
		e := newEnv(t)
		debianHost(t, e.host)
		e.host.AddFile(deb.StatusFile, []byte(strings.Join(status, "\n\n")), 0o644, 0, 0)
		e.net.on(debsecanURL, reply{status: 200, body: debianFeed(t), lastModified: httpTime(debianGenerated)})
		facts := debianFacts()
		facts.Container.Detected = tc.container
		r := e.run(facts)
		if got := summary(r.Groups); r.State != Listed || len(got) != 1 || !strings.HasPrefix(got[0], "openssh ") || !reflect.DeepEqual(r.NotChecked, tc.want) {
			t.Errorf("container %v: %+v", tc.container, r)
		}
	}
}

// --- Ubuntu ---

const ovalURL = "https://security-metadata.canonical.com/oval/com.ubuntu.resolute.pkg.oval.xml.bz2"

func ubuntuFacts() detect.Facts {
	return detect.Facts{OS: detect.OSRelease{ID: "ubuntu", VersionID: "26.04", VersionCodename: "resolute"},
		Platform: detect.Platform{Distro: detect.DistroUbuntu, Version: "26.04", Support: detect.Supported, Ends: "2031-05"}}
}

// The trimmed resolute OVAL's generator timestamp (pkg/cve/ubuntu's
// testdata/README), and the Last-Modified the fake serves, later.
var (
	ovalStamp     = time.Date(2026, 12, 11, 11, 32, 4, 0, time.UTC)
	ovalGenerated = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
)

// ubuntuFiles is ubuntu26-vm's package files, with resolute-updates and an
// Ubuntu Pro ESM index added.
func ubuntuFiles(t *testing.T) string {
	add := ` 500 http://archive.ubuntu.com/ubuntu resolute-updates/main amd64 Packages
     release v=26.04,o=Ubuntu,a=resolute-updates,n=resolute,l=Ubuntu,c=main,b=amd64
     origin archive.ubuntu.com
 510 https://esm.ubuntu.com/apps/ubuntu resolute-apps-security/main amd64 Packages
     release v=26.04,o=UbuntuESMApps,a=resolute-apps-security,n=resolute,l=UbuntuESMApps,c=main,b=amd64
     origin esm.ubuntu.com
`
	return strings.Replace(string(testdata(t, "apt", "policy-noarg-ubuntu26")), "Pinned packages:\n", add+"Pinned packages:\n", 1)
}

const ubuntuStatus = `Package: dpkg
Status: install ok installed
Architecture: amd64
Version: 1.22.21ubuntu3

Package: accountsservice
Status: install ok installed
Architecture: amd64
Version: 23.13.9-8ubuntu5.1

Package: libaccountsservice0
Status: hold ok installed
Architecture: amd64
Source: accountsservice
Version: 23.13.9-8ubuntu5.1

Package: lxc
Status: install ok installed
Architecture: amd64
Version: 1:6.0.6-1ubuntu1

Package: linux-image-7.0.0-48-generic
Status: install ok installed
Architecture: amd64
Source: linux-signed
Version: 7.0.0-48.48

Package: halfpkg
Status: install ok half-configured
Architecture: amd64
Version: 2.0-1
`

// ubuntuHost is a made-up resolute host on ubuntu26-vm's package files:
// accountsservice below the trimmed data's fix, its candidate Ubuntu's;
// lxc below its +esm1 fix, the candidate only ESM's; a generic kernel the
// trimmed data has no kernel for; a package half-configured.
func ubuntuHost(t *testing.T, h *hostfake.System) {
	h.AddFile(deb.StatusFile, []byte(ubuntuStatus), 0o644, 0, 0)
	h.AddDir(apt.ListsDir, 0o755, 0, 0)
	h.AddDir(apt.ListsPartial, 0o755, 0, 0)
	listed := time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)
	h.SetModTime(apt.ListsPartial, listed)
	for _, suite := range []string{"resolute", "resolute-updates"} {
		name := apt.ListsDir + "/" + apt.InReleaseName("http://archive.ubuntu.com/ubuntu", suite)
		h.AddFile(name, []byte("Origin: Ubuntu\nSuite: "+suite+"\n"), 0o644, 0, 0)
		h.SetModTime(name, listed)
	}
	block := func(name, installed, candidate, idx string) string {
		return name + ":\n  Installed: " + installed + "\n  Candidate: " + candidate + "\n  Version table:\n     " + candidate + " 500\n" + idx +
			" *** " + installed + " 500\n        500 http://archive.ubuntu.com/ubuntu resolute/main amd64 Packages\n" + idxStatus
	}
	updates := "        500 http://archive.ubuntu.com/ubuntu resolute-updates/main amd64 Packages\n"
	esm := "        510 https://esm.ubuntu.com/apps/ubuntu resolute-apps-security/main amd64 Packages\n"
	h.Handler = aptHandler(ubuntuFiles(t), map[string]string{
		"accountsservice":     block("accountsservice", "23.13.9-8ubuntu5.1", "23.13.9-8ubuntu5.2", updates),
		"libaccountsservice0": block("libaccountsservice0", "23.13.9-8ubuntu5.1", "23.13.9-8ubuntu5.2", updates),
		"lxc":                 block("lxc", "1:6.0.6-1ubuntu1", "1:6.0.6-1ubuntu1+esm1", esm),
	}, nil)
}

// TestRunUbuntu: the made-up resolute host against the trimmed pkg OVAL:
// accountsservice's two CVEs, held; lxc's fix Ubuntu Pro's; the kernel not
// recognised; the half-configured package; the data's time the earlier of
// the generator's and Last-Modified.
func TestRunUbuntu(t *testing.T) {
	e := newEnv(t)
	ubuntuHost(t, e.host)
	e.net.on(ovalURL, reply{status: 200, body: testdata(t, "ubuntu", "resolute.xml.bz2"), lastModified: httpTime(ovalGenerated)})
	r := e.run(ubuntuFacts())
	if r.State != Listed || r.Family != FamilyUbuntu {
		t.Fatalf("%+v", r)
	}
	want := []string{"accountsservice accountsservice,libaccountsservice0 23.13.9-8ubuntu5.1>23.13.9-8ubuntu5.2 none CVE-2026-61897,CVE-2026-61898 held"}
	if got := summary(r.Groups); !reflect.DeepEqual(got, want) {
		t.Errorf("groups\n got %q\nwant %q", got, want)
	}
	wantNC := []NotChecked{{Name: "halfpkg", Reason: Incomplete}, {Name: "linux-image-7.0.0-48-generic", Reason: KernelNotRecognised}, {Name: "lxc", Reason: ProFix}}
	if !reflect.DeepEqual(r.NotChecked, wantNC) {
		t.Errorf("not checked %+v", r.NotChecked)
	}
	if !r.DataGenerated.Equal(ovalStamp) || !r.ListsRefreshed.Equal(time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)) {
		t.Errorf("times %v %v", r.DataGenerated, r.ListsRefreshed)
	}
	if err := Save(context.Background(), e.host, "", r); err != nil {
		t.Fatal(err)
	}
}

// TestRunUbuntuNotCarried: the made-up resolute host with every candidate
// its installed version: accountsservice and lxc are affected and no update
// the host can install fixes them. Each is not checked, NotCarried, so the
// host never reads as having none waiting.
func TestRunUbuntuNotCarried(t *testing.T) {
	e := newEnv(t)
	ubuntuHost(t, e.host)
	same := func(name, v string) string {
		return name + ":\n  Installed: " + v + "\n  Candidate: " + v + "\n  Version table:\n *** " + v +
			" 500\n        500 http://archive.ubuntu.com/ubuntu resolute/main amd64 Packages\n" + idxStatus
	}
	e.host.Handler = aptHandler(ubuntuFiles(t), map[string]string{
		"accountsservice":     same("accountsservice", "23.13.9-8ubuntu5.1"),
		"libaccountsservice0": same("libaccountsservice0", "23.13.9-8ubuntu5.1"),
		"lxc":                 same("lxc", "1:6.0.6-1ubuntu1"),
	}, nil)
	e.net.on(ovalURL, reply{status: 200, body: testdata(t, "ubuntu", "resolute.xml.bz2"), lastModified: httpTime(ovalGenerated)})
	r := e.run(ubuntuFacts())
	want := []NotChecked{{Name: "accountsservice", Reason: NotCarried}, {Name: "halfpkg", Reason: Incomplete},
		{Name: "linux-image-7.0.0-48-generic", Reason: KernelNotRecognised}, {Name: "lxc", Reason: NotCarried}}
	if r.State != Listed || r.Groups != nil || !reflect.DeepEqual(r.NotChecked, want) {
		t.Errorf("%+v", r)
	}
	if d := View(&r, ubuntuFacts(), runNow, true); d != (Display{Show: ShowSomeNotChecked, NotChecked: 4}) {
		t.Errorf("view %+v", d)
	}
}

// TestRunUbuntuNoKernelImage: the made-up resolute host with no kernel
// package: the kernel is not checked, unless detect found a container.
func TestRunUbuntuNoKernelImage(t *testing.T) {
	for _, tc := range []struct {
		container detect.Tri
		kernel    bool
	}{{detect.Unknown, true}, {detect.No, true}, {detect.Yes, false}} {
		e := newEnv(t)
		ubuntuHost(t, e.host)
		status := strings.Replace(ubuntuStatus, "Package: linux-image-7.0.0-48-generic\nStatus: install ok installed\nArchitecture: amd64\nSource: linux-signed\nVersion: 7.0.0-48.48\n\n", "", 1)
		e.host.AddFile(deb.StatusFile, []byte(status), 0o644, 0, 0)
		e.net.on(ovalURL, reply{status: 200, body: testdata(t, "ubuntu", "resolute.xml.bz2"), lastModified: httpTime(ovalGenerated)})
		facts := ubuntuFacts()
		facts.Container.Detected = tc.container
		r := e.run(facts)
		want := []NotChecked{{Name: "halfpkg", Reason: Incomplete}, {Name: "lxc", Reason: ProFix}}
		if tc.kernel {
			want = []NotChecked{{Name: "halfpkg", Reason: Incomplete}, {Name: "kernel", Reason: KernelNotRecognised}, {Name: "lxc", Reason: ProFix}}
		}
		if r.State != Listed || len(r.Groups) != 1 || !reflect.DeepEqual(r.NotChecked, want) {
			t.Errorf("container %v: %+v", tc.container, r)
		}
	}
}

// --- dnf ---

// rockyCache is rocky9-test-113's dnf cache (pkg/cve/dnf's fixtures).
var rockyCache = []struct{ dir, primary, mtime, info, imtime string }{
	{"appstream-25485261a76941d3", "1caa2db7286ac8acc6fd02e7e95e6caed832d37d5604b4f168bcc2147c1b71f6-primary.xml.gz", "2026-12-13T21:51:27.163272409Z",
		"bdbd21330ab1e3f08d2404ffab9a8cc380c5104d57ebcf38de08c55473c47a7e-updateinfo.xml.gz", "2026-12-12T18:04:19.944628153Z"},
	{"baseos-522ed8e2b2f761ff", "51e15ebb54d10bda0a72f75168fb7959cea780d2ae1f874d9f7bc2df230651c1-primary.xml.gz", "2026-12-13T21:51:26.540266835Z",
		"3607c4a5d33ae244a954cb9f4772c6087ab2d1dd511acd40e279cdd03ac08a55-updateinfo.xml.gz", "2026-12-12T21:26:28.624613604Z"},
	{"extras-90dfbd6ba528f77b", "2feeebfb0dd43219f1c43f77652aca4b7ca4680de820200c59d6674ff4602176-primary.xml.gz", "2026-12-13T21:51:27.591276236Z", "", ""},
}

func rfc3339(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatal(err)
	}
	return tm
}

// dnfAnswers are a dnf host's answers: the --updates lists, the
// --installed ones, rpm's kernel-core query and its query of the
// advisories' packages with their source packages.
type dnfAnswers struct {
	release                 string
	updates, updatesCVE     string
	installed, installedCVE string
	rpmKernel, rpmSources   string
	rpmSourcesExit          int
	rpmSourcesStderr        string
}

// rpmSourcesRocky is rpm's answer on rocky9-test-113 to the query of the
// round-one advisories' packages (dnf.ReadSources), in its query format.
// The kernel packages' versions are rpm-kernels' (rpm -qa 'kernel*',
// 2026-12-13); rpm's own answer to this query was not recorded, so the
// other versions are made up, below the fixes, and every SOURCERPM is in
// rpm's form for the package's Rocky source package.
const rpmSourcesRocky = `NetworkManager 1:1.54.3-2.el9_8.x86_64 NetworkManager-1.54.3-2.el9_8.src.rpm
NetworkManager-libnm 1:1.54.3-2.el9_8.x86_64 NetworkManager-1.54.3-2.el9_8.src.rpm
curl 0:7.76.1-31.el9.x86_64 curl-7.76.1-31.el9.src.rpm
dhcp-client 12:4.4.2-19.b1.el9.x86_64 dhcp-4.4.2-19.b1.el9.src.rpm
dhcp-common 12:4.4.2-19.b1.el9.noarch dhcp-4.4.2-19.b1.el9.src.rpm
glibc 0:2.34-231.el9_8.x86_64 glibc-2.34-231.el9_8.src.rpm
kernel 0:5.14.0-687.10.1.el9_8.0.1.x86_64 kernel-5.14.0-687.10.1.el9_8.0.1.src.rpm
kernel-core 0:5.14.0-687.10.1.el9_8.0.1.x86_64 kernel-5.14.0-687.10.1.el9_8.0.1.src.rpm
kernel-tools 0:5.14.0-687.10.1.el9_8.0.1.x86_64 kernel-5.14.0-687.10.1.el9_8.0.1.src.rpm
`

// rockyRound1 is rocky9-test-113 as recorded in round one: the running
// 687.10.1 kernel alone installed; --updates names RLSA-2026:49870's new
// kernel; --installed no kernel package.
func rockyRound1(t *testing.T) dnfAnswers {
	return dnfAnswers{release: "5.14.0-687.10.1.el9_8.0.1.x86_64",
		updates: string(testdata(t, "dnf", "rocky9-list")), updatesCVE: string(testdata(t, "dnf", "rocky9-list-cve")),
		installed: string(testdata(t, "dnf", "rocky9-kern-installed")),
		rpmKernel: "kernel-core 0 5.14.0 687.10.1.el9_8.0.1 x86_64\n", rpmSources: rpmSourcesRocky}
}

// rockyHost is rocky9-test-113's dnf cache, its running kernel and its
// answers a.
func rockyHost(t *testing.T, h *hostfake.System, a dnfAnswers) {
	const cachedir = "/var/cache/dnf"
	h.AddDir(cachedir, 0o755, 0, 0)
	for _, c := range rockyCache {
		rd := cachedir + "/" + c.dir + "/repodata"
		data := func(typ, file string) string {
			return `  <data type="` + typ + `">
    <checksum type="sha256">` + strings.Repeat("0", 64) + `</checksum>
    <location href="repodata/` + file + `"/>
    <timestamp>1765545858</timestamp>
    <size>1</size>
  </data>
`
		}
		md := "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<repomd xmlns=\"http://linux.duke.edu/metadata/repo\" xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\">\n  <revision>1765545858</revision>\n" + data("primary", c.primary)
		if c.info != "" {
			md += data("updateinfo", c.info)
		}
		h.AddFile(rd+"/repomd.xml", []byte(md+"</repomd>\n"), 0o644, 0, 0)
		h.AddFile(rd+"/"+c.primary, []byte("x"), 0o644, 0, 0)
		h.SetModTime(rd+"/"+c.primary, rfc3339(t, c.mtime))
		if c.info != "" {
			h.AddFile(rd+"/"+c.info, []byte("x"), 0o644, 0, 0)
			h.SetModTime(rd+"/"+c.info, rfc3339(t, c.imtime))
		}
	}
	h.AddFile(detect.KernelRelease, []byte(a.release+"\n"), 0o444, 0, 0)
	h.Handler = func(argv []string, _ []byte) hostfake.Response {
		has := func(s string) bool { return slices.Contains(argv, s) }
		switch {
		case argv[0] == "rpm" && len(argv) > 3 && strings.Contains(argv[3], "%{SOURCERPM}"):
			return hostfake.Response{Stdout: a.rpmSources, Stderr: a.rpmSourcesStderr, ExitCode: a.rpmSourcesExit}
		case argv[0] == "rpm":
			return hostfake.Response{Stdout: a.rpmKernel}
		case argv[0] != "dnf":
		case has("repolist"):
			return hostfake.Response{Stdout: string(testdata(t, "dnf", "rocky9-repolist"))}
		case has("--installed") && has("--with-cve"):
			return hostfake.Response{Stdout: a.installedCVE}
		case has("--installed"):
			return hostfake.Response{Stdout: a.installed}
		case has("--with-cve"):
			return hostfake.Response{Stdout: a.updatesCVE}
		case has("updateinfo"):
			return hostfake.Response{Stdout: a.updates}
		}
		return hostfake.Response{ExitCode: 99, Stderr: "unexpected"}
	}
}

func rockyFacts() detect.Facts {
	return detect.Facts{OS: detect.OSRelease{ID: "rocky", VersionID: "9.8"},
		Platform: detect.Platform{Distro: detect.DistroRocky, Version: "9", Support: detect.Supported, Ends: "2032-05-31"}}
}

// dnfCVEs is the union of the CVE ids dnf.Read put with the advisories
// naming pkg on h: what its group must list, sorted, each once.
func dnfCVEs(t *testing.T, h *hostfake.System, pkg string) []string {
	t.Helper()
	r := dnf.Read(context.Background(), h, detect.DistroRocky)
	var ids []string
	for _, a := range r.Advisories {
		if slices.ContainsFunc(a.Packages, func(p dnf.NEVRA) bool { return p.Name == pkg }) {
			ids = append(ids, a.CVEs...)
		}
	}
	return sortedSet(ids, compareCVE)
}

// TestRunDnf: rocky9-test-113, round one: one group per source package,
// as apt's, with its installed version (rpm's), the highest fix and the
// union of its advisories' CVEs, sorted, each once; the kernel's group,
// the new kernel's, after the update; nothing fetched; the lists' time the
// oldest primary file's; the count a count of source packages.
func TestRunDnf(t *testing.T) {
	e := newEnv(t)
	e.now = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	rockyHost(t, e.host, rockyRound1(t))
	r := e.run(rockyFacts())
	if r.State != Listed || r.Family != FamilyDNF || r.Error != "" {
		t.Fatalf("%+v", r)
	}
	want := []string{
		"NetworkManager NetworkManager,NetworkManager-libnm 1:1.54.3-2.el9_8>1:1.54.3-5.el9_8 none",
		"curl curl 7.76.1-31.el9>7.76.1-43.el9 none",
		"dhcp dhcp-client,dhcp-common 12:4.4.2-19.b1.el9>12:4.4.2-22.b1.el9.rocky.0.1 none",
		"glibc glibc 2.34-231.el9_8>2.34-283.el9_8 none",
		"kernel kernel,kernel-core,kernel-tools 5.14.0-687.10.1.el9_8.0.1>5.14.0-687.34.1.el9_8 after-update",
	}
	var got []string
	for _, s := range summary(r.Groups) {
		f := strings.Fields(s)
		got = append(got, strings.Join(f[:min(4, len(f))], " "))
	}
	if !slices.Equal(got, want) {
		t.Errorf("groups\n got %q\nwant %q", got, want)
	}
	for _, g := range r.Groups {
		pkg := g.Packages[0]
		if w := dnfCVEs(t, e.host, pkg); len(w) == 0 || !slices.Equal(g.CVEs, w) {
			t.Errorf("%s: CVEs %v, want %v", g.Title, g.CVEs, w)
		}
	}
	if len(r.NotChecked) != 0 || r.CVEs() == 0 || !r.DataGenerated.IsZero() {
		t.Errorf("not checked %+v, CVEs %d, data %v", r.NotChecked, r.CVEs(), r.DataGenerated)
	}
	if !r.ListsRefreshed.Equal(rfc3339(t, "2026-12-13T21:51:26.540266835Z")) {
		t.Errorf("lists %v", r.ListsRefreshed)
	}
	if len(e.net.requests()) != 0 {
		t.Errorf("requests %q", e.net.requests())
	}
	if d := View(&r, rockyFacts(), e.now, true); d.Show != ShowCount || d.Groups != 5 || d.CVEs != r.CVEs() {
		t.Errorf("view %+v", d)
	}
	var rpm [][]string
	for _, c := range e.host.Calls() {
		if c.Op == "run" && c.Argv[0] == "rpm" && len(c.Argv) > 3 && strings.Contains(c.Argv[3], "%{SOURCERPM}") {
			rpm = append(rpm, c.Argv)
			if c.Quiet == 0 {
				t.Errorf("%v: not quiet", c.Argv)
			}
		}
	}
	if len(rpm) != 1 || !slices.Equal(rpm[0][4:], []string{"NetworkManager", "NetworkManager-libnm", "curl", "dhcp-client", "dhcp-common", "glibc", "kernel", "kernel-core", "kernel-tools"}) {
		t.Errorf("rpm runs %q", rpm)
	}
	if err := Save(context.Background(), e.host, "", r); err != nil {
		t.Fatal(err)
	}
}

// TestRunDnfSourcesNotRead: rpm's answer not in its form: each package is a
// group of its own name, every CVE still listed; why is in Error.
func TestRunDnfSourcesNotRead(t *testing.T) {
	e := newEnv(t)
	e.now = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	a := rockyRound1(t)
	a.rpmSources = "curl 7.76.1-31.el9.x86_64 curl-7.76.1-31.el9.src.rpm\n"
	rockyHost(t, e.host, a)
	r := e.run(rockyFacts())
	if r.State != Listed || len(r.Groups) != 9 || len(r.NotChecked) != 0 || !strings.Contains(r.Error, "rpm") {
		t.Fatalf("%d groups, %+v, error %q", len(r.Groups), r.NotChecked, r.Error)
	}
	e2 := newEnv(t)
	e2.now = e.now
	rockyHost(t, e2.host, rockyRound1(t))
	if grouped := e2.run(rockyFacts()); grouped.CVEs() != r.CVEs() {
		t.Errorf("CVEs %d by package, %d by source", r.CVEs(), grouped.CVEs())
	}
}

// TestRunDnfRebootNeeded: rocky9-test-113 with kernel 741.34.1 installed
// beside the running 687.10.1 (round three, c2's kern recording):
// --updates names kernel-tools alone, --installed RLSA-2026:111239's
// kernel-core 741.33.1: the kernel's CVEs come out with reboot needed;
// kernel-tools' update is the same source's group with no reboot; the
// count is one package.
func TestRunDnfRebootNeeded(t *testing.T) {
	e := newEnv(t)
	e.now = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	withCVE := string(testdata(t, "dnf", "rocky9-kern-installed-cve"))
	plain := string(testdata(t, "dnf", "rocky9-kern-installed"))
	for _, l := range strings.SplitAfter(withCVE, "\n") {
		if strings.HasPrefix(l, "RLSA-") {
			plain += l
		}
	}
	const kernel = "kernel-5.14.0-687.10.1.el9_8.0.1.src.rpm"
	rockyHost(t, e.host, dnfAnswers{release: "5.14.0-687.10.1.el9_8.0.1.x86_64",
		updates:   string(testdata(t, "dnf", "rocky9-kern-updates")),
		installed: plain, installedCVE: withCVE,
		rpmKernel: "kernel-core 0 5.14.0 687.10.1.el9_8.0.1 x86_64\nkernel-core 0 5.14.0 741.34.1.el9_9 x86_64\n",
		rpmSources: "kernel-core 0:5.14.0-687.10.1.el9_8.0.1.x86_64 " + kernel + "\n" +
			"kernel-core 0:5.14.0-741.34.1.el9_9.x86_64 kernel-5.14.0-741.34.1.el9_9.src.rpm\n" +
			"kernel-tools 0:5.14.0-687.10.1.el9_8.0.1.x86_64 " + kernel + "\n" +
			"kernel-tools-libs 0:5.14.0-687.10.1.el9_8.0.1.x86_64 " + kernel + "\n"})
	r := e.run(rockyFacts())
	if r.State != Listed || len(r.NotChecked) != 0 || r.Error != "" {
		t.Fatalf("%+v", r)
	}
	want := []string{
		"kernel kernel-tools,kernel-tools-libs 5.14.0-687.10.1.el9_8.0.1>5.14.0-741.33.1.el9_9 none ",
		"kernel kernel-core 5.14.0-687.10.1.el9_8.0.1>5.14.0-741.33.1.el9_9 needed " + strings.Join(r.Groups[len(r.Groups)-1].CVEs, ","),
	}
	if got := summary(r.Groups); !slices.Equal(got, want) {
		t.Errorf("groups\n got %q\nwant %q", got, want)
	}
	if g := r.Groups[len(r.Groups)-1]; len(g.CVEs) != 13 || g.CVEs[0] != "CVE-2026-64366" {
		t.Errorf("kernel CVEs %v", g.CVEs)
	}
	if d := View(&r, rockyFacts(), e.now, true); d.Show != ShowCount || d.Groups != 1 || d.CVEs != 13 {
		t.Errorf("view %+v", d)
	}
}

// TestRunDnfKernelNotEstablished: the --installed list refused: the kernel
// is not checked, KernelNotRecognised, the reason in Error; the new
// kernel's group is still listed, after the update.
func TestRunDnfKernelNotEstablished(t *testing.T) {
	e := newEnv(t)
	e.now = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	a := rockyRound1(t)
	a.installed = "x\n"
	rockyHost(t, e.host, a)
	r := e.run(rockyFacts())
	if want := []NotChecked{{Name: "kernel", Reason: KernelNotRecognised}}; r.State != Listed || !reflect.DeepEqual(r.NotChecked, want) || !strings.Contains(r.Error, "--installed") {
		t.Fatalf("%+v, error %q", r.NotChecked, r.Error)
	}
	if !slices.ContainsFunc(r.Groups, func(g Group) bool { return g.Title == "kernel" && g.Reboot == RebootAfterUpdate }) {
		t.Errorf("groups %v", summary(r.Groups))
	}
	if err := Save(context.Background(), e.host, "", r); err != nil {
		t.Fatal(err)
	}
}
