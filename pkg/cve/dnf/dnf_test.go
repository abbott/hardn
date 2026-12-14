package dnf

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

// cacheRepo is one repository's cache as ls showed it on the host.
type cacheRepo struct {
	dir, primary string
	mtime        string // the primary file's, UTC
	info, imtime string // the updateinfo file and its mtime; "" for none
}

// The fixtures' hosts' caches (testdata/README).
var (
	rockyCache = []cacheRepo{
		{"appstream-25485261a76941d3", "1caa2db7286ac8acc6fd02e7e95e6caed832d37d5604b4f168bcc2147c1b71f6-primary.xml.gz", "2026-12-13T21:51:27.163272409Z",
			"bdbd21330ab1e3f08d2404ffab9a8cc380c5104d57ebcf38de08c55473c47a7e-updateinfo.xml.gz", "2026-12-12T18:04:19.944628153Z"},
		{"baseos-522ed8e2b2f761ff", "51e15ebb54d10bda0a72f75168fb7959cea780d2ae1f874d9f7bc2df230651c1-primary.xml.gz", "2026-12-13T21:51:26.540266835Z",
			"3607c4a5d33ae244a954cb9f4772c6087ab2d1dd511acd40e279cdd03ac08a55-updateinfo.xml.gz", "2026-12-12T21:26:28.624613604Z"},
		// extras declares no updateinfo: ls shows none.
		{"extras-90dfbd6ba528f77b", "2feeebfb0dd43219f1c43f77652aca4b7ca4680de820200c59d6674ff4602176-primary.xml.gz", "2026-12-13T21:51:27.591276236Z", "", ""},
	}
	oracleCache = []cacheRepo{
		{"ol9_appstream-46874f0a9b913672", "3ea0f1d0036a6a8300ce22634d34a81a6b4b353bb885b834765a891f503c9e7d-primary.xml.gz", "2026-12-14T01:27:51.903474313Z",
			"a3e25ac5723e953e0b245188c414d0230ddbc74cb8980b407d826771dbf240a7-updateinfo.xml.gz", "2026-12-12T02:45:47.351597011Z"},
		{"ol9_baseos_latest-b84601b3ea4c211b", "80ddf34363f33246bc90baf95670e352ddb5bef39490470f956da74156cf6b7a-primary.xml.gz", "2026-12-14T01:27:51.400469710Z",
			"a9ca79d082525e7c867c34de708c9ae12c3631e5921d24d7a1b53815c911d6e7-updateinfo.xml.gz", "2026-12-12T02:44:53.046078979Z"},
		{"ol9_UEKR8-3b702ca48431b306", "abe226dec2034c3cff0832613b8fdb6ddaf44652fc724ae95f558bf3e72b173d-primary.xml.gz", "2026-12-14T01:27:52.643481086Z",
			"96b362abfd5e5a500324376b9c7610145b571af557533cde115c234d6b6041fd-updateinfo.xml.gz", "2026-12-07T12:39:52.795402828Z"},
	}
	rhelCache = []cacheRepo{
		{"rhel-9-for-x86_64-appstream-rpms-3dc6dc0880df5476", "60dbe335fb0ff7f6749412ca928824bf62a1339b9aa630f29d5e87a08dd36bbb-primary.xml.gz", "2026-12-13T18:54:52.773880362Z",
			"d1d5fe35ce7013bcc7caefca73fb8f0fd4963f356eb4553248f2312fb40e08f1-updateinfo.xml.gz", "2026-12-12T23:55:56.125510384-05:00"},
		{"rhel-9-for-x86_64-baseos-rpms-a2cdae14f4ed6c20", "ef54e9e3b6e254e09452da4f67ba4d95e1dbe46ead002c23570e9feccce7fe72-primary.xml.gz", "2026-12-13T18:54:52.133874572Z",
			"17ee41b156db2a9a78fb2ed8ab5dc69c264c1678c0f64a0ec5ba3714707e2b79-updateinfo.xml.gz", "2026-12-11T19:03:55.435049968-05:00"},
	}
)

// repomd is a repomd.xml in the recorded form (testdata/repomd-*)
// declaring c's primary file and its updateinfo file, if any, and nothing
// else.
func repomd(c cacheRepo) []byte {
	data := func(typ, file string) string {
		return `  <data type="` + typ + `">
    <checksum type="sha256">` + strings.Repeat("0", 64) + `</checksum>
    <location href="repodata/` + file + `"/>
    <timestamp>1765545858</timestamp>
    <size>1</size>
  </data>
`
	}
	s := `<?xml version="1.0" encoding="UTF-8"?>
<repomd xmlns="http://linux.duke.edu/metadata/repo" xmlns:rpm="http://linux.duke.edu/metadata/rpm">
  <revision>1765545858</revision>
` + data("primary", c.primary)
	if c.info != "" {
		s += data("updateinfo", c.info)
	}
	return []byte(s + "</repomd>\n")
}

// seedCache puts cache's repositories in sys's dnf cache: repomd.xml, the
// primary file and the updateinfo file, with ls's mtimes.
func seedCache(t *testing.T, sys *hostfake.System, cache []cacheRepo) {
	t.Helper()
	sys.AddDir(cachedir, 0o755, 0, 0)
	for _, c := range cache {
		rd := cachedir + "/" + c.dir + "/repodata"
		sys.AddFile(rd+"/repomd.xml", repomd(c), 0o644, 0, 0)
		sys.AddFile(rd+"/"+c.primary, []byte("x"), 0o644, 0, 0)
		sys.SetModTime(rd+"/"+c.primary, at(t, c.mtime))
		if c.info != "" {
			sys.AddFile(rd+"/"+c.info, []byte("x"), 0o644, 0, 0)
			sys.SetModTime(rd+"/"+c.info, at(t, c.imtime))
		}
	}
}

const cachedir = "/var/cache/dnf"

func at(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatal(err)
	}
	return tm
}

func testdata(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// fakeHost is a host with cache's repositories in dnf's cache (seedCache)
// and the three commands answering with repolist, plain and withCVE.
func fakeHost(t *testing.T, cache []cacheRepo, repolist, plain, withCVE string) *hostfake.System {
	t.Helper()
	return fakeHostR(t, cache, repolist, hostfake.Response{Stdout: plain}, hostfake.Response{Stdout: withCVE})
}

// fakeHostR is fakeHost with the lists' whole responses.
func fakeHostR(t *testing.T, cache []cacheRepo, repolist string, plain, withCVE hostfake.Response) *hostfake.System {
	t.Helper()
	sys := hostfake.New(host.Options{})
	seedCache(t, sys, cache)
	sys.Respond(hostfake.Response{Stdout: repolist}, "dnf", repolistArgs...)
	sys.Respond(plain, "dnf", listArgs...)
	sys.Respond(withCVE, "dnf", cveArgs...)
	return sys
}

func find(t *testing.T, r Result, id string) Advisory {
	t.Helper()
	for _, a := range r.Advisories {
		if a.ID == id {
			return a
		}
	}
	t.Fatalf("no advisory %s", id)
	return Advisory{}
}

// allCVEs is every CVE id the --with-cve output prints for a package the
// plain list names: the set no reading may shrink.
func allCVEs(t *testing.T, plain, withCVE string) map[string]bool {
	t.Helper()
	named := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(plain), "\n") {
		if f := strings.Fields(l); len(f) == 3 {
			named[f[2]] = true
		}
	}
	out := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(withCVE), "\n") {
		if f := strings.Fields(l); len(f) == 3 && named[f[2]] && strings.HasPrefix(f[0], "CVE-") {
			out[f[0]] = true
		}
	}
	return out
}

func listed(r Result) map[string]bool {
	out := map[string]bool{}
	for _, a := range r.Advisories {
		for _, c := range a.CVEs {
			out[c] = true
		}
	}
	return out
}

func TestReadFamilies(t *testing.T) {
	for _, tc := range []struct {
		name, prefix string
		d            detect.Distro
		cache        []cacheRepo
		repos        []string
		oldest       string
		advisories   int
		ignored      int
	}{
		{"rocky", "rocky9", detect.DistroRocky, rockyCache, []string{"appstream", "baseos", "extras"}, "2026-12-13T21:51:26.540266835Z", 15, 2},
		{"oracle", "oracle9", detect.DistroOracle, oracleCache, []string{"ol9_UEKR8", "ol9_appstream", "ol9_baseos_latest"}, "2026-12-14T01:27:51.400469710Z", 7, 0},
		{"rhel", "rhel9", detect.DistroRHEL, rhelCache, []string{"rhel-9-for-x86_64-appstream-rpms", "rhel-9-for-x86_64-baseos-rpms"}, "2026-12-13T18:54:52.133874572Z", 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plain, withCVE := testdata(t, tc.prefix+"-list"), testdata(t, tc.prefix+"-list-cve")
			sys := fakeHost(t, tc.cache, testdata(t, tc.prefix+"-repolist"), plain, withCVE)
			r := Read(context.Background(), sys, tc.d)
			if r.State != Listed || r.Err != nil {
				t.Fatalf("state %d, err %v", r.State, r.Err)
			}
			var ids []string
			for _, rp := range r.Repos {
				ids = append(ids, rp.ID)
			}
			if !slices.Equal(ids, tc.repos) {
				t.Errorf("repos %v, want %v", ids, tc.repos)
			}
			if want := at(t, tc.oldest); !r.Checked.Equal(want) {
				t.Errorf("checked %v, want %v", r.Checked, want)
			}
			if len(r.Advisories) != tc.advisories || r.Ignored != tc.ignored {
				t.Errorf("%d advisories, %d ignored; want %d, %d", len(r.Advisories), r.Ignored, tc.advisories, tc.ignored)
			}
			want := allCVEs(t, plain, withCVE)
			if got := listed(r); len(got) != len(want) {
				t.Errorf("%d CVEs listed, %d printed for listed packages", len(got), len(want))
			}
			runs := sys.Runs()
			wantRuns := [][]string{append([]string{"dnf"}, repolistArgs...), append([]string{"dnf"}, listArgs...), append([]string{"dnf"}, cveArgs...)}
			if !slices.EqualFunc(runs, wantRuns, slices.Equal) {
				t.Errorf("runs %v, want %v", runs, wantRuns)
			}
			for _, run := range runs {
				if run[1] != "-C" {
					t.Errorf("%v runs without -C", run)
				}
				if !slices.Contains(run, "--setopt=exit_on_lock=True") {
					t.Errorf("%v waits for dnf's lock", run)
				}
			}
		})
	}
}

func TestRockyAdvisories(t *testing.T) {
	sys := fakeHost(t, rockyCache, testdata(t, "rocky9-repolist"), testdata(t, "rocky9-list"), testdata(t, "rocky9-list-cve"))
	r := Read(context.Background(), sys, detect.DistroRocky)

	nm := find(t, r, "RLSA-2026:58572")
	if !slices.Equal(nm.CVEs, []string{"CVE-2026-10805"}) || nm.Shared || nm.Kernel || nm.Severity != "Moderate/Sec." {
		t.Errorf("NetworkManager: %+v", nm)
	}
	if len(nm.Packages) != 2 || nm.Packages[0] != (NEVRA{"NetworkManager", 1, "1.54.3", "5.el9_8", "x86_64"}) {
		t.Errorf("NetworkManager packages %v", nm.Packages)
	}

	// curl-7.76.1-43.el9 is fixed by ten advisories, each naming it alone:
	// each takes all its CVEs, Shared.
	curl := []string{"RLSA-2022:5245", "RLSA-2023:1701", "RLSA-2023:2478", "RLSA-2023:5763", "RLSA-2023:2650", "RLSA-2023:4354", "RLSA-2023:6679", "RLSA-2023:6745", "RLSA-2024:1129", "RLSA-2024:5529"}
	for _, id := range curl {
		a := find(t, r, id)
		if !a.Shared || len(a.CVEs) != 18 || len(a.Packages) != 1 {
			t.Errorf("%s: shared %v, %d CVEs, %d packages", id, a.Shared, len(a.CVEs), len(a.Packages))
		}
	}
	if a := find(t, r, "RLSA-2023:2478"); a.Severity != "Low/Sec." || !slices.Contains(a.CVEs, "CVE-2022-35252") {
		t.Errorf("RLSA-2023:2478: %+v", a)
	}

	k := find(t, r, "RLSA-2026:49870")
	if !k.Kernel || len(k.Packages) != 3 {
		t.Errorf("kernel advisory: kernel %v, %d packages", k.Kernel, len(k.Packages))
	}

	// glibc's security advisory and a bugfix one name glibc-2.34-283: the
	// bugfix's CVE goes with the security advisory, Shared.
	g := find(t, r, "RLSA-2026:79281")
	if !g.Shared || !slices.Contains(g.CVEs, "CVE-2022-23218") || len(g.CVEs) != 7 {
		t.Errorf("glibc: %+v", g)
	}
	if g.CVEs[0] != "CVE-2022-23218" || g.CVEs[1] != "CVE-2026-6368" {
		t.Errorf("glibc CVEs not by year and number: %v", g.CVEs)
	}
}

func TestOracleAdvisories(t *testing.T) {
	sys := fakeHost(t, oracleCache, testdata(t, "oracle9-repolist"), testdata(t, "oracle9-list"), testdata(t, "oracle9-list-cve"))
	r := Read(context.Background(), sys, detect.DistroOracle)
	if r.State != Listed {
		t.Fatalf("state %d: %v", r.State, r.Err)
	}
	// Two advisories name kernel-tools-5.14.0-687.56.1 alone; Oracle's
	// --with-cve does not tell their CVEs apart, so each takes all 52.
	for _, id := range []string{"ELSA-2026-77689", "ELSA-2026-76739"} {
		if a := find(t, r, id); !a.Shared || len(a.CVEs) != 52 || a.Kernel {
			t.Errorf("%s: shared %v, %d CVEs, kernel %v", id, a.Shared, len(a.CVEs), a.Kernel)
		}
	}
	if a := find(t, r, "ELBA-2026-39332"); a.Severity != "Unknown/Sec." || !slices.Equal(a.CVEs, []string{"CVE-2026-64600"}) {
		t.Errorf("ELBA-2026-39332: %+v", a)
	}
	if a := find(t, r, "ELSA-2026-500399"); !a.Kernel || a.Shared || len(a.CVEs) != 2 {
		t.Errorf("UEK: %+v", a)
	}
	if a := find(t, r, "ELSA-2026-60226-0"); len(a.Packages) != 2 || a.Shared || !slices.Equal(a.CVEs, []string{"CVE-2026-54371"}) {
		t.Errorf("attr: %+v", a)
	}
	if a := find(t, r, "ELSA-2026-500450"); len(a.CVEs) != 3 || a.Shared {
		t.Errorf("ca-certificates: %+v", a)
	}
}

func TestJoinOtherFamilies(t *testing.T) {
	for _, tc := range []struct {
		prefix, id string
		cves       int
	}{
		{"alma9", "ALSA-2026:100686", 14}, // the advisory's own id last, a RHSA reference first
		{"rhel9", "RHSA-2026:99602", 2},   // "classification", a reference
		{"rhel10", "RHSA-2026:106707", 0}, // a security advisory that cites no CVE
	} {
		t.Run(tc.prefix, func(t *testing.T) {
			p, err := splitList([]byte(testdata(t, tc.prefix+"-list")))
			if err != nil {
				t.Fatal(err)
			}
			c, err := splitList([]byte(testdata(t, tc.prefix+"-list-cve")))
			if err != nil {
				t.Fatal(err)
			}
			advs, _, err := join(p, c)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, a := range advs {
				if a.Shared {
					t.Errorf("%s Shared", a.ID)
				}
				if a.ID == tc.id {
					found = true
					if len(a.CVEs) != tc.cves {
						t.Errorf("%s: %d CVEs, want %d", a.ID, len(a.CVEs), tc.cves)
					}
				}
			}
			if !found {
				t.Errorf("no %s", tc.id)
			}
		})
	}
}

func TestReadEmptyList(t *testing.T) {
	sys := fakeHost(t, rockyCache, testdata(t, "rocky9-repolist"), "", "")
	r := Read(context.Background(), sys, detect.DistroAlma)
	if r.State != Listed || len(r.Advisories) != 0 || r.Checked.IsZero() {
		t.Errorf("%+v", r)
	}
	// An empty plain list: --with-cve is not read.
	want := [][]string{append([]string{"dnf"}, repolistArgs...), append([]string{"dnf"}, listArgs...)}
	if runs := sys.Runs(); !slices.EqualFunc(runs, want, slices.Equal) {
		t.Errorf("runs %v, want %v", runs, want)
	}
}

func TestReadStates(t *testing.T) {
	ctx := context.Background()
	t.Run("centos stream", func(t *testing.T) {
		sys := hostfake.New(host.Options{})
		if r := Read(ctx, sys, detect.DistroCentOS); r.State != NotCovered || len(sys.Runs()) != 0 {
			t.Errorf("state %d, runs %v", r.State, sys.Runs())
		}
	})
	t.Run("not dnf", func(t *testing.T) {
		sys := hostfake.New(host.Options{})
		if r := Read(ctx, sys, detect.DistroDebian); r.State != Unknown || !errors.Is(r.Err, ErrNotDnf) || len(sys.Runs()) != 0 {
			t.Errorf("%+v", r)
		}
	})
	t.Run("no repositories", func(t *testing.T) {
		sys := hostfake.New(host.Options{})
		sys.Respond(hostfake.Response{Stdout: "Loaded plugins: builddep\nDNF version: 4.14.0\ncachedir: /var/cache/dnf\nTotal packages: 0\n"}, "dnf", repolistArgs...)
		if r := Read(ctx, sys, detect.DistroRHEL); r.State != NoRepos || len(sys.Runs()) != 1 {
			t.Errorf("state %d: %v, runs %v", r.State, r.Err, sys.Runs())
		}
	})
	// No repository is taken from the cachedir line on stdout only.
	for name, resp := range map[string]hostfake.Response{
		"empty stdout":        {},
		"cachedir on stderr":  {Stderr: "cachedir: /var/cache/dnf\n"},
		"unrecognised stdout": {Stdout: "Loaded plugins: builddep\nTotal packages: 0\n"},
	} {
		t.Run("no repositories, "+name, func(t *testing.T) {
			sys := hostfake.New(host.Options{})
			sys.Respond(resp, "dnf", repolistArgs...)
			if r := Read(ctx, sys, detect.DistroRHEL); r.State != Unknown || !errors.Is(r.Err, detect.ErrUnrecognised) {
				t.Errorf("state %d: %v", r.State, r.Err)
			}
		})
	}
	noLists := map[string]func(*testing.T, *hostfake.System){
		"no cache directory": func(*testing.T, *hostfake.System) {},
		"one repository missing": func(t *testing.T, sys *hostfake.System) {
			seedCache(t, sys, rockyCache[1:])
		},
		"no primary file": func(t *testing.T, sys *hostfake.System) {
			for _, c := range rockyCache {
				sys.AddFile(cachedir+"/"+c.dir+"/repodata/repomd.xml", repomd(c), 0o644, 0, 0)
			}
		},
		"updateinfo declared and absent": func(t *testing.T, sys *hostfake.System) {
			seedCache(t, sys, rockyCache)
			c := rockyCache[1]
			if err := sys.Remove(ctx, cachedir+"/"+c.dir+"/repodata/"+c.info); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, seed := range noLists {
		t.Run(name, func(t *testing.T) {
			sys := hostfake.New(host.Options{})
			seed(t, sys)
			sys.Respond(hostfake.Response{Stdout: testdata(t, "rocky9-repolist")}, "dnf", repolistArgs...)
			r := Read(ctx, sys, detect.DistroRocky)
			if r.State != NoLists || len(r.Repos) != 3 || !r.Checked.IsZero() {
				t.Errorf("state %d: %v, repos %v", r.State, r.Err, r.Repos)
			}
			if len(sys.Runs()) != 1 {
				t.Errorf("runs %v: the lists must not be read", sys.Runs())
			}
		})
	}

	// dnf's own "no cache" refusal, as rocky9-test-113 printed it after
	// "dnf clean all", from either command.
	noCache := hostfake.Response{Stdout: testdata(t, "rocky9-nocache-repolist"), Stderr: testdata(t, "rocky9-nocache-stderr"), ExitCode: 1}
	t.Run("repolist: no cache", func(t *testing.T) {
		sys := hostfake.New(host.Options{})
		sys.Respond(noCache, "dnf", repolistArgs...)
		if r := Read(ctx, sys, detect.DistroRocky); r.State != NoLists || r.Err != nil || len(sys.Runs()) != 1 {
			t.Errorf("state %d: %v, runs %v", r.State, r.Err, sys.Runs())
		}
	})
	listNoCache := hostfake.Response{Stderr: noCache.Stderr, ExitCode: 1}
	ok := hostfake.Response{Stdout: testdata(t, "rocky9-list")}
	for name, lists := range map[string][2]hostfake.Response{
		"list: no cache":     {listNoCache, {}},
		"cve list: no cache": {ok, listNoCache},
	} {
		t.Run(name, func(t *testing.T) {
			sys := fakeHostR(t, rockyCache, testdata(t, "rocky9-repolist"), lists[0], lists[1])
			if r := Read(ctx, sys, detect.DistroRocky); r.State != NoLists || r.Err != nil || len(r.Repos) != 3 {
				t.Errorf("state %d: %v, repos %v", r.State, r.Err, r.Repos)
			}
		})
	}
	// Any other failure stays Unknown: another exit code, or more on stderr.
	for name, resp := range map[string]hostfake.Response{
		"exit 2":         {Stderr: noCache.Stderr, ExitCode: 2},
		"another line":   {Stderr: noCache.Stderr + "Error: something\n", ExitCode: 1},
		"another error":  {Stderr: "Error: Failed to download metadata for repo 'baseos'\n", ExitCode: 1},
		"bad repository": {Stderr: "Error: Cache-only enabled but no cache for 'a b'\n", ExitCode: 1},
	} {
		t.Run("repolist: "+name, func(t *testing.T) {
			sys := hostfake.New(host.Options{})
			sys.Respond(resp, "dnf", repolistArgs...)
			var exit *host.ExitError
			if r := Read(ctx, sys, detect.DistroRocky); r.State != Unknown || !errors.As(r.Err, &exit) {
				t.Errorf("state %d: %v", r.State, r.Err)
			}
		})
	}
}

// replace is s with the line holding old changed to new.
func replace(t *testing.T, s, old, new string) string {
	t.Helper()
	if !strings.Contains(s, old) {
		t.Fatalf("no %q", old)
	}
	return strings.Replace(s, old, new, 1)
}

func TestReadRefuses(t *testing.T) {
	ctx := context.Background()
	repolist, plain, withCVE := testdata(t, "rocky9-repolist"), testdata(t, "rocky9-list"), testdata(t, "rocky9-list-cve")
	for _, tc := range []struct {
		name           string
		plain, withCVE string
		want           error
	}{
		{"two columns", replace(t, plain, "RLSA-2026:58572  Moderate/Sec.  NetworkManager-1", "RLSA-2026:58572  NetworkManager-1"), withCVE, detect.ErrUnrecognised},
		{"four columns", replace(t, plain, "RLSA-2024:5529   Moderate/Sec.  curl", "i RLSA-2024:5529   Moderate/Sec.  curl"), withCVE, detect.ErrUnrecognised},
		{"no arch", plain, replace(t, withCVE, "curl-7.76.1-43.el9.x86_64\n", "curl-7.76.1-43\n"), detect.ErrUnrecognised},
		{"epoch 0", replace(t, plain, "NetworkManager-1:1.54.3", "NetworkManager-0:1.54.3"), withCVE, detect.ErrUnrecognised},
		{"bad CVE id", plain, replace(t, withCVE, "CVE-2026-10805   Moderate/Sec.  NetworkManager-1", "CVE-2026-1080x   Moderate/Sec.  NetworkManager-1"), detect.ErrUnrecognised},
		{"unknown type", plain, replace(t, withCVE, "CVE-2022-0413    bugfix", "CVE-2022-0413    security"), detect.ErrUnrecognised},
		{"plain not security", replace(t, plain, "RLSA-2026:58572  Moderate/Sec.  NetworkManager-1", "RLSA-2026:58572  bugfix  NetworkManager-1"), withCVE, detect.ErrUnrecognised},
		{"two severities", replace(t, plain, "RLSA-2026:58572  Moderate/Sec.  NetworkManager-libnm", "RLSA-2026:58572  Low/Sec.  NetworkManager-libnm"), withCVE, detect.ErrUnrecognised},
		{"tab", replace(t, plain, "RLSA-2026:58572  Moderate/Sec.  NetworkManager-1", "RLSA-2026:58572\tModerate/Sec.  NetworkManager-1"), withCVE, detect.ErrUnrecognised},
		{"no final newline", strings.TrimSuffix(plain, "\n"), withCVE, detect.ErrUnrecognised},
		{"security package the plain list lacks", plain, withCVE + "CVE-2026-99999   Important/Sec. openssl-1:3.5.1-7.el9_9.x86_64\n", ErrInconsistent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sys := fakeHost(t, rockyCache, repolist, tc.plain, tc.withCVE)
			r := Read(ctx, sys, detect.DistroRocky)
			if r.State != Unknown || !errors.Is(r.Err, tc.want) || r.Advisories != nil {
				t.Errorf("state %d, err %v, %d advisories; want Unknown, %v", r.State, r.Err, len(r.Advisories), tc.want)
			}
		})
	}
}

func TestReadCommandFails(t *testing.T) {
	ctx := context.Background()
	t.Run("exit", func(t *testing.T) {
		sys := fakeHostR(t, rockyCache, testdata(t, "rocky9-repolist"), hostfake.Response{Stderr: "Error: something\n", ExitCode: 1}, hostfake.Response{})
		var exit *host.ExitError
		if r := Read(ctx, sys, detect.DistroRocky); r.State != Unknown || !errors.As(r.Err, &exit) {
			t.Errorf("%+v", r)
		}
	})
	t.Run("stderr", func(t *testing.T) {
		sys := fakeHostR(t, rockyCache, testdata(t, "rocky9-repolist"), hostfake.Response{Stdout: testdata(t, "rocky9-list")}, hostfake.Response{Stderr: "Failed to load expired repos cache\n"})
		if r := Read(ctx, sys, detect.DistroRocky); r.State != Unknown || !errors.Is(r.Err, detect.ErrUnrecognised) {
			t.Errorf("%+v", r)
		}
	})
	t.Run("lock", func(t *testing.T) {
		// Another dnf holds the lock: exit_on_lock makes dnf exit 200.
		sys := fakeHostR(t, rockyCache, testdata(t, "rocky9-repolist"), hostfake.Response{ExitCode: 200}, hostfake.Response{})
		var exit *host.ExitError
		if r := Read(ctx, sys, detect.DistroRocky); r.State != Unknown || !errors.As(r.Err, &exit) || exit.ExitCode != 200 {
			t.Errorf("%+v", r)
		}
	})
	t.Run("repolist", func(t *testing.T) {
		sys := hostfake.New(host.Options{})
		sys.Respond(hostfake.Response{ExitCode: 1}, "dnf", repolistArgs...)
		if r := Read(ctx, sys, detect.DistroRocky); r.State != Unknown || len(sys.Runs()) != 1 {
			t.Errorf("%+v", r)
		}
	})
}

func TestReadCacheRefused(t *testing.T) {
	ctx := context.Background()
	repolist, plain, withCVE := testdata(t, "rocky9-repolist"), testdata(t, "rocky9-list"), testdata(t, "rocky9-list-cve")
	for name, file := range map[string]string{
		"primary":    rockyCache[0].primary,
		"updateinfo": rockyCache[0].info,
	} {
		t.Run("refreshed during the read: "+name, func(t *testing.T) {
			// dnf makecache refreshes the cache between the two lists: the
			// --with-cve read, unscripted, goes to the Handler, which does it.
			sys := hostfake.New(host.Options{})
			seedCache(t, sys, rockyCache)
			sys.Respond(hostfake.Response{Stdout: repolist}, "dnf", repolistArgs...)
			sys.Respond(hostfake.Response{Stdout: plain}, "dnf", listArgs...)
			f := cachedir + "/" + rockyCache[0].dir + "/repodata/" + file
			sys.Handler = func([]string, []byte) hostfake.Response {
				sys.SetModTime(f, time.Unix(1_900_000_000, 0))
				return hostfake.Response{Stdout: withCVE}
			}
			if r := Read(ctx, sys, detect.DistroRocky); r.State != Unknown || !errors.Is(r.Err, ErrChanged) {
				t.Errorf("state %d, err %v", r.State, r.Err)
			}
		})
	}
	// repomd.xml in a form the reader does not know, in baseos' cache.
	base := string(repomd(rockyCache[1]))
	info := "repodata/" + rockyCache[1].info
	for _, tc := range []struct {
		name, repomd string
		want         error
	}{
		{"not XML", "updateinfo", detect.ErrUnrecognised},
		{"empty", "", detect.ErrUnrecognised},
		{"unclosed", strings.TrimSuffix(base, "</repomd>\n"), detect.ErrUnrecognised},
		{"no namespace", replace(t, base, ` xmlns="http://linux.duke.edu/metadata/repo"`, ""), detect.ErrUnrecognised},
		{"another root", strings.ReplaceAll(base, "repomd", "repo"), detect.ErrUnrecognised},
		{"after the root", base + "<repomd/>\n", detect.ErrUnrecognised},
		{"data with no type", replace(t, base, `<data type="primary">`, "<data>"), detect.ErrUnrecognised},
		{"no location", replace(t, base, `<location href="`+info+`"/>`, ""), detect.ErrUnrecognised},
		{"outside repodata", replace(t, base, info, "../"+rockyCache[1].info), detect.ErrUnrecognised},
		{"in another directory", replace(t, base, info, "repodata/x/"+rockyCache[1].info), detect.ErrUnrecognised},
		{"two updateinfo", replace(t, base, "</repomd>", `<data type="updateinfo"><location href="`+info+`"/></data></repomd>`), detect.ErrUnrecognised},
		{"over the bound", base + strings.Repeat(" ", maxRepomd), ErrTooLarge},
	} {
		t.Run("repomd.xml: "+tc.name, func(t *testing.T) {
			sys := fakeHost(t, rockyCache, repolist, plain, withCVE)
			sys.AddFile(cachedir+"/"+rockyCache[1].dir+"/repodata/repomd.xml", []byte(tc.repomd), 0o644, 0, 0)
			if r := Read(ctx, sys, detect.DistroRocky); r.State != Unknown || !errors.Is(r.Err, tc.want) || len(sys.Runs()) != 1 {
				t.Errorf("state %d, err %v, runs %v", r.State, r.Err, sys.Runs())
			}
		})
	}
	t.Run("repomd.xml: missing beside a primary file", func(t *testing.T) {
		sys := fakeHost(t, rockyCache, repolist, plain, withCVE)
		if err := sys.Remove(ctx, cachedir+"/"+rockyCache[2].dir+"/repodata/repomd.xml"); err != nil {
			t.Fatal(err)
		}
		if r := Read(ctx, sys, detect.DistroRocky); r.State != Unknown || !errors.Is(r.Err, detect.ErrUnrecognised) {
			t.Errorf("state %d, err %v", r.State, r.Err)
		}
	})
	t.Run("updateinfo not a regular file", func(t *testing.T) {
		sys := fakeHost(t, rockyCache, repolist, plain, withCVE)
		p := cachedir + "/" + rockyCache[1].dir + "/repodata/" + rockyCache[1].info
		if err := sys.Remove(ctx, p); err != nil {
			t.Fatal(err)
		}
		sys.AddDir(p, 0o755, 0, 0)
		if r := Read(ctx, sys, detect.DistroRocky); r.State != Unknown || !errors.Is(r.Err, detect.ErrUnrecognised) {
			t.Errorf("state %d, err %v", r.State, r.Err)
		}
	})
	t.Run("two directories for a repository", func(t *testing.T) {
		sys := fakeHost(t, rockyCache, repolist, plain, withCVE)
		sys.AddFile(cachedir+"/baseos-0123456789abcdef/repodata/repomd.xml", nil, 0o644, 0, 0)
		if r := Read(ctx, sys, detect.DistroRocky); r.State != Unknown || !errors.Is(r.Err, detect.ErrUnrecognised) {
			t.Errorf("state %d, err %v", r.State, r.Err)
		}
	})
	t.Run("two primary files", func(t *testing.T) {
		sys := fakeHost(t, rockyCache, repolist, plain, withCVE)
		sys.AddFile(cachedir+"/"+rockyCache[2].dir+"/repodata/0123456789abcdef0123456789abcdef-primary.xml.zst", nil, 0o644, 0, 0)
		if r := Read(ctx, sys, detect.DistroRocky); r.State != Unknown || !errors.Is(r.Err, detect.ErrUnrecognised) {
			t.Errorf("state %d, err %v", r.State, r.Err)
		}
	})
	t.Run("another id's directory is not this one's", func(t *testing.T) {
		// extras-common-<hash> is not extras': its rest is not a hash.
		sys := fakeHost(t, rockyCache, repolist, plain, withCVE)
		sys.AddFile(cachedir+"/extras-common-581a10b8a62294e3/repodata/repomd.xml", nil, 0o644, 0, 0)
		if r := Read(ctx, sys, detect.DistroRocky); r.State != Listed {
			t.Errorf("state %d, err %v", r.State, r.Err)
		}
	})
	t.Run("no cachedir line", func(t *testing.T) {
		sys := fakeHost(t, rockyCache, strings.Replace(repolist, "cachedir: /var/cache/dnf\n", "", 1), plain, withCVE)
		if r := Read(ctx, sys, detect.DistroRocky); r.State != Unknown || !errors.Is(r.Err, detect.ErrUnrecognised) {
			t.Errorf("state %d, err %v", r.State, r.Err)
		}
	})
	t.Run("repository lines without an id", func(t *testing.T) {
		sys := fakeHost(t, rockyCache, strings.ReplaceAll(repolist, "Repo-id    ", "Repo-ident "), plain, withCVE)
		if r := Read(ctx, sys, detect.DistroRocky); r.State != Unknown || !errors.Is(r.Err, detect.ErrUnrecognised) {
			t.Errorf("state %d, err %v", r.State, r.Err)
		}
	})
}

func TestSplitListBounds(t *testing.T) {
	if _, err := splitList(make([]byte, maxOutput+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("over the bound: %v", err)
	}
	long := "RLSA-1  Low/Sec.  a-" + strings.Repeat("1", maxLine) + "-1.x86_64\n"
	if _, err := splitList([]byte(long)); !errors.Is(err, detect.ErrUnrecognised) {
		t.Errorf("long line: %v", err)
	}
}

func TestJoinRepeatedLine(t *testing.T) {
	// One advisory in two repositories prints its line twice: one package.
	p, err := splitList([]byte("ALSA-1 Low/Sec. a-1-1.x86_64\nALSA-1 Low/Sec. a-1-1.x86_64\n"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := splitList([]byte("CVE-2026-1000 Low/Sec. a-1-1.x86_64\n"))
	if err != nil {
		t.Fatal(err)
	}
	advs, _, err := join(p, c)
	if err != nil || len(advs) != 1 || len(advs[0].Packages) != 1 || advs[0].Shared {
		t.Errorf("%+v, %v", advs, err)
	}
}

func TestJoinIgnored(t *testing.T) {
	// b is named by a bugfix advisory alone: its CVE-2026-2 is ignored;
	// its CVE-2026-1 is listed with a's advisory, so not counted.
	p, err := splitList([]byte("ALSA-1 Low/Sec. a-1-1.x86_64\n"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := splitList([]byte("CVE-2026-1000 Low/Sec. a-1-1.x86_64\nCVE-2026-1000 bugfix b-1-1.x86_64\nCVE-2026-2000 bugfix b-1-1.x86_64\n"))
	if err != nil {
		t.Fatal(err)
	}
	advs, ignored, err := join(p, c)
	if err != nil || ignored != 1 || !slices.Equal(advs[0].CVEs, []string{"CVE-2026-1000"}) {
		t.Errorf("%+v, %d ignored, %v", advs, ignored, err)
	}
}

// The recorded repomd.xml files (testdata/README), one per family and
// Rocky and Alma's extras: each in createrepo's namespace, the updateinfo
// href the file ls showed beside it, and none for extras.
func TestParseRepomdRecorded(t *testing.T) {
	for name, want := range map[string]string{
		"repomd-rocky9-appstream.xml":  "repodata/bdbd21330ab1e3f08d2404ffab9a8cc380c5104d57ebcf38de08c55473c47a7e-updateinfo.xml.gz",
		"repomd-rocky9-extras.xml":     "",
		"repomd-alma10-baseos.xml":     "repodata/b296531608298992775d01cf1e41d3b61eecacd64ea6770740fbda61e88987d5-updateinfo.xml.gz",
		"repomd-alma10-extras.xml":     "",
		"repomd-oracle9-appstream.xml": "repodata/a3e25ac5723e953e0b245188c414d0230ddbc74cb8980b407d826771dbf240a7-updateinfo.xml.gz",
		"repomd-rhel10-appstream.xml":  "repodata/8695a05b1e65ff5c22bea553a450e1cd76e85e385118f8024c74b4b54b408aad-updateinfo.xml.gz",
	} {
		href, err := parseRepomd([]byte(testdata(t, name)))
		if err != nil || href != want {
			t.Errorf("%s: %q, %v; want %q", name, href, err, want)
		}
	}
	// The generated one reads as the recorded one does.
	c := rockyCache[0]
	rec, err := parseRepomd([]byte(testdata(t, "repomd-rocky9-appstream.xml")))
	if gen, err2 := parseRepomd(repomd(c)); err != nil || err2 != nil || gen != rec || gen != "repodata/"+c.info {
		t.Errorf("generated %q, %v; recorded %q, %v", gen, err2, rec, err)
	}
}

// Read over the recorded Rocky repomd.xml files, whose digests are the
// cache rockyCache seeds.
func TestReadRecordedRepomd(t *testing.T) {
	sys := fakeHost(t, rockyCache, testdata(t, "rocky9-repolist"), testdata(t, "rocky9-list"), testdata(t, "rocky9-list-cve"))
	for _, f := range []struct{ dir, file string }{{rockyCache[0].dir, "repomd-rocky9-appstream.xml"}, {rockyCache[2].dir, "repomd-rocky9-extras.xml"}} {
		sys.AddFile(cachedir+"/"+f.dir+"/repodata/repomd.xml", []byte(testdata(t, f.file)), 0o644, 0, 0)
	}
	if r := Read(context.Background(), sys, detect.DistroRocky); r.State != Listed || len(r.Advisories) != 15 || len(r.stamps) != 5 {
		t.Errorf("state %d: %v; %d advisories, %d stamps", r.State, r.Err, len(r.Advisories), len(r.stamps))
	}
}

// Each list is a quiet run under maxOutput (host.RunQuietBounded); a list
// past the cap, past the time limit, or on a System that cannot run
// quietly is Unknown with that reason, never a shorter list.
func TestReadListsBounded(t *testing.T) {
	ctx := context.Background()
	repolist, plain, withCVE := testdata(t, "rocky9-repolist"), testdata(t, "rocky9-list"), testdata(t, "rocky9-list-cve")
	t.Run("quiet", func(t *testing.T) {
		sys := fakeHost(t, rockyCache, repolist, plain, withCVE)
		if r := Read(ctx, sys, detect.DistroRocky); r.State != Listed {
			t.Fatalf("state %d: %v", r.State, r.Err)
		}
		for _, c := range sys.Calls() {
			if c.Op != "run" {
				continue
			}
			list := slices.Contains(c.Argv, "updateinfo")
			if list && c.Quiet != maxOutput || !list && c.Quiet != 0 {
				t.Errorf("%v", c)
			}
		}
	})
	for name, tc := range map[string]struct {
		plain, withCVE string
	}{
		"plain over the cap": {strings.Repeat(plain, maxOutput/len(plain)+1), withCVE},
		"cve over the cap":   {plain, strings.Repeat(withCVE, maxOutput/len(withCVE)+1)},
	} {
		t.Run(name, func(t *testing.T) {
			sys := fakeHost(t, rockyCache, repolist, tc.plain, tc.withCVE)
			if r := Read(ctx, sys, detect.DistroRocky); r.State != Unknown || !errors.Is(r.Err, host.ErrOutputLimit) || r.Advisories != nil {
				t.Errorf("state %d: %v", r.State, r.Err)
			}
		})
	}
	t.Run("not quiet", func(t *testing.T) {
		sys := fakeHost(t, rockyCache, repolist, plain, withCVE)
		if r := Read(ctx, notQuiet{sys}, detect.DistroRocky); r.State != Unknown || !errors.Is(r.Err, host.ErrNotQuiet) {
			t.Errorf("state %d: %v", r.State, r.Err)
		}
	})
	t.Run("past the limit", func(t *testing.T) {
		shortLimit(t)
		sys := hostfake.New(host.Options{})
		sys.Handler = slowHandler
		seedCache(t, sys, rockyCache)
		sys.Respond(hostfake.Response{Stdout: repolist}, "dnf", repolistArgs...)
		if r := Read(ctx, sys, detect.DistroRocky); r.State != Unknown || !errors.Is(r.Err, context.DeadlineExceeded) {
			t.Errorf("state %d: %v", r.State, r.Err)
		}
	})
}
