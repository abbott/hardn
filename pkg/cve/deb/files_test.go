package deb_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/cve/deb"
)

var nowRelease = deb.Release{Archive: "now"}

// TestParsePackageFilesRecorded: the three hosts' package files, whole.
func TestParsePackageFilesRecorded(t *testing.T) {
	for _, tc := range []struct {
		file  string
		n     int
		check []deb.PackageFile
	}{
		{"policy-noarg-deb13", 5, []deb.PackageFile{
			{Index: statusSource, Release: nowRelease},
			{Index: index(500, debianSecurity, "trixie-security", "main"), Release: deb.Release{Version: "13", Origin: "Debian",
				Archive: "stable-security", Codename: "trixie-security", Label: "Debian-Security", Component: "main", Arch: "amd64"}},
			{Index: index(100, debianMirror, "trixie-backports", "main"), Release: deb.Release{Origin: "Debian Backports",
				Archive: "stable-backports", Codename: "trixie-backports", Label: "Debian Backports", Component: "main", Arch: "amd64"}},
		}},
		{"policy-noarg-ubu2204", 15, []deb.PackageFile{
			{Index: statusSource, Release: nowRelease},
			{Index: index(500, ubuntuSecurity, "jammy-security", "multiverse"), Release: deb.Release{Version: "22.04", Origin: "Ubuntu",
				Archive: "jammy-security", Codename: "jammy", Label: "Ubuntu", Component: "multiverse", Arch: "amd64"}, Site: "security.ubuntu.com"},
		}},
		{"policy-noarg-ubuntu26", 15, []deb.PackageFile{
			{Index: statusSource, Release: nowRelease},
			{Index: index(500, ubuntuSecurity, "resolute-security", "multiverse"), Release: deb.Release{Version: "26.04", Origin: "Ubuntu",
				Archive: "resolute-security", Codename: "resolute", Label: "Ubuntu", Component: "multiverse", Arch: "amd64"}, Site: "security.ubuntu.com"},
		}},
	} {
		fs, err := deb.ParsePackageFiles(readTestdata(t, tc.file))
		if err != nil || len(fs) != tc.n {
			t.Errorf("%s: %d files, %v; want %d", tc.file, len(fs), err, tc.n)
			continue
		}
		for i, want := range tc.check {
			if !reflect.DeepEqual(fs[i], want) {
				t.Errorf("%s: file %d =\n%+v\nwant\n%+v", tc.file, i, fs[i], want)
			}
		}
	}
	fs, err := deb.ParsePackageFiles(readTestdata(t, "policy-noarg-ubuntu26"))
	if err != nil {
		t.Fatal(err)
	}
	want := deb.PackageFile{Index: index(500, "https://pkg.hardn.sh/apt", "stable", "main"), Release: deb.Release{Origin: "hardn",
		Archive: "stable", Codename: "stable", Label: "hardn", Component: "main", Arch: "amd64"}, Site: "pkg.hardn.sh"}
	if got := fs[len(fs)-1]; !reflect.DeepEqual(got, want) {
		t.Errorf("last file =\n%+v\nwant\n%+v", got, want)
	}
}

// TestPackageFilesRelease: every index source line of each host's
// "apt-cache policy <pkg>..." has its release among the host's package
// files; the status file and a line of another form have none.
func TestPackageFilesRelease(t *testing.T) {
	for _, h := range []struct{ files, policy, origin string }{
		{"policy-noarg-deb13", "policy-deb13", "Debian"},
		{"policy-noarg-ubu2204", "policy-ubu2204", "Ubuntu"},
		{"policy-noarg-ubuntu26", "policy-ubuntu26", "Ubuntu"},
	} {
		fs, err := deb.ParsePackageFiles(readTestdata(t, h.files))
		if err != nil {
			t.Fatal(err)
		}
		ps, err := deb.ParsePolicy(readTestdata(t, h.policy))
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, p := range ps {
			for _, v := range p.Versions {
				for _, s := range v.Sources {
					r, ok := fs.Release(s)
					if s.Kind != deb.FromIndex {
						if ok {
							t.Errorf("%s: %s %s: %q has release %+v", h.policy, p.Name, v.Version, s.Raw, r)
						}
						continue
					}
					n++
					if !ok || r.Component != s.Component || r.Arch != s.Arch || !strings.HasPrefix(r.Origin, h.origin) {
						t.Errorf("%s: %s %s: %q: release %+v, %v", h.policy, p.Name, v.Version, s.Raw, r, ok)
					}
				}
			}
		}
		if n == 0 {
			t.Errorf("%s: no index source", h.policy)
		}
	}

	fs, err := deb.ParsePackageFiles(readTestdata(t, "policy-noarg-deb13"))
	if err != nil {
		t.Fatal(err)
	}
	ps, err := deb.ParsePolicy(readTestdata(t, "policy-deb13"))
	if err != nil {
		t.Fatal(err)
	}
	ssh := policyByName(t, ps, "openssh-server")
	for i, want := range []string{"Debian Backports trixie-backports", "Debian trixie", "Debian trixie-security"} {
		r, ok := fs.Release(ssh.Versions[i].Sources[0])
		if got := r.Origin + " " + r.Codename; !ok || got != want {
			t.Errorf("openssh-server %s: %q, %v; want %q", ssh.Versions[i].Version, got, ok, want)
		}
	}
	listed := index(500, debianMirror, "trixie", "main")
	if _, ok := fs.Release(listed); !ok {
		t.Errorf("%+v: no release", listed)
	}
	for _, change := range []func(*deb.PolicySource){
		func(s *deb.PolicySource) { s.URI = debianSecurity },
		func(s *deb.PolicySource) { s.Suite = "trixie-updates-x" },
		func(s *deb.PolicySource) { s.Component = "contrib" },
		func(s *deb.PolicySource) { s.Arch = "i386" },
		func(s *deb.PolicySource) { s.Kind = deb.FromOther },
	} {
		s := listed
		change(&s)
		if r, ok := fs.Release(s); ok {
			t.Errorf("%+v: a file not listed has release %+v", s, r)
		}
	}
}

// TestParsePackageFilesRefuses: every form not apt's refuses the whole
// output.
func TestParsePackageFilesRefuses(t *testing.T) {
	const (
		head   = "Package files:\n"
		status = " 100 /var/lib/dpkg/status\n     release a=now\n"
		sec    = " 500 http://security.ubuntu.com/ubuntu jammy-security/main amd64 Packages\n     release v=22.04,o=Ubuntu,a=jammy-security,n=jammy,l=Ubuntu,c=main,b=amd64\n"
		site   = "     origin security.ubuntu.com\n"
		pinned = "Pinned packages:\n"
	)
	if fs, err := deb.ParsePackageFiles([]byte(head + status + sec + site + pinned)); err != nil || len(fs) != 2 {
		t.Fatalf("the base = %+v, %v", fs, err)
	}
	for name, out := range map[string]string{
		"empty":             "",
		"cut short":         strings.TrimSuffix(head+status+pinned, "\n"),
		"no head":           status + pinned,
		"no pinned":         head + status,
		"pinned package":    head + status + pinned + "     openssl -> 3.0 with priority 1001\n",
		"no release":        head + " 100 /var/lib/dpkg/status\n" + pinned,
		"no release, next":  head + " 100 /var/lib/dpkg/status\n" + sec + pinned,
		"release twice":     head + status + "     release a=now\n" + pinned,
		"origin first":      head + " 100 /var/lib/dpkg/status\n" + site + "     release a=now\n" + pinned,
		"origin twice":      head + sec + site + site + pinned,
		"origin spaced":     head + sec + "     origin a b\n" + pinned,
		"file twice":        head + sec + sec + pinned,
		"unknown key":       head + " 100 /var/lib/dpkg/status\n     release a=now,x=1\n" + pinned,
		"key twice":         head + " 100 /var/lib/dpkg/status\n     release a=now,a=then\n" + pinned,
		"out of order":      head + " 100 /var/lib/dpkg/status\n     release a=now,o=Debian\n" + pinned,
		"empty value":       head + " 100 /var/lib/dpkg/status\n     release o=,a=now\n" + pinned,
		"comma in a value":  head + " 100 /var/lib/dpkg/status\n     release o=Debian, Inc.,a=now\n" + pinned,
		"empty release":     head + " 100 /var/lib/dpkg/status\n     release \n" + pinned,
		"notice":            "N: something\n" + head + status + pinned,
		"blank line":        head + status + "\n" + pinned,
		"priority indented": head + "  100 /var/lib/dpkg/status\n     release a=now\n" + pinned,
	} {
		if fs, err := deb.ParsePackageFiles([]byte(out)); err == nil {
			t.Errorf("%s: ParsePackageFiles = %+v; want an error", name, fs)
		}
	}
}
