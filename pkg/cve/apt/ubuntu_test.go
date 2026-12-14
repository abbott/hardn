package apt_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/cve/apt"
	"github.com/abbott/hardn/pkg/cve/deb"
	"github.com/abbott/hardn/pkg/cve/ubuntu"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

func ubuntuFiles(t *testing.T, text string) deb.PackageFiles {
	t.Helper()
	files, err := deb.ParsePackageFiles([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func installed(name, version string, hold bool) deb.Package {
	return deb.Package{Name: name, Arch: "amd64", Version: version, Source: name, SourceVersion: version, State: deb.Installed, Hold: hold}
}

// TestUbuntuCandidatesRecorded: the recorded blocks. landscape-common on
// ubu2204-test-123: installed from the status file alone, no other origin
// offering it, so Ubuntu's; its candidate phased; held here. hardn on
// ubuntu26-vm: pkg.hardn.sh's, Other. A key not installed, or with no
// block, has no candidate.
func TestUbuntuCandidatesRecorded(t *testing.T) {
	ctx := context.Background()
	sys := hostfake.New(host.Options{})
	sys.Respond(hostfake.Response{Stdout: read(t, "policy-ubu2204-excerpt")}, "apt-cache", "policy", "landscape-common", "less", "gone")
	inv := apt.Inventory{Native: "amd64", OnDisk: []deb.Package{
		installed("landscape-common", "23.02-0ubuntu1~22.04.7", true), installed("less", "590-1ubuntu0.22.04.3", false), installed("gone", "1.0-1", false),
	}}
	keys := []ubuntu.Key{{Name: "landscape-common", Arch: "amd64"}, {Name: "less", Arch: "amd64"}, {Name: "gone", Arch: "amd64"}, {Name: "absent", Arch: "amd64"}}
	got, err := apt.UbuntuCandidates(ctx, sys, inv, ubuntuFiles(t, read(t, "policy-noarg-ubu2204")), keys)
	if err != nil {
		t.Fatal(err)
	}
	want := map[ubuntu.Key]ubuntu.Candidate{
		keys[0]: {Version: "26.02.2-0ubuntu1~22.04.1", Origin: ubuntu.OriginUbuntu, Installed: ubuntu.OriginUbuntu, Held: true, Phased: true},
		keys[1]: {Version: "590-1ubuntu0.22.04.3", Origin: ubuntu.OriginUbuntu, Installed: ubuntu.OriginUbuntu},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ubu2204\n got %+v\nwant %+v", got, want)
	}

	sys = hostfake.New(host.Options{})
	sys.Respond(hostfake.Response{Stdout: read(t, "policy-ubuntu26-excerpt")}, "apt-cache", "policy", "hardn", "hdparm")
	inv = apt.Inventory{Native: "amd64", OnDisk: []deb.Package{installed("hardn", "0.12.1-1", false), installed("hdparm", "9.65+ds-1.1build1", false)}}
	keys = []ubuntu.Key{{Name: "hardn", Arch: "amd64"}, {Name: "hdparm", Arch: "amd64"}}
	got, err = apt.UbuntuCandidates(ctx, sys, inv, ubuntuFiles(t, read(t, "policy-noarg-ubuntu26")), keys)
	if err != nil {
		t.Fatal(err)
	}
	want = map[ubuntu.Key]ubuntu.Candidate{
		keys[0]: {Version: "0.14.0-1", Origin: ubuntu.OriginOther, Installed: ubuntu.OriginOther},
		keys[1]: {Version: "9.65+ds-1.1build1", Origin: ubuntu.OriginUbuntu, Installed: ubuntu.OriginUbuntu},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ubuntu26\n got %+v\nwant %+v", got, want)
	}
	for _, c := range sys.Calls() {
		if c.Op == "run" && c.Quiet != apt.MaxOutput {
			t.Errorf("%s: not a quiet run at the cap", c)
		}
	}
}

// ESM and third-party package files added to ubu2204-test-123's.
const (
	esmFile = ` 510 https://esm.ubuntu.com/infra/ubuntu jammy-infra-security/main amd64 Packages
     release v=22.04,o=UbuntuESM,a=jammy-infra-security,n=jammy,l=UbuntuESM,c=main,b=amd64
     origin esm.ubuntu.com
`
	ppaFile = ` 500 https://ppa.example.org/ubuntu jammy/main amd64 Packages
     release v=22.04,o=LP-PPA-example,a=jammy,n=jammy,l=example,c=main,b=amd64
     origin ppa.example.org
`
	uMain = "        500 http://archive.ubuntu.com/ubuntu jammy/main amd64 Packages\n"
	uESM  = "        510 https://esm.ubuntu.com/infra/ubuntu jammy-infra-security/main amd64 Packages\n"
	uPPA  = "        500 https://ppa.example.org/ubuntu jammy/main amd64 Packages\n"
	uNone = "        500 https://unknown.example.org/ubuntu jammy/main amd64 Packages\n"
)

// TestUbuntuCandidatesOrigins: each origin rule on one version table.
func TestUbuntuCandidatesOrigins(t *testing.T) {
	files := ubuntuFiles(t, strings.Replace(read(t, "policy-noarg-ubu2204"), "Pinned packages:\n", esmFile+ppaFile+"Pinned packages:\n", 1))
	block := func(name, inst, cand, table string) string {
		return name + ":\n  Installed: " + inst + "\n  Candidate: " + cand + "\n  Version table:\n" + table
	}
	blocks := map[string]string{
		// The candidate from ESM alone: ESM.
		"pesm": block("pesm", "1.0-1", "1.0-1ubuntu0.1+esm1", "     1.0-1ubuntu0.1+esm1 510\n"+uESM+" *** 1.0-1 500\n"+uMain+idxStatus),
		// Installed from the status file alone, a PPA offering the
		// package: Other.
		"pstat": block("pstat", "1.0-1", "2.0-1", "     2.0-1 500\n"+uPPA+" *** 1.0-1 100\n"+idxStatus),
		// Installed from the status file alone, ESM offering the package:
		// Ubuntu's.
		"pstatesm": block("pstatesm", "1.0-1", "1.0-1+esm1", "     1.0-1+esm1 510\n"+uESM+" *** 1.0-1 100\n"+idxStatus),
		// The candidate from an index with no package file: Unknown.
		"punk": block("punk", "1.0-1", "1.0-2", "     1.0-2 500\n"+uNone+" *** 1.0-1 500\n"+uMain+idxStatus),
		// The candidate from Ubuntu and a PPA: Ubuntu, as any Ubuntu
		// index makes it.
		"pboth": block("pboth", "1.0-1", "1.0-2", "     1.0-2 500\n"+uPPA+uMain+" *** 1.0-1 100\n"+idxStatus),
		// apt's installed version is not dpkg's: Installed Unknown.
		"pdis": block("pdis", "1.0-2", "1.0-2", " *** 1.0-2 500\n"+uMain+idxStatus),
		// No candidate.
		"pnone": block("pnone", "1.0-1", "(none)", " *** 1.0-1 100\n"+idxStatus),
	}
	names := []string{"pesm", "pstat", "pstatesm", "punk", "pboth", "pdis", "pnone"}
	var out strings.Builder
	var inv apt.Inventory
	var keys []ubuntu.Key
	for _, n := range names {
		out.WriteString(blocks[n])
		inv.OnDisk = append(inv.OnDisk, installed(n, "1.0-1", false))
		keys = append(keys, ubuntu.Key{Name: n, Arch: "amd64"})
	}
	inv.Native = "amd64"
	sys := hostfake.New(host.Options{})
	sys.Respond(hostfake.Response{Stdout: out.String()}, "apt-cache", append([]string{"policy"}, names...)...)
	got, err := apt.UbuntuCandidates(context.Background(), sys, inv, files, keys)
	if err != nil {
		t.Fatal(err)
	}
	want := map[ubuntu.Key]ubuntu.Candidate{
		keys[0]: {Version: "1.0-1ubuntu0.1+esm1", Origin: ubuntu.OriginESM, Installed: ubuntu.OriginUbuntu},
		keys[1]: {Version: "2.0-1", Origin: ubuntu.OriginOther, Installed: ubuntu.OriginOther},
		keys[2]: {Version: "1.0-1+esm1", Origin: ubuntu.OriginESM, Installed: ubuntu.OriginUbuntu},
		keys[3]: {Version: "1.0-2", Origin: ubuntu.OriginUnknown, Installed: ubuntu.OriginUbuntu},
		keys[4]: {Version: "1.0-2", Origin: ubuntu.OriginUbuntu, Installed: ubuntu.OriginOther},
		keys[5]: {Version: "1.0-2", Origin: ubuntu.OriginUbuntu, Installed: ubuntu.OriginUnknown},
		keys[6]: {Version: "", Origin: ubuntu.OriginUnknown, Installed: ubuntu.OriginUbuntu},
	}
	for _, k := range keys {
		if got[k] != want[k] {
			t.Errorf("%s: %+v, want %+v", k.Name, got[k], want[k])
		}
	}
}
