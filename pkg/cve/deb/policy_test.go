package deb_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/cve/deb"
)

func policyByName(t *testing.T, ps []deb.Policy, name string) deb.Policy {
	t.Helper()
	for _, p := range ps {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("%s not in the output", name)
	return deb.Policy{}
}

func index(prio int, uri, suite, component string) deb.PolicySource {
	return deb.PolicySource{Priority: prio, Kind: deb.FromIndex, URI: uri, Suite: suite, Component: component, Arch: "amd64",
		Raw: uri + " " + suite + "/" + component + " amd64 Packages"}
}

var statusSource = deb.PolicySource{Priority: 100, Kind: deb.FromStatus, Raw: deb.DpkgStatusIndex}

const (
	debianMirror   = "mirror+file:/etc/apt/mirrors/debian.list"
	debianSecurity = "mirror+file:/etc/apt/mirrors/debian-security.list"
	ubuntuArchive  = "http://archive.ubuntu.com/ubuntu"
	ubuntuSecurity = "http://security.ubuntu.com/ubuntu"
)

// TestParsePolicyDebian: deb13-vm, apt 3.0.4. Indexes named by a mirror
// list, not a host; a backport offered at 100 above the installed
// version; a package apt does not know (linux-image-arm64) left out; one
// with no version at all.
func TestParsePolicyDebian(t *testing.T) {
	ps, err := deb.ParsePolicy(readTestdata(t, "policy-deb13"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range ps {
		names = append(names, p.Name)
	}
	if want := "openssl openssh-server libc6 linux-image-amd64 linux-image-generic bash"; strings.Join(names, " ") != want {
		t.Errorf("names = %v; want %s", names, want)
	}
	want := deb.Policy{
		Name:      "openssh-server",
		Installed: "1:10.0p1-7+deb13u4",
		Candidate: "1:10.0p1-7+deb13u4",
		Versions: []deb.PolicyVersion{
			{Version: "1:10.6p2-1~bpo13+1", Priority: 100, Sources: []deb.PolicySource{index(100, debianMirror, "trixie-backports", "main")}},
			{Version: "1:10.0p1-7+deb13u4", Current: true, Priority: 500, Sources: []deb.PolicySource{index(500, debianMirror, "trixie", "main"), statusSource}},
			{Version: "1:10.0p1-7+deb13u2", Priority: 500, Sources: []deb.PolicySource{index(500, debianSecurity, "trixie-security", "main")}},
		},
	}
	if got := policyByName(t, ps, "openssh-server"); !reflect.DeepEqual(got, want) {
		t.Errorf("openssh-server =\n%+v\nwant\n%+v", got, want)
	}
	if p := policyByName(t, ps, "linux-image-amd64"); p.Installed != "" || p.Candidate != "6.12.121-1" || len(p.Versions) != 3 {
		t.Errorf("linux-image-amd64 = %+v", p)
	}
	if p := policyByName(t, ps, "linux-image-generic"); p.Installed != "" || p.Candidate != "" || len(p.Versions) != 0 {
		t.Errorf("linux-image-generic = %+v", p)
	}
}

// TestParsePolicyDebianKernels: deb13-vm, from the policy of every
// package. A removed kernel whose configuration files are kept is offered
// by the status file with no "***".
func TestParsePolicyDebianKernels(t *testing.T) {
	ps, err := deb.ParsePolicy(readTestdata(t, "policy-deb13-all"))
	if err != nil {
		t.Fatal(err)
	}
	p := policyByName(t, ps, "linux-image-6.12.113+deb13-cloud-amd64")
	want := []deb.PolicyVersion{{Version: "6.12.113-1", Priority: 500, Sources: []deb.PolicySource{index(500, debianSecurity, "trixie-security", "main"), statusSource}}}
	if p.Installed != "" || p.Candidate != "6.12.113-1" || !reflect.DeepEqual(p.Versions, want) {
		t.Errorf("linux-image-6.12.113+deb13-cloud-amd64 = %+v", p)
	}
	if p := policyByName(t, ps, "linux-image-cloud-amd64"); p.Installed != "6.12.121-1" || !p.Versions[1].Current || p.Versions[0].Version != "7.3.4-1~bpo13+1" {
		t.Errorf("linux-image-cloud-amd64 = %+v", p)
	}
}

// TestParsePolicyUbuntu: ubu2204-test-123, apt 2.4.15. Each version from
// both -updates and -security; a phased update; installed builds that a
// later one superseded, offered by the status file alone.
func TestParsePolicyUbuntu(t *testing.T) {
	ps, err := deb.ParsePolicy(readTestdata(t, "policy-ubu2204"))
	if err != nil {
		t.Fatal(err)
	}
	want := []deb.PolicyVersion{
		{Version: "3.0.2-0ubuntu1.31", Current: true, Priority: 500, Sources: []deb.PolicySource{
			index(500, ubuntuArchive, "jammy-updates", "main"), index(500, ubuntuSecurity, "jammy-security", "main"), statusSource}},
		{Version: "3.0.2-0ubuntu1", Priority: 500, Sources: []deb.PolicySource{index(500, ubuntuArchive, "jammy", "main")}},
	}
	if p := policyByName(t, ps, "openssl"); !reflect.DeepEqual(p.Versions, want) {
		t.Errorf("openssl = %+v", p)
	}
	if p := policyByName(t, ps, "linux-image-generic"); p.Installed != "" || p.Candidate != "5.15.0.208.180" {
		t.Errorf("linux-image-generic = %+v", p)
	}

	ps, err = deb.ParsePolicy(readTestdata(t, "policy-ubu2204-all"))
	if err != nil {
		t.Fatal(err)
	}
	want = []deb.PolicyVersion{
		{Version: "26.02.2-0ubuntu1~22.04.1", Priority: 500, Phased: true, PhasedPercent: 90, Sources: []deb.PolicySource{index(500, ubuntuArchive, "jammy-updates", "main")}},
		{Version: "23.02-0ubuntu1~22.04.7", Current: true, Priority: 100, Sources: []deb.PolicySource{statusSource}},
		{Version: "19.12-0ubuntu13", Priority: 500, Sources: []deb.PolicySource{index(500, ubuntuArchive, "jammy", "main")}},
	}
	p := policyByName(t, ps, "landscape-common")
	if p.Installed != "23.02-0ubuntu1~22.04.7" || p.Candidate != "26.02.2-0ubuntu1~22.04.1" || !reflect.DeepEqual(p.Versions, want) {
		t.Errorf("landscape-common = %+v", p)
	}
	if p := policyByName(t, ps, "distro-info"); !p.Versions[1].Current || !reflect.DeepEqual(p.Versions[1].Sources, []deb.PolicySource{statusSource}) {
		t.Errorf("distro-info = %+v", p)
	}
}

// TestParsePolicyOther: a source line of a form not known is kept raw, as
// no known origin; a foreign architecture's name is kept whole.
func TestParsePolicyOther(t *testing.T) {
	out := "libc6:i386:\n  Installed: (none)\n  Candidate: 1.0\n  Version table:\n     1.0 500\n" +
		"        500 http://example.org/repo ./ Packages\n" +
		"        500 http://example.org/deb stable/main amd64 Sources\n" +
		"        500 http://example.org/deb stable/ amd64 Packages\n" +
		"        -10 http://example.org/deb buster/updates/main amd64 Packages\n"
	ps, err := deb.ParsePolicy([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	src := ps[0].Versions[0].Sources
	if ps[0].Name != "libc6:i386" || len(src) != 4 {
		t.Fatalf("ParsePolicy = %+v", ps)
	}
	for i := range 3 {
		if src[i].Kind != deb.FromOther || src[i].URI != "" {
			t.Errorf("source %d = %+v; want FromOther", i, src[i])
		}
	}
	if s := src[3]; s.Kind != deb.FromIndex || s.Priority != -10 || s.Suite != "buster/updates" || s.Component != "main" {
		t.Errorf("source 3 = %+v", s)
	}
}

// TestParsePolicyRefuses: every form not apt's, and every block whose
// parts disagree, refuses the whole output.
func TestParsePolicyRefuses(t *testing.T) {
	head := "bash:\n  Installed: 5.2\n  Candidate: 5.2\n  Version table:\n"
	cur := " *** 5.2 500\n        500 http://deb.debian.org/debian trixie/main amd64 Packages\n        100 /var/lib/dpkg/status\n"
	for name, out := range map[string]string{
		"cut short":           strings.TrimSuffix(head+cur, "\n"),
		"no name":             "  Installed: 5.2\n",
		"notice":              "N: Unable to locate package foo\n" + head + cur,
		"warning after":       head + cur + "W: something\n",
		"no Installed":        "bash:\n  Candidate: 5.2\n  Version table:\n" + cur,
		"out of order":        "bash:\n  Candidate: 5.2\n  Installed: 5.2\n  Version table:\n" + cur,
		"no table":            "bash:\n  Installed: 5.2\n  Candidate: 5.2\n",
		"no table, then next": "bash:\n  Installed: 5.2\n  Candidate: 5.2\nzsh:\n",
		"pin":                 "bash:\n  Installed: 5.2\n  Candidate: 5.2\n  Package pin: 5.2\n  Version table:\n" + cur,
		"*** not installed":   "bash:\n  Installed: 5.1\n  Candidate: 5.2\n  Version table:\n" + cur,
		"no ***":              head + "     5.2 500\n        500 /var/lib/dpkg/status\n",
		"*** with none":       "bash:\n  Installed: (none)\n  Candidate: 5.2\n  Version table:\n" + cur,
		"two ***":             head + cur + cur,
		"candidate missing":   "bash:\n  Installed: 5.2\n  Candidate: 5.3\n  Version table:\n" + cur,
		"version, no source":  head + cur + "     5.1 500\n",
		"source first":        head + "        500 /var/lib/dpkg/status\n" + cur,
		"twice":               head + cur + head + cur,
		"phased over 100":     head + " *** 5.2 500 (phased 101%)\n        100 /var/lib/dpkg/status\n",
		"phased, other words": head + " *** 5.2 500 (phased)\n        100 /var/lib/dpkg/status\n",
		"Installed spaced":    "bash:\n  Installed: 5.2 1\n  Candidate: 5.2\n  Version table:\n" + cur,
		"Installed empty":     "bash:\n  Installed: \n  Candidate: 5.2\n  Version table:\n" + cur,
		"source indent":       head + " *** 5.2 500\n       100 /var/lib/dpkg/status\n",
		"tab":                 head + " *** 5.2\t500\n        100 /var/lib/dpkg/status\n",
		"blank line":          head + cur + "\n",
		"bad name":            "Bash:\n  Installed: 5.2\n",
	} {
		if ps, err := deb.ParsePolicy([]byte(out)); err == nil {
			t.Errorf("%s: ParsePolicy = %+v; want an error", name, ps)
		}
	}
	if ps, err := deb.ParsePolicy(nil); ps != nil || err != nil {
		t.Errorf("ParsePolicy(nil) = %v, %v", ps, err)
	}
}

// TestParsePolicyUbuntu26: ubuntu26-vm, apt 3.2.1, as ubu2204-test-123's:
// each version from -updates and -security; a version apt would upgrade
// to, printed with no phased mark; installed builds a later one
// superseded, offered by the status file alone.
func TestParsePolicyUbuntu26(t *testing.T) {
	ps, err := deb.ParsePolicy(readTestdata(t, "policy-ubuntu26"))
	if err != nil {
		t.Fatal(err)
	}
	want := []deb.PolicyVersion{
		{Version: "3.5.5-1ubuntu3.8", Current: true, Priority: 500, Sources: []deb.PolicySource{
			index(500, ubuntuArchive, "resolute-updates", "main"), index(500, ubuntuSecurity, "resolute-security", "main"), statusSource}},
		{Version: "3.5.5-1ubuntu3", Priority: 500, Sources: []deb.PolicySource{index(500, ubuntuArchive, "resolute", "main")}},
	}
	if p := policyByName(t, ps, "openssl"); !reflect.DeepEqual(p.Versions, want) {
		t.Errorf("openssl = %+v", p)
	}
	if p := policyByName(t, ps, "linux-image-amd64"); p.Installed != "" || p.Candidate != "" || len(p.Versions) != 0 {
		t.Errorf("linux-image-amd64 = %+v", p)
	}

	ps, err = deb.ParsePolicy(readTestdata(t, "policy-ubuntu26-all"))
	if err != nil {
		t.Fatal(err)
	}
	want = []deb.PolicyVersion{
		{Version: "14ubuntu6.3", Priority: 500, Sources: []deb.PolicySource{index(500, ubuntuArchive, "resolute-updates", "main")}},
		{Version: "14ubuntu6.2", Current: true, Priority: 100, Sources: []deb.PolicySource{statusSource}},
		{Version: "14ubuntu6", Priority: 500, Sources: []deb.PolicySource{index(500, ubuntuArchive, "resolute", "main")}},
	}
	p := policyByName(t, ps, "base-files")
	if p.Installed != "14ubuntu6.2" || p.Candidate != "14ubuntu6.3" || !reflect.DeepEqual(p.Versions, want) {
		t.Errorf("base-files = %+v", p)
	}
	if p := policyByName(t, ps, "fwupd"); p.Versions[0].Phased || !p.Versions[1].Current || p.Versions[1].HasKnownOrigin() {
		t.Errorf("fwupd = %+v", p)
	}
}

// TestHasKnownOrigin: an index among the sources is a known origin; the
// status file alone, or lines of another form alone, are not.
func TestHasKnownOrigin(t *testing.T) {
	other := deb.PolicySource{Priority: 500, Kind: deb.FromOther, Raw: "http://example.org/repo ./ Packages"}
	for _, tc := range []struct {
		sources []deb.PolicySource
		want    bool
	}{
		{[]deb.PolicySource{index(500, debianMirror, "trixie", "main"), statusSource}, true},
		{[]deb.PolicySource{statusSource, index(500, debianMirror, "trixie", "main")}, true},
		{[]deb.PolicySource{statusSource}, false},
		{[]deb.PolicySource{other}, false},
		{[]deb.PolicySource{other, statusSource}, false},
		{nil, false},
	} {
		if got := (deb.PolicyVersion{Sources: tc.sources}).HasKnownOrigin(); got != tc.want {
			t.Errorf("HasKnownOrigin(%+v) = %v", tc.sources, got)
		}
	}
	ps, err := deb.ParsePolicy(readTestdata(t, "policy-ubu2204-all"))
	if err != nil {
		t.Fatal(err)
	}
	p := policyByName(t, ps, "landscape-common")
	for i, want := range []bool{true, false, true} {
		if got := p.Versions[i].HasKnownOrigin(); got != want {
			t.Errorf("landscape-common %s: HasKnownOrigin = %v", p.Versions[i].Version, got)
		}
	}
}

// TestParsePolicyFor: a package asked for and left out (linux-image-arm64
// on deb13-vm, which apt does not know) is a *MissingError naming it; so
// is every package asked of empty output.
func TestParsePolicyFor(t *testing.T) {
	out := readTestdata(t, "policy-deb13")
	asked := []string{"openssl", "openssh-server", "libc6", "linux-image-amd64", "linux-image-generic", "bash"}
	if ps, err := deb.ParsePolicyFor(out, asked); err != nil || len(ps) != 6 {
		t.Errorf("ParsePolicyFor(asked) = %d blocks, %v", len(ps), err)
	}
	if ps, err := deb.ParsePolicyFor(out, []string{"bash"}); err != nil || len(ps) != 6 {
		t.Errorf("ParsePolicyFor(bash) = %d blocks, %v", len(ps), err)
	}
	for _, tc := range []struct {
		out  []byte
		want []string
		miss string
	}{
		{out, append(asked, "linux-image-arm64"), "linux-image-arm64"},
		{out, []string{"libc6:i386"}, "libc6:i386"},
		{nil, []string{"bash"}, "bash"},
		{[]byte{}, []string{"bash", "openssl"}, "bash"},
	} {
		ps, err := deb.ParsePolicyFor(tc.out, tc.want)
		var me *deb.MissingError
		if !errors.As(err, &me) || me.Package != tc.miss || me.Command != "apt-cache policy" || ps != nil {
			t.Errorf("ParsePolicyFor(%v) = %v, %v; want missing %s", tc.want, ps, err, tc.miss)
		}
	}
	if ps, err := deb.ParsePolicyFor(nil, nil); ps != nil || err != nil {
		t.Errorf("ParsePolicyFor(nil, nil) = %v, %v", ps, err)
	}
	if _, err := deb.ParsePolicyFor([]byte("bash:\n"), []string{"bash"}); err == nil || errors.As(err, new(*deb.MissingError)) {
		t.Errorf("a malformed block: %v; want ParsePolicy's error", err)
	}
}
