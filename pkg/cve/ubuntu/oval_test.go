package ubuntu

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/cve/fetch"
)

var update = flag.Bool("update", false, "rewrite testdata/resolute.golden from the parse of testdata/resolute.xml.bz2")

func readFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fixture parses testdata/resolute.xml, as edited by the pairs of
// replacements given (old, new, each found exactly once).
func fixture(t *testing.T, edits ...string) (*Data, error) {
	t.Helper()
	s := string(readFile(t, "resolute.xml"))
	for i := 0; i+1 < len(edits); i += 2 {
		if n := strings.Count(s, edits[i]); n != 1 {
			t.Fatalf("edit %q: found %d times, not once", edits[i], n)
		}
		s = strings.Replace(s, edits[i], edits[i+1], 1)
	}
	return parseXML(strings.NewReader(s))
}

func mustFixture(t *testing.T, edits ...string) *Data {
	t.Helper()
	d, err := fixture(t, edits...)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// render is the golden form of d.
func render(d *Data) string {
	var b strings.Builder
	fmt.Fprintf(&b, "series %s\ngenerated %s\nentries %d\n", d.Series, d.Generated.Format(time.RFC3339), d.Entries())
	for _, s := range d.Sources {
		fmt.Fprintf(&b, "source %s why=%s\n  binaries %s\n", s.Name, s.Why, strings.Join(s.Binaries, " "))
		for _, c := range s.CVEs {
			fmt.Fprintf(&b, "  %s priority=%q why=%s\n", c.ID, c.Priority, c.Why)
			for _, f := range c.Fixes {
				fmt.Fprintf(&b, "    below %s note %s: %s\n", f.Version, f.Note, strings.Join(f.Binaries, " "))
			}
		}
	}
	for _, k := range d.Kernels {
		fmt.Fprintf(&b, "kernel %s why=%s\n  running %s\n", k.Name, k.Why, strings.Join(k.Running, " "))
		for _, c := range k.CVEs {
			fmt.Fprintf(&b, "  %s priority=%q fixed=%s abi=%s why=%s\n", c.ID, c.Priority, c.Fixed, c.ABI, c.Why)
		}
	}
	return b.String()
}

func TestParseGolden(t *testing.T) {
	d, err := Parse(readFile(t, "resolute.xml.bz2"), "resolute")
	if err != nil {
		t.Fatal(err)
	}
	got := render(d)
	path := filepath.Join("testdata", "resolute.golden")
	if *update {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("parse of resolute.xml.bz2:\n%s\nwant (testdata/resolute.golden):\n%s", got, want)
	}
	if n, err := Count(readFile(t, "resolute.xml.bz2")); err != nil || n != 13 {
		t.Errorf("Count = %d, %v; want 13", n, err)
	}
}

func TestParseOtherSeries(t *testing.T) {
	if _, err := Parse(readFile(t, "resolute.xml.bz2"), "jammy"); err == nil {
		t.Error("resolute's file parsed as jammy's")
	}
	if _, err := Parse(readFile(t, "resolute.xml.bz2"), ""); err == nil {
		t.Error("no series asked: no error")
	}
}

func TestParseTruncated(t *testing.T) {
	full := readFile(t, "resolute.xml.bz2")
	for _, n := range []int{0, 10, len(full) / 2, len(full) - 1} {
		if _, err := Parse(full[:n], "resolute"); err == nil {
			t.Errorf("cut to %d of %d bytes: parsed", n, len(full))
		}
		if _, err := Count(full[:n]); err == nil {
			t.Errorf("Count, cut to %d of %d bytes: no error", n, len(full))
		}
	}
	// The XML cut, a complete compressed stream: an error, never fewer
	// definitions.
	xml := string(readFile(t, "resolute.xml"))
	cut := xml[:strings.Index(xml, "<tests>")]
	if d, err := parseXML(strings.NewReader(cut)); err == nil {
		t.Errorf("the XML cut before <tests>: parsed:\n%s", render(d))
	}
}

func TestParseOverCap(t *testing.T) {
	if testing.Short() {
		t.Skip("decompresses 268 MB")
	}
	// 276824183 bytes decompressed, over fetch.MaxDecompressed.
	_, err := Parse(readFile(t, "over-cap.xml.bz2"), "resolute")
	if !errors.Is(err, fetch.ErrTooLarge) {
		t.Errorf("over the cap: %v; want fetch.ErrTooLarge", err)
	}
}

// TestParseRefused: what the parser relies on, damaged, refuses the file.
func TestParseRefused(t *testing.T) {
	cases := []struct {
		name  string
		edits []string
	}{
		{"no timestamp", []string{"<oval:timestamp>2026-12-11T11:32:04</oval:timestamp>", ""}},
		{"timestamp form", []string{"2026-12-11T11:32:04", "2026-12-11 11:32"}},
		{"other root", []string{"<oval_definitions xmlns=", "<oval_results xmlns="}},
		{"no tests", []string{"<tests>", "<testz>", "</tests>", "</testz>"}},
		{"two series", []string{"def:200000\"", "def:200000x\"", "oval:com.ubuntu.resolute:def:200000x", "oval:com.ubuntu.jammy:def:200000"}},
		{"source twice", []string{"<title>accountsservice</title>", "<title>7zip</title>", "ref_id=\"accountsservice\"", "ref_id=\"7zip\""}},
		{"title not a name", []string{"<title>lxc</title>", "<title>Lxc Tools</title>"}},
		{"reference not the title", []string{"ref_id=\"lxc\"", "ref_id=\"lxd\""}},
		{"another class", []string{"def:24600000\" class=\"vulnerability\"", "def:24600000\" class=\"patch\""}},
		{"extends another", []string{"def:100\" comment=\"Ubuntu Ubuntu 26.04 LTS is installed.\" />\n        <criterion test_ref=\"oval:com.ubuntu.resolute:tst:24600000\"", "def:101\" comment=\"x\" />\n        <criterion test_ref=\"oval:com.ubuntu.resolute:tst:24600000\""}},
		{"text after root", []string{"</oval_definitions>\n", "</oval_definitions>\nx"}},
		{"a doctype", []string{"<oval_definitions xmlns=", "<!DOCTYPE x>\n<oval_definitions xmlns="}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if d, err := fixture(t, c.edits...); err == nil {
				t.Errorf("parsed:\n%s", render(d))
			}
		})
	}
}

// TestParseUnknown: what is not known inside a definition is Unknown on its
// CVE or its source, and kept.
func TestParseUnknown(t *testing.T) {
	cveWhy := func(d *Data, src, id string) Why {
		s, ok := d.Source(src)
		if !ok {
			t.Fatalf("source %s not kept", src)
		}
		for _, c := range s.CVEs {
			if c.ID == id {
				if c.Why != WhyNone && len(c.Fixes) != 0 {
					t.Errorf("%s %s: Unknown with fixes", src, id)
				}
				return c.Why
			}
		}
		t.Fatalf("%s %s not kept", src, id)
		return 0
	}
	cases := []struct {
		name     string
		edits    []string
		src, cve string // the CVE Unknown; "" for the source
		want     Why
	}{
		{"test_ref to nothing", []string{`<criterion test_ref="oval:com.ubuntu.resolute:tst:24600000"`, `<criterion test_ref="oval:com.ubuntu.resolute:tst:999"`}, "lxc", "CVE-2026-39402", WhyRef},
		{"object to nothing", []string{`object_ref="oval:com.ubuntu.resolute:obj:24600000"`, `object_ref="oval:com.ubuntu.resolute:obj:999"`}, "lxc", "CVE-2026-39402", WhyRef},
		{"variable to nothing", []string{`var_ref="oval:com.ubuntu.resolute:var:24600000"`, `var_ref="oval:com.ubuntu.resolute:var:999"`}, "lxc", "CVE-2026-39402", WhyRef},
		{"state to nothing", []string{`state_ref="oval:com.ubuntu.resolute:ste:24600000"`, `state_ref="oval:com.ubuntu.resolute:ste:999"`}, "lxc", "CVE-2026-39402", WhyRef},
		// A form of Canonical's other OVAL files, none in the pkg files.
		{"unfixed criterion", []string{`comment="(CVE-2026-61898) accountsservice package in resolute was vulnerable but has been fixed (note: '23.13.9-8ubuntu5.2')."`, `comment="(CVE-2026-61898) accountsservice package in resolute is affected and needs fixing."`}, "accountsservice", "CVE-2026-61898", WhyForm},
		{"criterion of another source", []string{`(CVE-2026-61898) accountsservice package`, `(CVE-2026-61898) accountsservice2 package`}, "accountsservice", "CVE-2026-61898", WhyForm},
		{"criterion negated", []string{`<criterion test_ref="oval:com.ubuntu.resolute:tst:24600000"`, `<criterion negate="true" test_ref="oval:com.ubuntu.resolute:tst:24600000"`}, "lxc", "CVE-2026-39402", WhyForm},
		{"criterion CVE not in <cve>", []string{`(CVE-2026-61898) accountsservice package in resolute was`, `(CVE-2026-61899) accountsservice package in resolute was`}, "accountsservice", "CVE-2026-61898", WhyNoCriterion},
		{"no criterion", []string{`<criterion test_ref="oval:com.ubuntu.resolute:tst:200000" comment="(CVE-2026-61898) accountsservice package in resolute was vulnerable but has been fixed (note: '23.13.9-8ubuntu5.2')." />`, ``}, "accountsservice", "CVE-2026-61898", WhyNoCriterion},
		{"fixed version not compared", []string{`<linux-def:evr datatype="debian_evr_string" operation="less than">1:6.0.6-1ubuntu1+esm1</linux-def:evr>`, `<linux-def:evr datatype="debian_evr_string" operation="less than">1:6.0.6-</linux-def:evr>`}, "lxc", "CVE-2026-39402", WhyFixed},
		{"state another operation", []string{`operation="less than">1:6.0.6-1ubuntu1+esm1<`, `operation="greater than">1:6.0.6-1ubuntu1+esm1<`}, "lxc", "CVE-2026-39402", WhyTest},
		{"test another check", []string{`<linux-def:dpkginfo_test id="oval:com.ubuntu.resolute:tst:24600000" version="1" check="at least one"`, `<linux-def:dpkginfo_test id="oval:com.ubuntu.resolute:tst:24600000" version="1" check="none satisfy"`}, "lxc", "CVE-2026-39402", WhyTest},
		{"binary not a name", []string{`<value>libpam-cgfs</value>`, `<value>libpam cgfs</value>`}, "lxc", "CVE-2026-39402", WhyTest},
		{"comment with no CVE", []string{`comment="(CVE-2026-39402) lxc package in resolute was vulnerable but has been fixed (note: '1:6.0.6-1ubuntu1+esm1')."`, `comment="lxc package in resolute was vulnerable."`}, "lxc", "", WhyForm},
		{"cve not a CVE id", []string{`>CVE-2026-39402</cve>`, `>CVE 2026-39402</cve>`}, "lxc", "", WhyID},
		{"another shape", []string{`<criteria operator="OR">
          <criterion test_ref="oval:com.ubuntu.resolute:tst:200000"`, `<criteria operator="AND">
          <criterion test_ref="oval:com.ubuntu.resolute:tst:200000"`}, "accountsservice", "", WhyShape},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := mustFixture(t, c.edits...)
			if c.cve == "" {
				s, ok := d.Source(c.src)
				if !ok || s.Why != c.want {
					t.Fatalf("source %s: %v, why %v; want %v", c.src, ok, s.Why, c.want)
				}
				return
			}
			if got := cveWhy(d, c.src, c.cve); got != c.want {
				t.Errorf("%s %s: why %v; want %v", c.src, c.cve, got, c.want)
			}
		})
	}
}

func TestParseKernelUnknown(t *testing.T) {
	d := mustFixture(t, `<criterion test_ref="oval:com.ubuntu.resolute:tst:23000010" comment="'linux-vmware' kernel`, `<criterion test_ref="oval:com.ubuntu.resolute:tst:999" comment="'linux-vmware' kernel`)
	k := d.Kernels[0]
	for _, c := range k.CVEs {
		if c.Why != WhyNoCriterion || c.Fixed != "" {
			t.Errorf("kernel %s %s: why %v fixed %q; want no-criterion", k.Name, c.ID, c.Why, c.Fixed)
		}
	}
	d = mustFixture(t, `ste:23000010" version="1" comment="'linux-azure' kernel version">
      <ind-def:value datatype="debian_evr_string" operation="less than">`, `ste:23000010" version="1" comment="'linux-azure' kernel version">
      <ind-def:value datatype="debian_evr_string" operation="equals">`)
	if c := d.Kernels[0].CVEs[0]; c.Why != WhyTest || c.ABI != "" {
		t.Errorf("kernel state of another operation: why %v abi %q; want test", c.Why, c.ABI)
	}
	d = mustFixture(t, `tst:24200000" comment="Is kernel 'linux-vmware' running?"`, `tst:24200000" comment="Is kernel 'linux-aws' running?"`)
	if k := d.Kernels[0]; k.Why != WhyForm || k.CVEs[0].Why != WhyNoCriterion {
		t.Errorf("a pair of another kernel: why %v, CVE why %v; want form, no-criterion", k.Why, k.CVEs[0].Why)
	}
}

func TestKernelSource(t *testing.T) {
	d := mustFixture(t)
	for src, want := range map[string]string{
		"linux-vmware":        "linux-vmware",
		"linux-signed-vmware": "linux-vmware",
		"linux-meta-vmware":   "linux-vmware",
		"linux-signed":        "", // "linux" is not in the trimmed file
		"linux-signedvmware":  "",
		"linux-firmware":      "",
		"util-linux":          "",
	} {
		got, ok := d.KernelSource(src)
		if got != want || ok != (want != "") {
			t.Errorf("KernelSource(%q) = %q, %v; want %q", src, got, ok, want)
		}
	}
}
