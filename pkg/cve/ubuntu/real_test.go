package ubuntu

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/abbott/hardn/pkg/cve/deb"
	"github.com/abbott/hardn/pkg/cve/fetch"
)

// TestRealData: the trimmed real files (testdata/README) parse whole: their
// entries counted, and no source, CVE or kernel Unknown in them.
func TestRealData(t *testing.T) {
	golden, err := Parse(readFile(t, "resolute.xml.bz2"), "resolute")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, series string
		d            *Data
		entries      int
		sources      int
		kernels      []string
	}{
		{"resolute.xml.bz2", "resolute", golden, 13, 6, []string{"linux-vmware"}},
		{"linux-resolute.xml", "resolute", kernelData(t, "resolute"), 2, 0, []string{"linux"}},
		{"linux-jammy.xml", "jammy", kernelData(t, "jammy"), 2, 0, []string{"linux"}},
	} {
		d := c.d
		if d.Series != c.series || d.Entries() != c.entries || len(d.Sources) != c.sources {
			t.Errorf("%s: series %s, entries %d, sources %d; want %s, %d, %d", c.name, d.Series, d.Entries(), len(d.Sources), c.series, c.entries, c.sources)
		}
		for _, s := range d.Sources {
			if s.Why != WhyNone {
				t.Errorf("%s: source %s Unknown, %v", c.name, s.Name, s.Why)
			}
			for _, cve := range s.CVEs {
				if cve.Why != WhyNone || len(cve.Fixes) == 0 {
					t.Errorf("%s: %s %s Unknown, %v, %d fixes", c.name, s.Name, cve.ID, cve.Why, len(cve.Fixes))
				}
			}
		}
		var names []string
		for _, k := range d.Kernels {
			names = append(names, k.Name)
			if k.Why != WhyNone || len(k.Running) == 0 {
				t.Errorf("%s: kernel %s Unknown, %v, running %v", c.name, k.Name, k.Why, k.Running)
			}
			for _, cve := range k.CVEs {
				if cve.Why != WhyNone || cve.Fixed == "" || cve.ABI == "" {
					t.Errorf("%s: kernel %s %s Unknown, %v, fixed %q abi %q", c.name, k.Name, cve.ID, cve.Why, cve.Fixed, cve.ABI)
				}
			}
		}
		if !reflect.DeepEqual(names, c.kernels) {
			t.Errorf("%s: kernels %v; want %v", c.name, names, c.kernels)
		}
	}
}

// TestJammyUnderCap: jammy's file, measured, is under the decompression
// cap, so that 22.04 hosts' data parses.
func TestJammyUnderCap(t *testing.T) {
	if jammySize >= fetch.MaxDecompressed {
		t.Errorf("jammy's pkg OVAL, %d bytes decompressed, is not under fetch.MaxDecompressed (%d)", jammySize, fetch.MaxDecompressed)
	}
}

// TestRecordedKernelSplit: the recorded hosts' status excerpts
// (../deb/testdata) against their series' kernel linux: what is a kernel's,
// classed, what is Unknown, and the header packages in neither.
func TestRecordedKernelSplit(t *testing.T) {
	for _, c := range []struct {
		host, file, series string
		kernels            []string
		unknown            []Unknown
	}{
		// bpftool is linux's tool; linux-headers-7.0.0-48 is left out;
		// linux-image-7.0.0-44-generic is removed, its configuration files
		// kept: not on disk.
		{"ubuntu26-vm", "status-ubuntu26", "resolute", []string{"bpftool tool"}, nil},
		// linux-signed's image maps to linux; linux-atm is no kernel and
		// no source of the data: silent.
		{"ubu2204-test-123", "status-ubu2204", "jammy", []string{"linux-image-5.15.0-208-generic image"}, nil},
	} {
		raw, err := os.ReadFile(filepath.Join("..", "deb", "testdata", c.file))
		if err != nil {
			t.Fatal(err)
		}
		st, err := deb.ParseStatus(raw)
		if err != nil {
			t.Fatalf("%s: %v", c.host, err)
		}
		r := Check(kernelData(t, c.series), st.OnDisk(), nil)
		kernels, unknown := split(r)
		if !reflect.DeepEqual(kernels, c.kernels) || !reflect.DeepEqual(unknown, c.unknown) {
			t.Errorf("%s: Kernels %v, Unknown %+v; want %v, %+v", c.host, kernels, unknown, c.kernels, c.unknown)
		}
		if len(r.Groups) != 0 || len(r.ProFix) != 0 || len(r.NotFromVendor) != 0 || len(r.NotCarried) != 0 {
			t.Errorf("%s: listed or counted with no package source in the data: %+v", c.host, r)
		}
	}
}

// TestRecordedLinuxPackages: every package on disk whose name or source
// starts with "linux" in the two Ubuntu hosts' whole dpkg status
// (2026-12-13 fixtures; the 2026-12-14 run reported libatm1, linux-base,
// linux-sysctl-defaults and linux-main-modules-* as kernels not
// recognised), classed against their series' kernel linux: a kernel's
// image or tool, a header package left out, or an ordinary package, which
// neither series' data names as a source (2026-12-11 files), so silent.
func TestRecordedLinuxPackages(t *testing.T) {
	const (
		image    = "image"
		tool     = "tool"
		header   = "left out"
		ordinary = "ordinary"
	)
	for _, h := range []struct {
		host, series string
		pkgs         [][4]string // name, source, version, class
	}{
		{"ubu2204-test-123", "jammy", [][4]string{
			{"libatm1", "linux-atm", "1:2.5.1-4build2", ordinary},
			{"linux-base", "linux-base", "4.5ubuntu9+22.04.1", ordinary},
			{"linux-headers-5.15.0-203", "linux", "5.15.0-203.213", header},
			{"linux-headers-5.15.0-203-generic", "linux", "5.15.0-203.213", header},
			{"linux-headers-5.15.0-208", "linux", "5.15.0-208.218", header},
			{"linux-headers-5.15.0-208-generic", "linux", "5.15.0-208.218", header},
			{"linux-headers-generic", "linux-meta", "5.15.0.208.180", header},
			{"linux-headers-virtual", "linux-meta", "5.15.0.208.180", header},
			{"linux-image-5.15.0-203-generic", "linux-signed", "5.15.0-203.213", image},
			{"linux-image-5.15.0-208-generic", "linux-signed", "5.15.0-208.218", image},
			{"linux-image-virtual", "linux-meta", "5.15.0.208.180", image},
			{"linux-modules-5.15.0-203-generic", "linux", "5.15.0-203.213", image},
			{"linux-modules-5.15.0-208-generic", "linux", "5.15.0-208.218", image},
			{"linux-virtual", "linux-meta", "5.15.0.208.180", image},
		}},
		{"ubuntu26-vm", "resolute", [][4]string{
			{"bpftool", "linux", "7.7.0+7.0.0-48.48", tool},
			{"linux-base", "linux-base", "4.15ubuntu5", ordinary},
			{"linux-headers-7.0.0-43", "linux", "7.0.0-43.43", header},
			{"linux-headers-7.0.0-43-generic", "linux", "7.0.0-43.43", header},
			{"linux-headers-7.0.0-48", "linux", "7.0.0-48.48", header},
			{"linux-headers-7.0.0-48-generic", "linux", "7.0.0-48.48", header},
			{"linux-headers-generic", "linux-meta", "7.0.0-48.48", header},
			{"linux-headers-virtual", "linux-meta", "7.0.0-48.48", header},
			{"linux-image-7.0.0-43-generic", "linux-signed", "7.0.0-43.43", image},
			{"linux-image-7.0.0-48-generic", "linux-signed", "7.0.0-48.48", image},
			{"linux-image-virtual", "linux-meta", "7.0.0-48.48", image},
			{"linux-libc-dev", "linux", "7.0.0-48.48", header},
			{"linux-main-modules-v4l2loopback-7.0.0-43-generic", "linux-main-signed", "7.0.0-43.43", ordinary},
			{"linux-main-modules-v4l2loopback-7.0.0-48-generic", "linux-main-signed", "7.0.0-48.48", ordinary},
			{"linux-main-modules-zfs-7.0.0-43-generic", "linux-main-signed", "7.0.0-43.43", ordinary},
			{"linux-main-modules-zfs-7.0.0-48-generic", "linux-main-signed", "7.0.0-48.48", ordinary},
			{"linux-modules-7.0.0-43-generic", "linux", "7.0.0-43.43", image},
			{"linux-modules-7.0.0-48-generic", "linux", "7.0.0-48.48", image},
			{"linux-perf", "linux", "7.0.0-48.48", tool},
			{"linux-sysctl-defaults", "linux-base", "4.15ubuntu5", ordinary},
			{"linux-tools-7.0.0-43", "linux", "7.0.0-43.43", tool},
			{"linux-tools-7.0.0-43-generic", "linux", "7.0.0-43.43", tool},
			{"linux-tools-7.0.0-48", "linux", "7.0.0-48.48", tool},
			{"linux-tools-7.0.0-48-generic", "linux", "7.0.0-48.48", tool},
			{"linux-tools-common", "linux", "7.0.0-48.48", tool},
			{"linux-virtual", "linux-meta", "7.0.0-48.48", image},
		}},
	} {
		d := kernelData(t, h.series)
		for _, x := range h.pkgs {
			p := pkg(x[0], x[2], x[1])
			m := match(d, p)
			got := ordinary
			switch {
			case len(m.unknown) > 0:
				got = "unknown " + m.unknown[0].Why.String()
			case m.skip:
				got = header
			case m.kernel:
				got = kernelClass(p.Name).String()
			case len(m.hits) > 0:
				got = "hit"
			}
			if got != x[3] {
				t.Errorf("%s: %s (source %s): %s; want %s", h.host, x[0], x[1], got, x[3])
			}
		}
	}
}

// kernelData parses testdata/linux-<series>.xml, whose one kernel is linux.
func kernelData(t *testing.T, series string) *Data {
	t.Helper()
	d, err := parseXML(bytes.NewReader(readFile(t, "linux-"+series+".xml")))
	if err != nil {
		t.Fatal(err)
	}
	return d
}
