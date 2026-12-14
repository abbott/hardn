package ubuntu

import (
	"bytes"
	"compress/bzip2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/cve/deb"
	"github.com/abbott/hardn/pkg/cve/fetch"
)

// The recorded files, outside the repository, are read only where
// HARDN_CVE_RECORDINGS names their directory (/tmp/hardn-cve on the
// workstation that recorded them, 2026-12-13): data/com.ubuntu.<series>.
// pkg.oval.xml.bz2, fixtures/<host>/dpkg-status and c2/<host>.out.
func recordings(t testing.TB) string {
	dir := os.Getenv("HARDN_CVE_RECORDINGS")
	if dir == "" {
		t.Skip("HARDN_CVE_RECORDINGS not set")
	}
	return dir
}

// peak samples the heap in use until stop is called, and returns its
// highest.
func peak() (stop func() uint64) {
	var high atomic.Uint64
	done := make(chan struct{})
	go func() {
		var m runtime.MemStats
		for {
			runtime.ReadMemStats(&m)
			if m.HeapInuse > high.Load() {
				high.Store(m.HeapInuse)
			}
			select {
			case <-done:
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	return func() uint64 { close(done); return high.Load() }
}

// limited fails past max bytes, as fetch.Counted does at its cap: for
// measuring a file larger than fetch.MaxDecompressed.
type limited struct {
	r      io.Reader
	n, max int64
}

func (l *limited) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	l.n += int64(n)
	if l.n > l.max {
		return n, errors.New("over the measuring limit")
	}
	return n, err
}

func summary(t *testing.T, d *Data) {
	t.Helper()
	var cves, fixes, esmTilde, esmPlus int
	why := map[Why]int{}
	srcWhy := map[Why]int{}
	for _, s := range d.Sources {
		srcWhy[s.Why]++
		for _, c := range s.CVEs {
			cves++
			why[c.Why]++
			for _, f := range c.Fixes {
				fixes++
				switch {
				case strings.Contains(f.Version, "~esm"):
					esmTilde++
				case strings.Contains(f.Version, "+esm"):
					esmPlus++
				}
			}
		}
	}
	var kcves int
	kwhy := map[Why]int{}
	kernWhy := map[Why]int{}
	for _, k := range d.Kernels {
		kernWhy[k.Why]++
		for _, c := range k.CVEs {
			kcves++
			kwhy[c.Why]++
		}
	}
	t.Logf("%s: generated %s, entries %d, sources %d (why %v), source CVEs %d (why %v), fixes %d (~esm %d, +esm %d), kernels %d (why %v), kernel CVEs %d (why %v)",
		d.Series, d.Generated.Format(time.RFC3339), d.Entries(), len(d.Sources), srcWhy, cves, why, fixes, esmTilde, esmPlus, len(d.Kernels), kernWhy, kcves, kwhy)
	var names []string
	for _, k := range d.Kernels {
		names = append(names, k.Name)
	}
	t.Logf("%s kernels: %s", d.Series, strings.Join(names, " "))
}

func TestRecordedOVAL(t *testing.T) {
	dir := recordings(t)
	for _, series := range []string{"resolute", "jammy"} {
		data, err := os.ReadFile(filepath.Join(dir, "data", "com.ubuntu."+series+".pkg.oval.xml.bz2"))
		if err != nil {
			t.Fatal(err)
		}
		runtime.GC()
		stop := peak()
		start := time.Now()
		d, err := Parse(data, series)
		elapsed := time.Since(start)
		high := stop()
		if errors.Is(err, fetch.ErrTooLarge) {
			t.Logf("%s: Parse: over fetch.MaxDecompressed (%d), %v", series, fetch.MaxDecompressed, elapsed)
			runtime.GC()
			stop = peak()
			start = time.Now()
			cr := &limited{r: bzip2.NewReader(bytes.NewReader(data)), max: 512 << 20}
			d, err = parseXML(cr)
			elapsed = time.Since(start)
			high = stop()
			t.Logf("%s: decompressed %d bytes, parsed outside the cap", series, cr.n)
		}
		if err != nil {
			t.Fatalf("%s: %v", series, err)
		}
		t.Logf("%s: %d bytes compressed, parse %v, peak heap in use %.1f MiB", series, len(data), elapsed.Round(time.Millisecond), float64(high)/(1<<20))
		summary(t, d)
	}
}

// section is one "=====name" section of a c2 recording.
func section(t *testing.T, out []byte, name string) []byte {
	t.Helper()
	_, rest, ok := bytes.Cut(out, []byte("====="+name+"\n"))
	if !ok {
		t.Fatalf("no section %s", name)
	}
	body, _, _ := bytes.Cut(rest, []byte("\n====="))
	return append(body, '\n')
}

func origin(files deb.PackageFiles, v deb.PolicyVersion) Origin {
	o := OriginUnknown
	for _, s := range v.Sources {
		if s.Kind == deb.FromStatus {
			continue
		}
		rel, ok := files.Release(s)
		switch {
		case !ok:
			return OriginUnknown
		case rel.Origin == "Ubuntu":
			return OriginUbuntu
		case rel.Origin == "UbuntuESM" || rel.Origin == "UbuntuESMApps":
			o = OriginESM
		case o == OriginUnknown:
			o = OriginOther
		}
	}
	if o == OriginUnknown {
		// Offered by the status file alone: a superseded build, Ubuntu's
		// when no other origin offers the package (the design's rule; this
		// probe does not check the other versions).
		return OriginUbuntu
	}
	return o
}

// TestRecordedHosts joins each Ubuntu host's recorded status file with its
// series' data, and the candidates its recorded "apt-cache policy" gives.
// That recording (section policy-all) names the first 400 packages
// "dpkg-query -W" lists, by name; the status files have 707 paragraphs
// (ubuntu26-vm) and 605 (ubu2204-test-123): an affected package past those
// 400 has no candidate, so is Unknown, WhyNoCandidate. Logged, not asserted;
// TestRealData and TestRecordedKernelSplit assert the checked-in excerpts.
func TestRecordedHosts(t *testing.T) {
	dir := recordings(t)
	for _, h := range []struct{ host, series string }{{"ubuntu26-vm", "resolute"}, {"ubu2204-test-123", "jammy"}} {
		data, err := os.ReadFile(filepath.Join(dir, "data", "com.ubuntu."+h.series+".pkg.oval.xml.bz2"))
		if err != nil {
			t.Fatal(err)
		}
		d, err := Parse(data, h.series)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, "fixtures", h.host, "dpkg-status"))
		if err != nil {
			t.Fatal(err)
		}
		st, err := deb.ParseStatus(raw)
		if err != nil {
			t.Fatal(err)
		}
		inv := st.OnDisk()
		aff := Affected(d, inv)
		t.Logf("%s: %d on disk, %d affected: %v", h.host, len(inv), len(aff), aff)

		out, err := os.ReadFile(filepath.Join(dir, "c2", h.host+".out"))
		if err != nil {
			t.Fatal(err)
		}
		files, err := deb.ParsePackageFiles(section(t, out, "policy-noarg"))
		if err != nil {
			t.Fatal(err)
		}
		pols, err := deb.ParsePolicy(section(t, out, "policy-all"))
		if err != nil {
			t.Fatal(err)
		}
		cands := map[Key]Candidate{}
		for _, p := range pols {
			name, arch, ok := strings.Cut(p.Name, ":")
			if !ok {
				arch = "" // matched below by name, the recorded hosts being one-architecture
			}
			c := Candidate{Version: p.Candidate}
			for _, v := range p.Versions {
				if v.Current {
					c.Installed = origin(files, v)
				}
				if v.Version == p.Candidate {
					c.Origin = origin(files, v)
					c.Phased = v.Phased
				}
			}
			for _, pk := range inv {
				if pk.Name == name && (arch == "" || pk.Arch == arch) {
					cands[Key{pk.Name, pk.Arch}] = c
				}
			}
		}
		r := Check(d, inv, cands)
		t.Logf("%s: listed %+v", h.host, r.Groups)
		t.Logf("%s: Pro fixes %+v; not from Ubuntu %+v; not carried %+v", h.host, r.ProFix, r.NotFromVendor, r.NotCarried)
		var kn []string
		for _, k := range r.Kernels {
			kn = append(kn, k.Name+"("+k.Source+", "+k.Class.String()+")")
		}
		t.Logf("%s: kernels %v", h.host, kn)
		t.Logf("%s: unknown %+v", h.host, r.Unknown)
	}
}

func BenchmarkParseResolute(b *testing.B) {
	data, err := os.ReadFile(filepath.Join(recordings(b), "data", "com.ubuntu.resolute.pkg.oval.xml.bz2"))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Parse(data, "resolute"); err != nil {
			b.Fatal(err)
		}
	}
}
