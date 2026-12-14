package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/cve"
	"github.com/abbott/hardn/pkg/cve/fetch"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/screens/mainmenu"
)

// No test reaches this machine or the network through the CVE check: its
// host is a fake, its detection made up, and its transport refuses.
func init() {
	cveHost = func() host.System { return hostfake.New(host.Options{}) }
	cveDetect = func(context.Context, host.System) (detect.Facts, error) { return detect.Facts{}, nil }
	cveTransport = refuseNet{}
}

type refuseNet struct{}

func (refuseNet) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, io.ErrUnexpectedEOF
}

// countNet counts its requests and answers each 404.
type countNet struct{ n atomic.Int32 }

func (c *countNet) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
}

// useCVEHost points the CVE check at f, facts, server and a fixed clock
// until the test ends, and counts the hosts and detections it asks for.
func useCVEHost(t *testing.T, f *hostfake.System, facts detect.Facts, server http.RoundTripper) (hosts, detects *atomic.Int32) {
	t.Helper()
	hostWas, detectWas, transportWas, nowWas := cveHost, cveDetect, cveTransport, cveNow
	t.Cleanup(func() { cveHost, cveDetect, cveTransport, cveNow = hostWas, detectWas, transportWas, nowWas })
	hosts, detects = new(atomic.Int32), new(atomic.Int32)
	cveHost = func() host.System { hosts.Add(1); return f }
	cveDetect = func(context.Context, host.System) (detect.Facts, error) { detects.Add(1); return facts, nil }
	cveTransport = server
	cveNow = func() time.Time { return time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC) }
	return hosts, detects
}

var debianFacts = detect.Facts{OS: detect.OSRelease{ID: "debian", VersionID: "13", VersionCodename: "trixie"},
	Platform: detect.Platform{Distro: detect.DistroDebian, Version: "13", Support: detect.Supported, Ends: "2030-06-30"}}

// TestWithCVECheck: off, the default, the main menu gets no hook from the
// CVE check: nothing is started, no host is built, no file is read and no
// request made. On, the hook runs the check once, through the transport
// seam, and saves its Result; with checkReleases on too, both run.
func TestWithCVECheck(t *testing.T) {
	if config.DefaultConfig().CheckCVEs {
		t.Fatal("checkCVEs is on by default")
	}
	for _, tc := range []struct {
		name            string
		cves, releases  bool
		hook            bool
		release, saved  bool
		requests, built int32
	}{
		{name: "the default"},
		{name: "releases only", releases: true, hook: true, release: true},
		{name: "on", cves: true, hook: true, saved: true, requests: 1, built: 1},
		{name: "on, with releases", cves: true, releases: true, hook: true, release: true, saved: true, requests: 1, built: 1},
	} {
		f := hostfake.New(host.Options{})
		f.AddDir("/var/lib/hardn", 0o700, 0, 0)
		server := &countNet{}
		hosts, detects := useCVEHost(t, f, debianFacts, server)
		c := config.DefaultConfig()
		c.CheckCVEs = tc.cves
		var released atomic.Bool
		m := mainmenu.Options{}
		if tc.releases {
			m.CheckRelease = func(context.Context) { released.Store(true) }
		}
		m = withCVECheck(m, c, "0.9.0")
		if (m.CheckRelease != nil) != tc.hook {
			t.Fatalf("%s: hook set %t", tc.name, m.CheckRelease != nil)
		}
		if m.CheckRelease != nil {
			m.CheckRelease(context.Background())
		}
		if released.Load() != tc.release || server.n.Load() != tc.requests || hosts.Load() != tc.built || detects.Load() != tc.built {
			t.Errorf("%s: release check %t, %d requests, %d hosts, %d detections", tc.name, released.Load(), server.n.Load(), hosts.Load(), detects.Load())
		}
		if !tc.cves && len(f.Calls()) != 0 {
			t.Errorf("%s: host calls %v", tc.name, f.Calls())
		}
		r, ok := cve.Load(context.Background(), f, "")
		if ok != tc.saved {
			t.Errorf("%s: saved %t", tc.name, ok)
		}
		if tc.saved && (r.State != cve.NoData || r.Family != cve.FamilyDebian) {
			t.Errorf("%s: %+v", tc.name, r)
		}
	}
}

// TestCVECheckCancelled: a check the main menu's end cancels saves
// nothing: the last whole Result stays.
func TestCVECheckCancelled(t *testing.T) {
	f := hostfake.New(host.Options{})
	f.AddDir("/var/lib/hardn", 0o700, 0, 0)
	useCVEHost(t, f, debianFacts, &countNet{})
	c := config.DefaultConfig()
	c.CheckCVEs = true
	m := withCVECheck(mainmenu.Options{}, c, "0.9.0")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m.CheckRelease(ctx)
	if _, ok := f.Entry(fetch.DefaultDir + "/" + cve.ResultName); ok {
		t.Error("a cancelled check saved its result")
	}
}

// TestCVECheckSeams: production's seams are the real host, detection and
// transport.
func TestCVECheckSeams(t *testing.T) {
	if _, ok := prodCVEHost().(*host.Real); !ok || prodCVETransport != nil || prodCVEDir != "" {
		t.Error("the CVE check's seams are not production's")
	}
}

// prodCVEHost, prodCVETransport and prodCVEDir are production's: set
// before init, above, replaces them.
var (
	prodCVEHost      = cveHost
	prodCVETransport = cveTransport
	prodCVEDir       = cveDir
)

// TestSavedCVEs: off, the main menu's status and the Auto Updates screen
// get no reader and nothing is read; on, both read result.json from the
// CVE cache on the check's host, each time they are asked, and never run
// the check.
func TestSavedCVEs(t *testing.T) {
	f := hostfake.New(host.Options{})
	f.AddDir("/var/lib/hardn", 0o700, 0, 0)
	hosts, detects := useCVEHost(t, f, debianFacts, refuseNet{})
	c := config.DefaultConfig()
	if savedCVEs(c) != nil {
		t.Fatal("checkCVEs off: a reader")
	}
	if hosts.Load() != 0 || len(f.Calls()) != 0 {
		t.Fatalf("checkCVEs off: %d hosts, calls %v", hosts.Load(), f.Calls())
	}
	c.CheckCVEs = true
	read := savedCVEs(c)
	if _, ok := read(context.Background()); ok {
		t.Fatal("a result with none saved")
	}
	want := cve.Result{Format: cve.Format, State: cve.NoData, Family: cve.FamilyDebian,
		Release: cve.Release{Distro: "debian", Name: "Debian", Version: "13"}, Checked: time.Date(2026, 12, 13, 11, 0, 0, 0, time.UTC)}
	if err := cve.Save(context.Background(), f, "", want); err != nil {
		t.Fatal(err)
	}
	got, ok := read(context.Background())
	if !ok || got.State != want.State || got.Release != want.Release {
		t.Errorf("read %+v, %t", got, ok)
	}
	if detects.Load() != 0 {
		t.Errorf("the check ran: %d detections", detects.Load())
	}
	for _, call := range f.Calls() {
		if call.Op == "run" {
			t.Errorf("a command: %v", call.Argv)
		}
	}
}
