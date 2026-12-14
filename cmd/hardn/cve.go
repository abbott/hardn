package main

// The CVE check (_internal/docs/engineering/engine/design-cve.md §4, D3 (a)):
// off unless hardn.yml's checkCVEs turns it on, and then at the main menu
// alone, never for a flag, Run All, hardn check, hardn status or
// --output json (the design's later unit L2). It runs once a start, in one
// goroutine beside the main menu, cancelled with it, exactly as the
// release check's request is (mainmenu.Options.CheckRelease), and saves
// what it found as result.json in hardn's CVE cache. The main menu (its
// warning) and the Auto Updates screen (the Security Fixes row, option and
// screen) read that file on each pass and draw (savedCVEs), and never run
// the check. As the release check, it runs for root
// alone: the main menu is behind the root check (main.go), so a user other
// than root, to whom /var/lib/hardn is closed, never runs it and nothing
// is logged for one.

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/cve"
	"github.com/abbott/hardn/pkg/cve/fetch"
	"github.com/abbott/hardn/pkg/engine/logview"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/output"
	"github.com/abbott/hardn/pkg/screens/cvefixes"
	"github.com/abbott/hardn/pkg/screens/mainmenu"
)

// Seams for the tests: the host the check reads and its cache is on, with
// no run log, as the release check's (releaseHost); detect's facts of it;
// the transport of its requests, nil for fetch.Transport; its clock; the
// cache directory, "" for fetch.DefaultDir. No test makes a network
// request.
var (
	cveHost      = func() host.System { return host.NewReal(host.Options{}) }
	cveDetect    = detect.Detect
	cveTransport http.RoundTripper // nil: fetch.Transport()
	cveNow       = time.Now
	cveDir       = ""
)

// withCVECheck returns m with the CVE check, where c's checkCVEs is on:
// run once beside the main menu, in the goroutine the main menu starts for
// the release check's request (mainmenu.Options.CheckRelease), beside that
// request where checkReleases is on too, and cancelled with the main menu.
// Otherwise m as it is: nothing is started, no file is read and no request
// is made. In a dry run it checks as ever: it changes nothing on the host
// but its cache.
func withCVECheck(m mainmenu.Options, c *config.Config, ver string) mainmenu.Options {
	if !c.CheckCVEs {
		return m
	}
	release := m.CheckRelease
	m.CheckRelease = func(ctx context.Context) {
		var wg sync.WaitGroup
		if release != nil {
			wg.Go(func() { release(ctx) })
		}
		checkCVEs(ctx, c.CheckCVEs, ver)
		wg.Wait()
	}
	return m
}

// checkCVEs runs the CVE check once (cve.Run) and saves its Result
// (cve.SaveRun: where it cannot be, a failed result of the run, or none,
// takes the last one's place). A run the main menu's end cancelled is not
// saved: the last whole one stays. A failed check, or a result not saved,
// is one line of hardn's log, where the log is open.
func checkCVEs(ctx context.Context, on bool, ver string) {
	if !on {
		return
	}
	sys := cveHost()
	facts, err := cveDetect(ctx, sys)
	if err != nil {
		return // ctx is done: detect fails for nothing else
	}
	f := &fetch.Fetcher{Version: ver, System: sys, Dir: cveDir, Transport: cveTransport, Now: cveNow}
	r := cve.Run(ctx, sys, facts, f, on)
	if ctx.Err() != nil || r.State == "" {
		return
	}
	if r.State == cve.Failed {
		hardnLog.Printf(output.LogWarning, "CVE check failed (%s): %s", r.Fail, r.Error)
	}
	// A result not saved leaves no older one in its place (cve.SaveRun).
	if err := cve.SaveRun(context.WithoutCancel(ctx), sys, cveDir, r); err != nil {
		hardnLog.Printf(output.LogWarning, "CVE check result not saved: %s", logview.Safe(err.Error()))
	}
}

// savedCVEs reads the CVE check's saved result from hardn's CVE cache on
// the check's host (cve.Load), where c's checkCVEs is on: the main menu's
// status (mainmenu.StatusOptions.Fixes) and the Auto Updates screen
// (updates.Options.Fixes) call it on each pass and draw, through
// pkg/screens/cvefixes. Nil where it is
// off: no file is read and nothing is drawn.
func savedCVEs(c *config.Config) cvefixes.Load {
	if c == nil || !c.CheckCVEs {
		return nil
	}
	return func(ctx context.Context) (cve.Result, bool) { return cve.Load(ctx, cveHost(), cveDir) }
}
