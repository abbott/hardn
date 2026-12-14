// Package tools reads three security tools for System Details' Tools
// section: fail2ban, AIDE and auditd. hardn neither installs nor configures
// them; it only says what is there. For each it reads whether the tool is
// installed, by the package manager's word, and then what says whether the
// tool does its work: fail2ban's service and its jails, AIDE's database and
// its schedule, auditd's service and the rules loaded in the kernel.
//
// It returns facts, never words: the screen and pkg/output's documents map
// them. A fact not established is detect.Unknown with the reason in the
// tool's matching Err field. A fact not asked for is Unknown with no Err:
// nothing past Installed is read for a tool that is not installed, and the
// jails, AIDE's database and auditd's rules are read only where hardn runs
// as root, since only root can read them.
//
// It reads files and runs only commands that read: dpkg-query, rpm -q,
// systemctl is-active and is-enabled, rc-service status, fail2ban-client
// status and auditctl -l. Never auditctl -s, which blocked for minutes on
// Alpine. It sets no bound of its own: details.Read, its caller, bounds
// every command. What it returns of a command is the host's text (a jail's
// name): the caller makes it safe to show.
package tools

import (
	"context"
	"errors"
	"fmt"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/alpine"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/packages"
)

// Reading is what Read found.
type Reading struct {
	// Root is whether hardn runs as root, as the caller read it. Where it
	// is not Yes, the jails, AIDE's database and auditd's rules are not
	// read.
	Root     detect.Tri
	Fail2ban Fail2ban
	AIDE     AIDE
	Auditd   Auditd
}

// Fail2ban is what Read found of fail2ban.
type Fail2ban struct {
	Installed detect.Tri
	// Running is whether its service runs, read only where Installed is
	// Yes.
	Running detect.Tri
	// Err is why Installed is Unknown or, Installed being Yes, why Running
	// is.
	Err error
	// Jails are fail2ban's jails, in its order, as fail2ban-client status
	// names them. They are read only where Running and Root are Yes;
	// JailsRead says they were, and Jails is then not nil, empty for none.
	// JailsErr is why a read that was tried failed.
	Jails     []string
	JailsRead bool
	JailsErr  error
}

// AIDE is what Read found of AIDE.
type AIDE struct {
	Installed detect.Tri
	// Err is why Installed is Unknown.
	Err error
	// Database is whether AIDE's database is there: the file its
	// configuration names (DatabasePath) is a regular file. It is read only
	// where Installed and Root are Yes. DatabaseErr is why a read that was
	// tried did not say.
	Database     detect.Tri
	DatabasePath string
	DatabaseErr  error
	// Scheduled is whether something runs AIDE's check: a timer, a daily
	// cron job or a crontab line (schedule.go). It is read only where
	// Installed is Yes. ScheduledErr is why it is Unknown.
	Scheduled    detect.Tri
	ScheduledErr error
}

// Auditd is what Read found of auditd.
type Auditd struct {
	Installed detect.Tri
	// Running is whether its service runs, read only where Installed is
	// Yes.
	Running detect.Tri
	// Err is why Installed is Unknown or, Installed being Yes, why Running
	// is.
	Err error
	// Rules is how many rules the kernel has loaded, as auditctl -l lists
	// them. It is read only where Running and Root are Yes; RulesRead says
	// it was counted. RulesErr is why a count that was tried failed:
	// auditctl missing (the RHEL 10 family ships it apart, in
	// audit-rules), failing, or printing nothing.
	Rules     int
	RulesRead bool
	RulesErr  error
}

// tool is a tool's names: its package in each family, and its service
// under systemd and OpenRC ("" for none).
type tool struct {
	name          string
	apt, dnf, apk string
	unit, rc      string
}

var (
	fail2banTool = tool{name: "fail2ban", apt: "fail2ban", dnf: "fail2ban-server", apk: "fail2ban", unit: "fail2ban", rc: "fail2ban"}
	aideTool     = tool{name: "AIDE", apt: "aide", dnf: "aide", apk: "aide"}
	auditdTool   = tool{name: "auditd", apt: "auditd", dnf: "audit", apk: "audit", unit: "auditd", rc: "auditd"}
)

// family is the package family a distribution's packages are read in.
type family uint8

const (
	noFamily family = iota
	aptFamily
	dnfFamily
	apkFamily
)

// familyOf is d's family, as timesync reads packages: Proxmox VE's are
// dpkg's, as Debian's are; any other distribution has none.
func familyOf(d detect.Distro) family {
	switch {
	case d == detect.DistroDebian, d == detect.DistroUbuntu, d == detect.DistroProxmox:
		return aptFamily
	case d.EL():
		return dnfFamily
	case d == detect.DistroAlpine:
		return apkFamily
	}
	return noFamily
}

// Read reads the three tools, writing nothing. f is detect's facts for the
// host, root whether hardn runs as root (details.Users.Root).
func Read(ctx context.Context, sys host.System, f detect.Facts, root detect.Tri) Reading {
	r := Reading{Root: root}
	inst := installedReader(ctx, sys, f.Platform.Distro)
	asRoot := root == detect.Yes

	b := &r.Fail2ban
	if b.Installed, b.Err = inst(fail2banTool); b.Installed == detect.Yes {
		b.Running, b.Err = running(ctx, sys, f.Init, fail2banTool)
	}
	if b.Running == detect.Yes && asRoot {
		b.Jails, b.JailsErr = jails(ctx, sys)
		b.JailsRead = b.JailsErr == nil
	}

	a := &r.AIDE
	if a.Installed, a.Err = inst(aideTool); a.Installed == detect.Yes {
		fam := familyOf(f.Platform.Distro)
		if asRoot {
			a.DatabasePath, a.Database, a.DatabaseErr = database(ctx, sys, fam)
		}
		a.Scheduled, a.ScheduledErr = scheduled(ctx, sys, fam, f.Init, asRoot)
	}

	d := &r.Auditd
	if d.Installed, d.Err = inst(auditdTool); d.Installed == detect.Yes {
		d.Running, d.Err = running(ctx, sys, f.Init, auditdTool)
	}
	if d.Running == detect.Yes && asRoot {
		d.Rules, d.RulesErr = rules(ctx, sys)
		d.RulesRead = d.RulesErr == nil
	}
	return r
}

// installedReader returns what tells whether a tool's package is
// installed, by the helpers timesync uses: dpkg's word, rpm's, or apk's
// installed database, read once for the three. Unknown always carries an
// error.
func installedReader(ctx context.Context, sys host.System, d detect.Distro) func(tool) (detect.Tri, error) {
	wrap := func(t tool, tri detect.Tri, err error) (detect.Tri, error) {
		if tri != detect.Unknown {
			return tri, nil
		}
		if err == nil {
			err = detect.ErrNoSignal
		}
		return detect.Unknown, fmt.Errorf("tools: whether %s is installed: %w", t.name, err)
	}
	switch familyOf(d) {
	case aptFamily:
		return func(t tool) (detect.Tri, error) {
			tri, err := detect.DpkgInstalled(ctx, sys, t.apt)
			return wrap(t, tri, err)
		}
	case dnfFamily:
		return func(t tool) (detect.Tri, error) {
			tri, err := packages.Installed(ctx, sys, packages.Dnf, t.dnf)
			return wrap(t, tri, err)
		}
	case apkFamily:
		db, dbErr := alpine.ReadInstalled(ctx, sys)
		return func(t tool) (detect.Tri, error) {
			if dbErr != nil {
				return wrap(t, detect.Unknown, dbErr)
			}
			if _, ok := db[t.apk]; ok {
				return detect.Yes, nil
			}
			return detect.No, nil
		}
	}
	return func(t tool) (detect.Tri, error) {
		return wrap(t, detect.Unknown, fmt.Errorf("distribution %q: %w", d, detect.ErrNoSignal))
	}
}

// running is whether t's service runs, by the init system that booted the
// host, as timesync reads its service: systemctl is-active t.unit, or
// rc-service t.rc status (0 started, 3 stopped). Another init, or an answer
// that does not say, is Unknown with the error. Whether the tool is
// installed is never read from here: is-active answers "inactive" for a
// unit that does not exist.
func running(ctx context.Context, sys host.System, in detect.Init, t tool) (detect.Tri, error) {
	fail := func(err error) (detect.Tri, error) {
		return detect.Unknown, fmt.Errorf("tools: whether %s runs: %w", t.name, err)
	}
	if in.Running != detect.Yes {
		return fail(detect.ErrNoSignal)
	}
	switch in.Kind {
	case detect.Systemd:
		state, err := detect.SystemctlIsActive(ctx, sys, t.unit)
		if err != nil {
			return fail(err)
		}
		tri := detect.UnitState{Active: state}.IsActive()
		if tri == detect.Unknown {
			return fail(fmt.Errorf("systemctl is-active %s: %s: %w", t.unit, state, detect.ErrUnrecognised))
		}
		return tri, nil
	case detect.OpenRC:
		res, err := sys.Run(ctx, "rc-service", t.rc, "status")
		var exit *host.ExitError
		switch {
		case err == nil:
			return detect.Yes, nil
		case errors.As(err, &exit) && exit.ExitCode == 3:
			return detect.No, nil
		case errors.As(err, &exit):
			return fail(fmt.Errorf("rc-service %s status: exit %d: %w", t.rc, res.ExitCode, detect.ErrUnrecognised))
		}
		return fail(err)
	}
	return fail(detect.ErrNoSignal)
}
