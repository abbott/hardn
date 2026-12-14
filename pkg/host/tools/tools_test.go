package tools_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/tools"
)

// Nothing here runs a real command or reads the machine's own files: every
// host is hostfake's. Each command's output is typed from the probes run on
// Debian 13 (deb13-test-105), Ubuntu 22.04 (ubu2204-test-123) and 26.04
// (ubu2604-test-107), Rocky Linux 9.8 (rocky9-test-113), AlmaLinux 10.2
// (alma10-test-112) and Alpine 3.24 (alpine324-test-116) on 2026-12-14, as
// root and as nobody. [S] marks a line made up where the probes did not
// show one; the reason is beside it.

// The paths, written out so that a wrong one in the code fails here.
const (
	aptConf       = "/etc/aide/aide.conf"
	dnfConf       = "/etc/aide.conf"
	aptDB         = "/var/lib/aide/aide.db"
	dnfDB         = "/var/lib/aide/aide.db.gz"
	defaultAide   = "/etc/default/aide"
	cronDailyAide = "/etc/cron.daily/aide"
	cronDailyNew  = "/etc/cron.daily/dailyaidecheck"
	etcCrontab    = "/etc/crontab"
	cronD         = "/etc/cron.d"
	spoolDebian   = "/var/spool/cron/crontabs/root"
	spoolRHEL     = "/var/spool/cron/root"
	alpineRoot    = "/etc/crontabs/root"
	apkDB         = "/lib/apk/db/installed"
)

// Real outputs.
const (
	jailsDebian = "Status\n|- Number of jail:\t1\n`- Jail list:\tsshd\n"                                                                                                    // deb13, ubu2604: fail2ban-client status | cat -A
	jailsAlpine = "Status\n|- Number of jail:\t2\n`- Jail list:\tsshd, sshd-ddos\n"                                                                                         // alpine324
	jailsNone   = "Status\n|- Number of jail:\t0\n`- Jail list:\t\n"                                                                                                        // [S] no host had none; fail2ban prints the label with an empty list
	f2bDown     = "2026-12-14 12:59:29,781 fail2ban                [604186]: ERROR   Failed to access socket path: /var/run/fail2ban/fail2ban.sock. Is fail2ban running?\n" // deb13, stopped
	f2bNotRoot  = "2026-12-14 12:59:29,212 fail2ban                [604172]: ERROR   Permission denied to socket: /var/run/fail2ban/fail2ban.sock, (you must be root)\n"    // deb13, nobody

	oneRule       = "-w /etc/hostname -p wa -k ht-probe\n" // deb13, rocky9, ubu2204, ubu2604
	auditDisabled = "The audit system is disabled\nThe audit system is disabled\n"

	// Debian 13's and Ubuntu 26.04's aide.conf, the lines grep found
	// (Ubuntu 22.04's are the same, at other line numbers).
	confDebian = "# AIDE conf\n" +
		"@@x_include_setenv UPAC_settingsd /etc/aide/aide.settings.d\n" +
		"@@x_include_setenv PATH /bin:/usr/bin\n" +
		"database_in=file:/var/lib/aide/aide.db\n" +
		"database_out=file:/var/lib/aide/aide.db.new\n" +
		"database_new=file:/var/lib/aide/aide.db.new\n" +
		"database_attrs = Checksums\n" +
		"@@x_include /etc/aide/aide.conf.d ^[a-zA-Z0-9_-]+$\n"
	// Rocky 9's and AlmaLinux 10's /etc/aide.conf, the lines grep found.
	confRocky = "@@define DBDIR /var/lib/aide\n" +
		"@@define LOGDIR /var/log/aide\n" +
		"database_in=file:@@{DBDIR}/aide.db.gz\n" +
		"database_out=file:@@{DBDIR}/aide.db.new.gz\n" +
		"database_attrs=H\n" +
		"database_add_metadata=yes\n" +
		"@@include /etc/aide.d ^[a-zA-Z0-9_-]+\\.conf$\n"

	// [S] Debian's daily job, as r3 read it in the Debian source (0.19.1):
	// it leaves the work to the timer where systemd runs the host. Ubuntu
	// 22.04's has no such test; its body was not captured.
	cronDebian = "#!/bin/sh\nif [ -d /run/systemd/system ]; then\n\texit 0\nfi\n/usr/share/aide/bin/dailyaidecheck --crondaily\n"
	cronUbuntu = "#!/bin/sh\n/usr/share/aide/bin/dailyaidecheck --crondaily\n"
)

// showFormat is dpkg-query's argument as detect passes it.
const showFormat = `--showformat=${Status}\t${Version}\n`

func dpkg(pkg string) string { return "dpkg-query --show " + showFormat + " " + pkg }

// Answers.
var (
	ok   = func(out string) hostfake.Response { return hostfake.Response{Stdout: out} }
	exit = func(code int, out, errOut string) hostfake.Response {
		return hostfake.Response{Stdout: out, Stderr: errOut, ExitCode: code}
	}
	notFound = hostfake.Response{Err: fmt.Errorf("host: not in path: %w", host.ErrNotFound)}
	dpkgNo   = func(pkg string) hostfake.Response {
		return exit(1, "", "dpkg-query: no packages found matching "+pkg+"\n")
	}
	dpkgYes    = func(v string) hostfake.Response { return ok("install ok installed\t" + v + "\n") }
	rpmNo      = func(pkg string) hostfake.Response { return exit(1, "package "+pkg+" is not installed\n", "") }
	active     = ok("active\n")
	inactive   = exit(3, "inactive\n", "")
	enabled    = ok("enabled\n")
	disabled   = exit(1, "disabled\n", "")
	notFoundV  = exit(4, "not-found\n", "")            // systemd 257
	missing252 = func(unit string) hostfake.Response { // systemd 252 (Rocky 9, Ubuntu 22.04's 249)
		return exit(1, "", "Failed to get unit file state for "+unit+": No such file or directory\n")
	}
	started = ok(" * status: started\n")
	stopped = exit(3, " * status: stopped\n", "")
)

// testHost is hostfake with each command's answer, by argv joined with a
// space, and the refusals another user, or a broken file, gets (hostfake
// acts as root).
type testHost struct {
	*hostfake.System
	cmd     map[string]hostfake.Response
	refused map[string]error
	// readRefused is a file whose stat goes through and whose read is
	// refused.
	readRefused string
}

func newHost() *testHost {
	h := &testHost{System: hostfake.New(host.Options{}), cmd: map[string]hostfake.Response{}, refused: map[string]error{}}
	h.Handler = func(argv []string, _ []byte) hostfake.Response {
		if r, ok := h.cmd[strings.Join(argv, " ")]; ok {
			return r
		}
		return hostfake.Response{Err: fmt.Errorf("%s: %w", argv[0], hostfake.ErrUnscripted)}
	}
	return h
}

func (h *testHost) file(p, data string) { h.AddFile(p, []byte(data), 0o644, 0, 0) }
func (h *testHost) exec(p, data string) { h.AddFile(p, []byte(data), 0o755, 0, 0) }
func (h *testHost) refuse(p string)     { h.refused[p] = fs.ErrPermission }

// rm takes a seeded file away; seeding that fails is a broken test.
func (h *testHost) rm(p string) {
	if err := h.Remove(context.Background(), p); err != nil {
		panic(err)
	}
}

func (h *testHost) err(op, name string) error {
	if err := h.refused[name]; err != nil {
		return &fs.PathError{Op: op, Path: name, Err: err}
	}
	return nil
}

func (h *testHost) ReadFile(ctx context.Context, name string) ([]byte, error) {
	if err := h.err("open", name); err != nil {
		return nil, err
	}
	if name == h.readRefused {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return h.System.ReadFile(ctx, name)
}

func (h *testHost) Stat(ctx context.Context, name string) (fs.FileInfo, error) {
	if err := h.err("stat", name); err != nil {
		return nil, err
	}
	return h.System.Stat(ctx, name)
}

func (h *testHost) ReadDir(ctx context.Context, name string) ([]fs.DirEntry, error) {
	if err := h.err("open", name); err != nil {
		return nil, err
	}
	return h.System.ReadDir(ctx, name)
}

func (h *testHost) runs() []string {
	var out []string
	for _, r := range h.Runs() {
		out = append(out, strings.Join(r, " "))
	}
	return out
}

func facts(d detect.Distro) detect.Facts {
	f := detect.Facts{Platform: detect.Platform{Distro: d}, Init: detect.Init{Kind: detect.Systemd, Running: detect.Yes}}
	if d == detect.DistroAlpine {
		f.Init.Kind = detect.OpenRC
	}
	return f
}

// The reasons, as norm reduces an error to the one that says why.
var (
	errExit       = errors.New("exit status")
	errUnscripted = errors.New("unscripted")
	errOther      = errors.New("other")
)

// norm is r with each error reduced to its reason, so that a want can be
// written out whole.
func norm(r tools.Reading) tools.Reading {
	why := func(err error) error {
		var exit *host.ExitError
		switch {
		case err == nil:
			return nil
		case errors.Is(err, fs.ErrPermission):
			return fs.ErrPermission
		case errors.Is(err, host.ErrNotFound):
			return host.ErrNotFound
		case errors.Is(err, context.Canceled):
			return context.Canceled
		case errors.Is(err, hostfake.ErrUnscripted):
			return errUnscripted
		case errors.Is(err, detect.ErrNoSignal):
			return detect.ErrNoSignal
		case errors.Is(err, detect.ErrUnrecognised):
			return detect.ErrUnrecognised
		case errors.As(err, &exit):
			return errExit
		}
		return errOther
	}
	r.Fail2ban.Err, r.Fail2ban.JailsErr = why(r.Fail2ban.Err), why(r.Fail2ban.JailsErr)
	r.AIDE.Err, r.AIDE.DatabaseErr, r.AIDE.ScheduledErr = why(r.AIDE.Err), why(r.AIDE.DatabaseErr), why(r.AIDE.ScheduledErr)
	r.Auditd.Err, r.Auditd.RulesErr = why(r.Auditd.Err), why(r.Auditd.RulesErr)
	return r
}

// The readings a want is built from.
var (
	f2bNo    = tools.Fail2ban{Installed: detect.No}
	aideNo   = tools.AIDE{Installed: detect.No}
	auditNo  = tools.Auditd{Installed: detect.No}
	f2bJails = func(jails ...string) tools.Fail2ban {
		return tools.Fail2ban{Installed: detect.Yes, Running: detect.Yes, Jails: append([]string{}, jails...), JailsRead: true}
	}
	auditRules = func(n int) tools.Auditd {
		return tools.Auditd{Installed: detect.Yes, Running: detect.Yes, Rules: n, RulesRead: true}
	}
)

func reading(root detect.Tri, f tools.Fail2ban, a tools.AIDE, d tools.Auditd) tools.Reading {
	return tools.Reading{Root: root, Fail2ban: f, AIDE: a, Auditd: d}
}

// read runs Read and checks what every read must keep to: nothing written,
// and no command but the read-only ones, auditctl -s never.
func read(t *testing.T, h *testHost, f detect.Facts, root detect.Tri) tools.Reading {
	t.Helper()
	h.ResetCalls()
	r := tools.Read(context.Background(), h, f, root)
	for _, c := range h.Calls() {
		switch c.Op {
		case "read", "stat", "readdir":
		case "run":
			argv := strings.Join(c.Argv, " ")
			if !slices.ContainsFunc([]string{"dpkg-query --show ", "rpm -q ", "systemctl is-active ", "systemctl is-enabled ", "rc-service ", "fail2ban-client status", "auditctl -l"},
				func(p string) bool { return strings.HasPrefix(argv, p) }) {
				t.Errorf("ran %s", argv)
			}
		default:
			t.Errorf("did %s", c)
		}
	}
	return r
}

// debianHost is Debian 13 with the three installed, as the probe left it:
// fail2ban running with sshd's jail, AIDE's timer enabled and its database
// initialised, auditd running with no rules.
func debianHost() *testHost {
	h := newHost()
	h.cmd[dpkg("fail2ban")] = dpkgYes("1.1.0-8")
	h.cmd[dpkg("aide")] = dpkgYes("0.19.1-2+deb13u6")
	h.cmd[dpkg("auditd")] = dpkgYes("1:4.0.2-2+deb13u1")
	h.cmd["systemctl is-active fail2ban"] = active
	h.cmd["fail2ban-client status"] = ok(jailsDebian)
	h.cmd["systemctl is-enabled dailyaidecheck.timer"] = enabled
	h.cmd["systemctl is-enabled aide-check.timer"] = notFoundV
	h.cmd["systemctl is-enabled aidecheck.timer"] = notFoundV
	h.cmd["systemctl is-active auditd"] = active
	h.cmd["auditctl -l"] = ok("No rules\n")
	h.file(aptConf, confDebian)
	h.file(aptDB, "AIDE database") // [S] the probe never ran aideinit
	h.exec(cronDailyNew, cronDebian)
	return h
}

// rockyHost is Rocky Linux 9 as the probe left it: fail2ban not installed
// (EPEL not enabled), AIDE installed with no database and its timer
// disabled, auditd running with no rules.
func rockyHost() *testHost {
	h := newHost()
	h.cmd["rpm -q fail2ban-server"] = rpmNo("fail2ban-server")
	h.cmd["rpm -q aide"] = ok("aide-0.19.2-7.el9.x86_64\n")
	h.cmd["rpm -q audit"] = ok("audit-3.1.5-8.el9.x86_64\n")
	h.cmd["systemctl is-enabled dailyaidecheck.timer"] = missing252("dailyaidecheck.timer")
	h.cmd["systemctl is-enabled aide-check.timer"] = disabled
	h.cmd["systemctl is-enabled aidecheck.timer"] = missing252("aidecheck.timer")
	h.cmd["systemctl is-active auditd"] = active
	h.cmd["auditctl -l"] = ok("No rules\n")
	h.file(dnfConf, confRocky)
	h.AddDir("/var/lib/aide", 0o700, 0, 0)
	return h
}

// alpineHost is Alpine 3.24 as the probe left it: fail2ban started with
// Alpine's two jails, AIDE not in its repositories, auditd stopped.
func alpineHost() *testHost {
	h := newHost()
	h.file(apkDB, "P:busybox\nV:1.37.0-r31\n\nP:fail2ban\nV:1.1.0-r3\n\nP:audit\nV:4.1.2-r6\n\n")
	h.cmd["rc-service fail2ban status"] = started
	h.cmd["fail2ban-client status"] = ok(jailsAlpine)
	h.cmd["rc-service auditd status"] = stopped
	h.cmd["auditctl -l"] = exit(0, "", auditDisabled)
	return h
}

// TestRead: each family the probes ran on, as root and as another user, and
// what each tool's facts read, command by command.
func TestRead(t *testing.T) {
	aideDebian := tools.AIDE{Installed: detect.Yes, Database: detect.Yes, DatabasePath: aptDB, Scheduled: detect.Yes}
	for _, tc := range []struct {
		name  string
		host  func() *testHost
		facts detect.Facts
		root  detect.Tri
		want  tools.Reading
		runs  []string // nil: not checked
	}{
		{"Debian 13, root", debianHost, facts(detect.DistroDebian), detect.Yes,
			reading(detect.Yes, f2bJails("sshd"), aideDebian, auditRules(0)),
			[]string{dpkg("fail2ban"), "systemctl is-active fail2ban", "fail2ban-client status",
				dpkg("aide"), "systemctl is-enabled dailyaidecheck.timer",
				dpkg("auditd"), "systemctl is-active auditd", "auditctl -l"}},
		{"Debian 13, one rule", func() *testHost {
			h := debianHost()
			h.cmd["auditctl -l"] = ok(oneRule)
			return h
		}, facts(detect.DistroDebian), detect.Yes, reading(detect.Yes, f2bJails("sshd"), aideDebian, auditRules(1)), nil},
		{"twelve rules", func() *testHost {
			h := debianHost()
			h.cmd["auditctl -l"] = ok(strings.Repeat(oneRule, 12) + "\n")
			return h
		}, facts(detect.DistroDebian), detect.Yes, reading(detect.Yes, f2bJails("sshd"), aideDebian, auditRules(12)), nil},
		{"Debian 13, as nobody", debianHost, facts(detect.DistroDebian), detect.No,
			reading(detect.No, tools.Fail2ban{Installed: detect.Yes, Running: detect.Yes},
				tools.AIDE{Installed: detect.Yes, Scheduled: detect.Yes}, tools.Auditd{Installed: detect.Yes, Running: detect.Yes}),
			[]string{dpkg("fail2ban"), "systemctl is-active fail2ban", dpkg("aide"), "systemctl is-enabled dailyaidecheck.timer", dpkg("auditd"), "systemctl is-active auditd"}},
		{"whether root not known: as another user", debianHost, facts(detect.DistroDebian), detect.Unknown,
			reading(detect.Unknown, tools.Fail2ban{Installed: detect.Yes, Running: detect.Yes},
				tools.AIDE{Installed: detect.Yes, Scheduled: detect.Yes}, tools.Auditd{Installed: detect.Yes, Running: detect.Yes}), nil},
		{"none installed", func() *testHost {
			h := newHost()
			for _, p := range []string{"fail2ban", "aide", "auditd"} {
				h.cmd[dpkg(p)] = dpkgNo(p)
			}
			return h
		}, facts(detect.DistroDebian), detect.Yes, reading(detect.Yes, f2bNo, aideNo, auditNo),
			[]string{dpkg("fail2ban"), dpkg("aide"), dpkg("auditd")}},
		{"Proxmox VE reads dpkg", debianHost, facts(detect.DistroProxmox), detect.Yes,
			reading(detect.Yes, f2bJails("sshd"), aideDebian, auditRules(0)), nil},
		{"Ubuntu 22.04: fail2ban stopped, AIDE's daily cron job", func() *testHost {
			h := newHost()
			h.cmd[dpkg("fail2ban")] = dpkgYes("0.11.2-6")
			h.cmd[dpkg("aide")] = dpkgYes("0.17.4-1")
			h.cmd[dpkg("auditd")] = dpkgYes("1:3.0.7-1")
			h.cmd["systemctl is-active fail2ban"] = inactive
			h.cmd["fail2ban-client status"] = exit(255, "", f2bDown)
			for _, u := range []string{"dailyaidecheck.timer", "aide-check.timer", "aidecheck.timer"} {
				h.cmd["systemctl is-enabled "+u] = missing252(u)
			}
			h.cmd["systemctl is-active auditd"] = active
			h.cmd["auditctl -l"] = ok("No rules\n")
			h.file(aptConf, confDebian)
			h.AddDir("/var/lib/aide", 0o755, 0, 0)
			h.exec(cronDailyAide, cronUbuntu)
			h.file(defaultAide, "# These settings are mainly for the wrapper scripts around aide,\n#CRON_DAILY_RUN=yes\nCOMMAND=update\n")
			return h
		}, facts(detect.DistroUbuntu), detect.Yes,
			reading(detect.Yes, tools.Fail2ban{Installed: detect.Yes, Running: detect.No},
				tools.AIDE{Installed: detect.Yes, Database: detect.No, DatabasePath: aptDB, Scheduled: detect.Yes}, auditRules(0)),
			[]string{dpkg("fail2ban"), "systemctl is-active fail2ban", dpkg("aide"),
				"systemctl is-enabled dailyaidecheck.timer", "systemctl is-enabled aide-check.timer", "systemctl is-enabled aidecheck.timer",
				dpkg("auditd"), "systemctl is-active auditd", "auditctl -l"}},
		{"Rocky Linux 9", rockyHost, facts(detect.DistroRocky), detect.Yes,
			reading(detect.Yes, f2bNo, tools.AIDE{Installed: detect.Yes, Database: detect.No, DatabasePath: dnfDB, Scheduled: detect.No}, auditRules(0)),
			[]string{"rpm -q fail2ban-server", "rpm -q aide",
				"systemctl is-enabled dailyaidecheck.timer", "systemctl is-enabled aide-check.timer", "systemctl is-enabled aidecheck.timer",
				"rpm -q audit", "systemctl is-active auditd", "auditctl -l"}},
		{"AlmaLinux 10: no auditctl without audit-rules", func() *testHost {
			h := rockyHost()
			h.cmd["rpm -q aide"] = ok("aide-0.19.2-7.el10.x86_64\n")
			h.cmd["rpm -q audit"] = ok("audit-4.0.3-5.el10.x86_64\n")
			h.cmd["systemctl is-enabled dailyaidecheck.timer"] = notFoundV
			h.cmd["systemctl is-enabled aidecheck.timer"] = notFoundV
			h.cmd["auditctl -l"] = notFound
			return h
		}, facts(detect.DistroAlma), detect.Yes,
			reading(detect.Yes, f2bNo, tools.AIDE{Installed: detect.Yes, Database: detect.No, DatabasePath: dnfDB, Scheduled: detect.No},
				tools.Auditd{Installed: detect.Yes, Running: detect.Yes, RulesErr: host.ErrNotFound}), nil},
		{"Alpine 3.24, root", alpineHost, facts(detect.DistroAlpine), detect.Yes,
			reading(detect.Yes, f2bJails("sshd", "sshd-ddos"), aideNo, tools.Auditd{Installed: detect.Yes, Running: detect.No}),
			[]string{"rc-service fail2ban status", "fail2ban-client status", "rc-service auditd status"}},
		{"Alpine 3.24, as nobody", alpineHost, facts(detect.DistroAlpine), detect.No,
			reading(detect.No, tools.Fail2ban{Installed: detect.Yes, Running: detect.Yes}, aideNo, tools.Auditd{Installed: detect.Yes, Running: detect.No}),
			[]string{"rc-service fail2ban status", "rc-service auditd status"}},
		{"Alpine, the audit system disabled", func() *testHost {
			h := alpineHost()
			h.cmd["rc-service auditd status"] = started
			return h
		}, facts(detect.DistroAlpine), detect.Yes,
			reading(detect.Yes, f2bJails("sshd", "sshd-ddos"), aideNo, tools.Auditd{Installed: detect.Yes, Running: detect.Yes, RulesErr: detect.ErrUnrecognised}), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := tc.host()
			r := read(t, h, tc.facts, tc.root)
			if got := norm(r); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got  %+v\nwant %+v", got, tc.want)
			}
			if tc.runs != nil && !slices.Equal(h.runs(), tc.runs) {
				t.Errorf("ran %q\nwant %q", h.runs(), tc.runs)
			}
		})
	}
}

// TestNotEstablished: each fact that cannot be established is Unknown with
// the reason, and nothing past it is asked.
func TestNotEstablished(t *testing.T) {
	unknownF2b := func(err error) tools.Fail2ban { return tools.Fail2ban{Err: err} }
	for _, tc := range []struct {
		name  string
		host  func() *testHost
		facts func() detect.Facts
		want  tools.Reading
	}{
		{"another distribution", newHost, func() detect.Facts { return facts(detect.DistroOther) },
			reading(detect.Yes, unknownF2b(detect.ErrNoSignal), tools.AIDE{Err: detect.ErrNoSignal}, tools.Auditd{Err: detect.ErrNoSignal})},
		{"distribution not established", newHost, func() detect.Facts { return facts(detect.DistroUnknown) },
			reading(detect.Yes, unknownF2b(detect.ErrNoSignal), tools.AIDE{Err: detect.ErrNoSignal}, tools.Auditd{Err: detect.ErrNoSignal})},
		{"dpkg-query fails", func() *testHost {
			h := debianHost()
			h.cmd[dpkg("fail2ban")] = exit(2, "", "dpkg-query: error: failed to open package info file\n")
			return h
		}, func() detect.Facts { return facts(detect.DistroDebian) },
			reading(detect.Yes, unknownF2b(errExit), tools.AIDE{Installed: detect.Yes, Database: detect.Yes, DatabasePath: aptDB, Scheduled: detect.Yes}, auditRules(0))},
		{"dpkg half-installed", func() *testHost {
			h := debianHost()
			h.cmd[dpkg("auditd")] = ok("install ok half-installed\t1:4.0.2-2+deb13u1\n")
			return h
		}, func() detect.Facts { return facts(detect.DistroDebian) },
			reading(detect.Yes, f2bJails("sshd"), tools.AIDE{Installed: detect.Yes, Database: detect.Yes, DatabasePath: aptDB, Scheduled: detect.Yes}, tools.Auditd{Err: detect.ErrUnrecognised})},
		{"rpm missing", func() *testHost {
			h := newHost()
			for _, p := range []string{"fail2ban-server", "aide", "audit"} {
				h.cmd["rpm -q "+p] = notFound
			}
			return h
		}, func() detect.Facts { return facts(detect.DistroRocky) },
			reading(detect.Yes, unknownF2b(host.ErrNotFound), tools.AIDE{Err: host.ErrNotFound}, tools.Auditd{Err: host.ErrNotFound})},
		{"rpm says something else", func() *testHost {
			h := rockyHost()
			h.cmd["rpm -q fail2ban-server"] = exit(1, "error: rpmdb open failed\n", "")
			return h
		}, func() detect.Facts { return facts(detect.DistroRocky) },
			reading(detect.Yes, unknownF2b(detect.ErrUnrecognised), tools.AIDE{Installed: detect.Yes, Database: detect.No, DatabasePath: dnfDB, Scheduled: detect.No}, auditRules(0))},
		{"apk's database not read", func() *testHost {
			h := alpineHost()
			h.refuse(apkDB)
			return h
		}, func() detect.Facts { return facts(detect.DistroAlpine) },
			reading(detect.Yes, unknownF2b(fs.ErrPermission), tools.AIDE{Err: fs.ErrPermission}, tools.Auditd{Err: fs.ErrPermission})},
		{"init not established", debianHost, func() detect.Facts {
			f := facts(detect.DistroDebian)
			f.Init = detect.Init{Err: detect.ErrConflict}
			return f
		}, reading(detect.Yes, tools.Fail2ban{Installed: detect.Yes, Err: detect.ErrNoSignal},
			tools.AIDE{Installed: detect.Yes, Database: detect.Yes, DatabasePath: aptDB, ScheduledErr: detect.ErrNoSignal},
			tools.Auditd{Installed: detect.Yes, Err: detect.ErrNoSignal})},
		{"OpenRC installed, not running the host", alpineHost, func() detect.Facts {
			f := facts(detect.DistroAlpine)
			f.Init.Running = detect.No
			return f
		}, reading(detect.Yes, tools.Fail2ban{Installed: detect.Yes, Err: detect.ErrNoSignal}, aideNo, tools.Auditd{Installed: detect.Yes, Err: detect.ErrNoSignal})},
		{"systemd activating", func() *testHost {
			h := debianHost()
			h.cmd["systemctl is-active fail2ban"] = exit(3, "activating\n", "")
			return h
		}, func() detect.Facts { return facts(detect.DistroDebian) },
			reading(detect.Yes, tools.Fail2ban{Installed: detect.Yes, Err: detect.ErrUnrecognised}, tools.AIDE{Installed: detect.Yes, Database: detect.Yes, DatabasePath: aptDB, Scheduled: detect.Yes}, auditRules(0))},
		{"systemctl fails", func() *testHost {
			h := debianHost()
			h.cmd["systemctl is-active auditd"] = notFound
			return h
		}, func() detect.Facts { return facts(detect.DistroDebian) },
			reading(detect.Yes, f2bJails("sshd"), tools.AIDE{Installed: detect.Yes, Database: detect.Yes, DatabasePath: aptDB, Scheduled: detect.Yes}, tools.Auditd{Installed: detect.Yes, Err: host.ErrNotFound})},
		{"rc-service crashed", func() *testHost {
			h := alpineHost()
			h.cmd["rc-service fail2ban status"] = exit(32, " * status: crashed\n", "")
			h.cmd["rc-service auditd status"] = notFound
			return h
		}, func() detect.Facts { return facts(detect.DistroAlpine) },
			reading(detect.Yes, tools.Fail2ban{Installed: detect.Yes, Err: detect.ErrUnrecognised}, aideNo, tools.Auditd{Installed: detect.Yes, Err: host.ErrNotFound})},
		{"the jails, fail2ban-client failing", func() *testHost {
			h := debianHost()
			h.cmd["fail2ban-client status"] = exit(255, "", f2bNotRoot)
			return h
		}, func() detect.Facts { return facts(detect.DistroDebian) },
			reading(detect.Yes, tools.Fail2ban{Installed: detect.Yes, Running: detect.Yes, JailsErr: errExit}, tools.AIDE{Installed: detect.Yes, Database: detect.Yes, DatabasePath: aptDB, Scheduled: detect.Yes}, auditRules(0))},
		{"the jails, fail2ban-client missing", func() *testHost {
			h := debianHost()
			h.cmd["fail2ban-client status"] = notFound
			return h
		}, func() detect.Facts { return facts(detect.DistroDebian) },
			reading(detect.Yes, tools.Fail2ban{Installed: detect.Yes, Running: detect.Yes, JailsErr: host.ErrNotFound}, tools.AIDE{Installed: detect.Yes, Database: detect.Yes, DatabasePath: aptDB, Scheduled: detect.Yes}, auditRules(0))},
		{"the jails, no list", func() *testHost {
			h := debianHost()
			h.cmd["fail2ban-client status"] = ok("Server replied: pong\n")
			return h
		}, func() detect.Facts { return facts(detect.DistroDebian) },
			reading(detect.Yes, tools.Fail2ban{Installed: detect.Yes, Running: detect.Yes, JailsErr: detect.ErrUnrecognised}, tools.AIDE{Installed: detect.Yes, Database: detect.Yes, DatabasePath: aptDB, Scheduled: detect.Yes}, auditRules(0))},
		{"the jails, an empty name", func() *testHost {
			h := debianHost()
			h.cmd["fail2ban-client status"] = ok("Status\n`- Jail list:\tsshd, , recidive\n")
			return h
		}, func() detect.Facts { return facts(detect.DistroDebian) },
			reading(detect.Yes, tools.Fail2ban{Installed: detect.Yes, Running: detect.Yes, JailsErr: detect.ErrUnrecognised}, tools.AIDE{Installed: detect.Yes, Database: detect.Yes, DatabasePath: aptDB, Scheduled: detect.Yes}, auditRules(0))},
		{"no jails", func() *testHost {
			h := debianHost()
			h.cmd["fail2ban-client status"] = ok(jailsNone)
			return h
		}, func() detect.Facts { return facts(detect.DistroDebian) },
			reading(detect.Yes, f2bJails(), tools.AIDE{Installed: detect.Yes, Database: detect.Yes, DatabasePath: aptDB, Scheduled: detect.Yes}, auditRules(0))},
		{"auditctl failing", func() *testHost {
			h := debianHost()
			h.cmd["auditctl -l"] = exit(4, "", "You must be root to run this program.\n")
			return h
		}, func() detect.Facts { return facts(detect.DistroDebian) },
			reading(detect.Yes, f2bJails("sshd"), tools.AIDE{Installed: detect.Yes, Database: detect.Yes, DatabasePath: aptDB, Scheduled: detect.Yes}, tools.Auditd{Installed: detect.Yes, Running: detect.Yes, RulesErr: errExit})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := read(t, tc.host(), tc.facts(), detect.Yes)
			if got := norm(r); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got  %+v\nwant %+v", got, tc.want)
			}
		})
	}
	t.Run("no jails is empty, not nil", func(t *testing.T) {
		h := debianHost()
		h.cmd["fail2ban-client status"] = ok(jailsNone)
		if r := read(t, h, facts(detect.DistroDebian), detect.Yes); r.Fail2ban.Jails == nil {
			t.Error("Jails = nil")
		}
	})
	t.Run("done ctx", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		for _, d := range []detect.Distro{detect.DistroDebian, detect.DistroRocky, detect.DistroAlpine} {
			r := norm(tools.Read(ctx, alpineHost(), facts(d), detect.Yes))
			if r.Fail2ban.Err != context.Canceled || r.AIDE.Err != context.Canceled || r.Auditd.Err != context.Canceled {
				t.Errorf("%s: %+v", d, r)
			}
		}
	})
}

// TestDatabase: AIDE's database, as its configuration names it.
func TestDatabase(t *testing.T) {
	db := func(p string, tri detect.Tri, err error) tools.AIDE {
		return tools.AIDE{Installed: detect.Yes, DatabasePath: p, Database: tri, DatabaseErr: err, Scheduled: detect.Yes}
	}
	for _, tc := range []struct {
		name   string
		distro detect.Distro
		setup  func(h *testHost)
		want   tools.AIDE
	}{
		{"Debian's", detect.DistroDebian, func(h *testHost) {}, db(aptDB, detect.Yes, nil)},
		{"Rocky's, through @@define", detect.DistroRocky, func(h *testHost) { h.file(dnfDB, "db") }, db(dnfDB, detect.Yes, nil)},
		{"not initialised", detect.DistroRocky, func(h *testHost) {}, db(dnfDB, detect.No, nil)},
		{"no configuration: the default", detect.DistroDebian, func(h *testHost) { h.rm(aptConf) }, db(aptDB, detect.Yes, nil)},
		{"no line: the default", detect.DistroRocky, func(h *testHost) {
			h.file(dnfConf, "@@define DBDIR /srv\ndatabase_out=file:@@{DBDIR}/aide.db.new.gz\n")
			h.file(dnfDB, "db")
		}, db(dnfDB, detect.Yes, nil)},
		{"database_in, spaced", detect.DistroDebian, func(h *testHost) {
			h.file(aptConf, "  database_in = file:/srv/aide/aide.db  \n")
			h.file("/srv/aide/aide.db", "db")
		}, db("/srv/aide/aide.db", detect.Yes, nil)},
		{"database, before 0.17", detect.DistroRocky, func(h *testHost) {
			h.file(dnfConf, "@@define DBDIR /var/lib/aide\ndatabase=file:@@{DBDIR}/aide.db.gz\ndatabase=file:/srv/second.db\n")
		}, db(dnfDB, detect.No, nil)},
		{"database_in over database", detect.DistroDebian, func(h *testHost) {
			h.file(aptConf, "database=file:/srv/old.db\ndatabase_in=file:/var/lib/aide/aide.db\ndatabase_in=file:/srv/second.db\n")
		}, db(aptDB, detect.Yes, nil)},
		{"a define after the line is not used", detect.DistroRocky, func(h *testHost) {
			h.file(dnfConf, "database_in=file:@@{DBDIR}/aide.db.gz\n@@define DBDIR /var/lib/aide\n")
		}, db("", detect.Unknown, detect.ErrUnrecognised)},
		{"undefined", detect.DistroRocky, func(h *testHost) {
			h.file(dnfConf, "@@define DBDIR /var/lib/aide\n@@undef DBDIR\ndatabase_in=file:@@{DBDIR}/aide.db.gz\n")
		}, db("", detect.Unknown, detect.ErrUnrecognised)},
		{"a define of an undefined name", detect.DistroRocky, func(h *testHost) {
			h.file(dnfConf, "@@define DBDIR @@{TOP}/aide\ndatabase_in=file:@@{DBDIR}/aide.db.gz\n")
		}, db("", detect.Unknown, detect.ErrUnrecognised)},
		{"rules and a bare @@define skipped", detect.DistroRocky, func(h *testHost) {
			h.file(dnfConf, "@@define\n/boot   CONTENT_EX\n!/var/log/aide\ndatabase_in=file:/var/lib/aide/aide.db.gz\n")
			h.file(dnfDB, "db")
		}, db(dnfDB, detect.Yes, nil)},
		{"a define in a define", detect.DistroRocky, func(h *testHost) {
			h.file(dnfConf, "@@define TOP /var/lib\n@@define DBDIR @@{TOP}/aide\ndatabase_in=file:@@{DBDIR}/aide.db.gz\n")
			h.file(dnfDB, "db")
		}, db(dnfDB, detect.Yes, nil)},
		{"not closed", detect.DistroRocky, func(h *testHost) { h.file(dnfConf, "database_in=file:@@{DBDIR/aide.db.gz\n") },
			db("", detect.Unknown, detect.ErrUnrecognised)},
		{"inside @@ifdef", detect.DistroRocky, func(h *testHost) {
			h.file(dnfConf, "@@ifdef TEST\ndatabase_in=file:/srv/test.db\n@@endif\n")
		}, db("", detect.Unknown, detect.ErrUnrecognised)},
		{"stdin", detect.DistroDebian, func(h *testHost) { h.file(aptConf, "database_in=stdin\n") }, db("", detect.Unknown, detect.ErrUnrecognised)},
		{"a host in the URL", detect.DistroDebian, func(h *testHost) { h.file(aptConf, "database_in=file://backup/aide.db\n") }, db("", detect.Unknown, detect.ErrUnrecognised)},
		{"a relative path", detect.DistroDebian, func(h *testHost) { h.file(aptConf, "database_in=file:aide.db\n") }, db("", detect.Unknown, detect.ErrUnrecognised)},
		{"a directory", detect.DistroDebian, func(h *testHost) {
			h.rm(aptDB)
			h.AddDir(aptDB, 0o700, 0, 0)
		}, db(aptDB, detect.Unknown, detect.ErrUnrecognised)},
		{"configuration refused", detect.DistroDebian, func(h *testHost) { h.refuse(aptConf) }, db("", detect.Unknown, fs.ErrPermission)},
		{"database refused", detect.DistroDebian, func(h *testHost) { h.refuse(aptDB) }, db(aptDB, detect.Unknown, fs.ErrPermission)},
		{"Alpine: no configuration known", detect.DistroAlpine, func(h *testHost) {}, db("", detect.Unknown, detect.ErrNoSignal)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := debianHost()
			switch tc.distro {
			case detect.DistroRocky:
				h = rockyHost()
				h.cmd["systemctl is-enabled aide-check.timer"] = enabled
			case detect.DistroAlpine:
				h = alpineHost()
				h.file(apkDB, "P:aide\nV:0.19.5-r0\n\n")
				h.exec("/etc/periodic/daily/aide", "#!/bin/sh\n/usr/bin/aide --check\n")
			}
			tc.setup(h)
			r := norm(read(t, h, facts(tc.distro), detect.Yes))
			if !reflect.DeepEqual(r.AIDE, tc.want) {
				t.Errorf("got  %+v\nwant %+v", r.AIDE, tc.want)
			}
		})
	}
}

// TestScheduled: each source of AIDE's schedule, in its order, and what a
// source not read leaves.
func TestScheduled(t *testing.T) {
	// base is a host whose AIDE nothing schedules: Debian 13 with its timer
	// disabled and its daily job leaving the work to it.
	base := func() *testHost {
		h := debianHost()
		h.cmd["systemctl is-enabled dailyaidecheck.timer"] = disabled
		return h
	}
	for _, tc := range []struct {
		name  string
		setup func(h *testHost)
		facts func(f *detect.Facts)
		root  detect.Tri
		want  detect.Tri
		why   error
		asked []string // the timers asked, in order; nil: not checked
	}{
		{"Debian's timer", func(h *testHost) { h.cmd["systemctl is-enabled dailyaidecheck.timer"] = enabled }, nil, detect.Yes, detect.Yes, nil,
			[]string{"dailyaidecheck.timer"}},
		{"nothing", func(h *testHost) {}, nil, detect.Yes, detect.No, nil,
			[]string{"dailyaidecheck.timer", "aide-check.timer", "aidecheck.timer"}},
		{"Debian's timer, CRON_DAILY_RUN=no", func(h *testHost) {
			h.cmd["systemctl is-enabled dailyaidecheck.timer"] = enabled
			h.file(defaultAide, "CRON_DAILY_RUN=yes\nCRON_DAILY_RUN=no\n")
		}, nil, detect.Yes, detect.No, nil, []string{"dailyaidecheck.timer", "aide-check.timer", "aidecheck.timer"}},
		{"Debian's timer, CRON_DAILY_RUN=\"yes\"", func(h *testHost) {
			h.cmd["systemctl is-enabled dailyaidecheck.timer"] = enabled
			h.file(defaultAide, "CRON_DAILY_RUN=\"yes\"\n")
		}, nil, detect.Yes, detect.Yes, nil, nil},
		{"Debian's timer, CRON_DAILY_RUN commented", func(h *testHost) {
			h.cmd["systemctl is-enabled dailyaidecheck.timer"] = enabled
			h.file(defaultAide, "#CRON_DAILY_RUN=no\n")
		}, nil, detect.Yes, detect.Yes, nil, nil},
		// /etc/default/aide is sourced as shell by Debian's check, which
		// then takes an empty CRON_DAILY_RUN as yes (${CRON_DAILY_RUN:-yes},
		// dailyaidecheck in aide 0.19.1-2+deb13u6).
		{"Debian's timer, CRON_DAILY_RUN=yes and a comment", func(h *testHost) {
			h.cmd["systemctl is-enabled dailyaidecheck.timer"] = enabled
			h.file(defaultAide, "CRON_DAILY_RUN=yes # keep on\n")
		}, nil, detect.Yes, detect.Yes, nil, nil},
		{"Debian's timer, CRON_DAILY_RUN=\"yes\"; and a comment", func(h *testHost) {
			h.cmd["systemctl is-enabled dailyaidecheck.timer"] = enabled
			h.file(defaultAide, "CRON_DAILY_RUN=\"yes\";\t# keep on\n")
		}, nil, detect.Yes, detect.Yes, nil, nil},
		{"Debian's timer, export CRON_DAILY_RUN=no", func(h *testHost) {
			h.cmd["systemctl is-enabled dailyaidecheck.timer"] = enabled
			h.file(defaultAide, "CRON_DAILY_RUN=yes\nexport CRON_DAILY_RUN=no\n")
		}, nil, detect.Yes, detect.No, nil, nil},
		{"Debian's timer, CRON_DAILY_RUN empty", func(h *testHost) {
			h.cmd["systemctl is-enabled dailyaidecheck.timer"] = enabled
			h.file(defaultAide, "CRON_DAILY_RUN=\n")
		}, nil, detect.Yes, detect.Yes, nil, nil},
		{"Debian's timer, CRON_DAILY_RUN from a variable", func(h *testHost) {
			h.cmd["systemctl is-enabled dailyaidecheck.timer"] = enabled
			h.file(defaultAide, "CRON_DAILY_RUN=$RUN\n")
		}, nil, detect.Yes, detect.Unknown, detect.ErrUnrecognised, nil},
		{"Debian's timer, CRON_DAILY_RUN for one command", func(h *testHost) {
			h.cmd["systemctl is-enabled dailyaidecheck.timer"] = enabled
			h.file(defaultAide, "CRON_DAILY_RUN=no true\n")
		}, nil, detect.Yes, detect.Unknown, detect.ErrUnrecognised, nil},
		{"Debian's timer, CRON_DAILY_RUN not followed, then set", func(h *testHost) {
			h.cmd["systemctl is-enabled dailyaidecheck.timer"] = enabled
			h.file(defaultAide, "CRON_DAILY_RUN=`cat /etc/run`\nCRON_DAILY_RUN='no'\n")
		}, nil, detect.Yes, detect.No, nil, nil},
		{"Debian's timer, /etc/default/aide refused", func(h *testHost) {
			h.cmd["systemctl is-enabled dailyaidecheck.timer"] = enabled
			h.file(defaultAide, "")
			h.refuse(defaultAide)
		}, nil, detect.Yes, detect.Unknown, fs.ErrPermission, nil},
		{"/etc/default/aide refused, a crontab line", func(h *testHost) {
			h.cmd["systemctl is-enabled dailyaidecheck.timer"] = enabled
			h.file(defaultAide, "")
			h.refuse(defaultAide)
			h.file(etcCrontab, "05 4 * * * root /usr/sbin/aide --check\n")
		}, nil, detect.Yes, detect.Yes, nil, nil},
		{"CIS's timer, CRON_DAILY_RUN=no not its", func(h *testHost) {
			h.cmd["systemctl is-enabled aidecheck.timer"] = enabled
			h.file(defaultAide, "CRON_DAILY_RUN=no\n")
		}, nil, detect.Yes, detect.Yes, nil, nil},
		{"a timer static", func(h *testHost) { h.cmd["systemctl is-enabled aidecheck.timer"] = ok("static\n") }, nil, detect.Yes, detect.Unknown, detect.ErrUnrecognised, nil},
		{"a timer enabled-runtime", func(h *testHost) { h.cmd["systemctl is-enabled aidecheck.timer"] = ok("enabled-runtime\n") }, nil, detect.Yes, detect.Unknown, detect.ErrUnrecognised, nil},
		{"a timer masked", func(h *testHost) { h.cmd["systemctl is-enabled aidecheck.timer"] = exit(1, "masked\n", "") }, nil, detect.Yes, detect.No, nil, nil},
		{"systemctl fails", func(h *testHost) { h.cmd["systemctl is-enabled aide-check.timer"] = notFound }, nil, detect.Yes, detect.Unknown, host.ErrNotFound, nil},
		{"systemctl fails, a later timer enabled", func(h *testHost) {
			h.cmd["systemctl is-enabled aide-check.timer"] = notFound
			h.cmd["systemctl is-enabled aidecheck.timer"] = enabled
		}, nil, detect.Yes, detect.Yes, nil, nil},
		{"Ubuntu 22.04's daily job", func(h *testHost) {
			h.rm(cronDailyNew)
			h.exec(cronDailyAide, cronUbuntu)
		}, nil, detect.Yes, detect.Yes, nil, nil},
		{"Ubuntu 22.04's daily job, CRON_DAILY_RUN=no", func(h *testHost) {
			h.rm(cronDailyNew)
			h.exec(cronDailyAide, cronUbuntu)
			h.file(defaultAide, "CRON_DAILY_RUN='no'\n")
		}, nil, detect.Yes, detect.No, nil, nil},
		{"the daily job, not executable", func(h *testHost) { h.file(cronDailyAide, cronUbuntu) }, nil, detect.Yes, detect.No, nil, nil},
		{"the daily job, a directory", func(h *testHost) { h.AddDir(cronDailyAide, 0o755, 0, 0) }, nil, detect.Yes, detect.No, nil, nil},
		{"the daily job, stat refused", func(h *testHost) { h.refuse(cronDailyAide) }, nil, detect.Yes, detect.Unknown, fs.ErrPermission, nil},
		{"the daily job, read refused", func(h *testHost) {
			h.exec(cronDailyAide, cronUbuntu)
			h.readRefused = cronDailyAide
		}, nil, detect.Yes, detect.Unknown, fs.ErrPermission, nil},
		{"Debian's daily job, no systemd", func(h *testHost) {}, func(f *detect.Facts) { f.Init = detect.Init{Kind: detect.OpenRC, Running: detect.No} }, detect.Yes, detect.Yes, nil, []string{}},
		{"Debian's daily job, init not established", func(h *testHost) {}, func(f *detect.Facts) { f.Init = detect.Init{} }, detect.Yes, detect.Unknown, detect.ErrNoSignal, []string{}},
		{"init not established, Ubuntu 22.04's daily job", func(h *testHost) {
			h.rm(cronDailyNew)
			h.exec(cronDailyAide, cronUbuntu)
		}, func(f *detect.Facts) { f.Init = detect.Init{} }, detect.Yes, detect.Yes, nil, []string{}},
		{"/etc/crontab, Red Hat's line", func(h *testHost) {
			h.file(etcCrontab, "SHELL=/bin/bash\n# 05 4 * * * root /usr/sbin/aide --update\n05 4 * * * root /usr/sbin/aide --check\n")
		}, nil, detect.Yes, detect.Yes, nil, nil},
		{"/etc/crontab, aide in a comment, a variable and a user", func(h *testHost) {
			h.file(etcCrontab, "# 05 4 * * * root /usr/sbin/aide --check\nMAILTO=aide\n17 * * * * _aide cd / && run-parts --report /etc/cron.hourly\n")
		}, nil, detect.Yes, detect.No, nil, nil},
		{"/etc/crontab refused", func(h *testHost) { h.file(etcCrontab, ""); h.refuse(etcCrontab) }, nil, detect.Yes, detect.Unknown, fs.ErrPermission, nil},
		{"/etc/cron.d, CIS's line", func(h *testHost) {
			h.file(cronD+"/.placeholder", "# DO NOT EDIT OR REMOVE\n")
			h.file(cronD+"/aide", "0 5 * * * root /usr/sbin/aide.wrapper --config /etc/aide/aide.conf --check\n")
		}, nil, detect.Yes, detect.Yes, nil, nil},
		{"/etc/cron.d, none", func(h *testHost) {
			h.file(cronD+"/e2scrub_all", "30 3 * * 0 root test -e /run/systemd/system || SERVICE_MODE=1 /usr/lib/x86_64-linux-gnu/e2fsprogs/e2scrub_all_cron\n")
			h.AddDir(cronD+"/sub", 0o755, 0, 0)
		}, nil, detect.Yes, detect.No, nil, nil},
		// Debian's cron reads names of letters, digits, "_" and "-" alone
		// (cron(8), Debian 13).
		{"/etc/cron.d, names Debian's cron skips", func(h *testHost) {
			for _, name := range []string{"aide.dpkg-old", "aide.dpkg-dist", "aide.bak", "aide~", ".aide", "aide.rpmsave"} {
				h.file(cronD+"/"+name, "0 5 * * * root /usr/sbin/aide --check\n")
			}
		}, nil, detect.Yes, detect.No, nil, nil},
		{"/etc/cron.d, a name Debian's cron reads", func(h *testHost) {
			h.file(cronD+"/aide_check-2", "0 5 * * * root /usr/sbin/aide --check\n")
		}, nil, detect.Yes, detect.Yes, nil, nil},
		{"/etc/crontab, aide the user, not the command", func(h *testHost) {
			h.file(etcCrontab, "0 3 * * * aide /usr/local/bin/report\n@daily aide /usr/local/bin/report\n")
		}, nil, detect.Yes, detect.No, nil, nil},
		{"/etc/crontab, an @ schedule", func(h *testHost) {
			h.file(etcCrontab, "@daily root /usr/sbin/aide --check\n")
		}, nil, detect.Yes, detect.Yes, nil, nil},
		{"/etc/cron.d refused", func(h *testHost) { h.AddDir(cronD, 0o755, 0, 0); h.refuse(cronD) }, nil, detect.Yes, detect.Unknown, fs.ErrPermission, nil},
		{"root's crontab, Debian's", func(h *testHost) { h.file(spoolDebian, "0 5 * * * /usr/bin/aide --check\n") }, nil, detect.Yes, detect.Yes, nil, nil},
		{"root's crontab, the RHEL family's", func(h *testHost) { h.file(spoolRHEL, "0 5 * * * /usr/sbin/aide --check\n") }, nil, detect.Yes, detect.Yes, nil, nil},
		{"root's crontab refused", func(h *testHost) { h.file(spoolDebian, ""); h.refuse(spoolDebian) }, nil, detect.Yes, detect.Unknown, fs.ErrPermission, nil},
		{"as another user, root's crontab not read", func(h *testHost) { h.file(spoolDebian, "0 5 * * * /usr/bin/aide --check\n") }, nil, detect.No, detect.Unknown, fs.ErrPermission, nil},
		{"as another user, a timer", func(h *testHost) { h.cmd["systemctl is-enabled dailyaidecheck.timer"] = enabled }, nil, detect.No, detect.Yes, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := base()
			tc.setup(h)
			f := facts(detect.DistroDebian)
			if tc.facts != nil {
				tc.facts(&f)
			}
			r := norm(read(t, h, f, tc.root))
			if r.AIDE.Scheduled != tc.want || r.AIDE.ScheduledErr != tc.why {
				t.Errorf("scheduled %v (%v), want %v (%v)", r.AIDE.Scheduled, r.AIDE.ScheduledErr, tc.want, tc.why)
			}
			if tc.asked != nil {
				asked := []string{}
				for _, run := range h.runs() {
					if unit, ok := strings.CutPrefix(run, "systemctl is-enabled "); ok {
						asked = append(asked, unit)
					}
				}
				if !slices.Equal(asked, tc.asked) {
					t.Errorf("asked %q, want %q", asked, tc.asked)
				}
			}
		})
	}
}

// TestScheduledFamilies: the RHEL family's timer is not Debian's, and
// Alpine's crontab and periodic scripts.
func TestScheduledFamilies(t *testing.T) {
	t.Run("Rocky's timer enabled", func(t *testing.T) {
		h := rockyHost()
		h.cmd["systemctl is-enabled aide-check.timer"] = enabled
		h.file(defaultAide, "CRON_DAILY_RUN=no\n") // not read off Debian's family
		if r := read(t, h, facts(detect.DistroRocky), detect.Yes); r.AIDE.Scheduled != detect.Yes {
			t.Errorf("AIDE = %+v", r.AIDE)
		}
	})
	t.Run("a daily script on Rocky, as STIGs have admins write", func(t *testing.T) {
		h := rockyHost()
		h.exec(cronDailyAide, "#!/bin/sh\n/usr/sbin/aide --check\n")
		h.refuse(defaultAide) // not read off Debian's family
		if r := read(t, h, facts(detect.DistroRocky), detect.Yes); r.AIDE.Scheduled != detect.Yes {
			t.Errorf("AIDE = %+v", r.AIDE)
		}
	})
	// cronie, the RHEL family's cron, skips names starting with "." or
	// "#", ending with "~", and its package's leftovers (not_a_crontab in
	// cronie's database.c); it reads a name with a dot otherwise.
	t.Run("/etc/cron.d on Rocky, names cronie skips", func(t *testing.T) {
		h := rockyHost()
		for _, name := range []string{"aide.rpmsave", "aide.rpmorig", "aide.rpmnew", "aide~", ".aide", "#aide#"} {
			h.file(cronD+"/"+name, "0 5 * * * root /usr/sbin/aide --check\n")
		}
		if r := norm(read(t, h, facts(detect.DistroRocky), detect.Yes)); r.AIDE.Scheduled != detect.No || r.AIDE.ScheduledErr != nil {
			t.Errorf("AIDE = %+v", r.AIDE)
		}
	})
	t.Run("/etc/cron.d on Rocky, a name with a dot cronie reads", func(t *testing.T) {
		h := rockyHost()
		h.file(cronD+"/aide.bak", "0 5 * * * root /usr/sbin/aide --check\n")
		if r := read(t, h, facts(detect.DistroRocky), detect.Yes); r.AIDE.Scheduled != detect.Yes {
			t.Errorf("AIDE = %+v", r.AIDE)
		}
	})
	alpineAIDE := func() *testHost {
		h := alpineHost()
		h.file(apkDB, "P:aide\nV:0.19.5-r0\n\n")
		return h
	}
	for _, tc := range []struct {
		name  string
		setup func(h *testHost)
		root  detect.Tri
		want  detect.Tri
		why   error
	}{
		{"nothing", func(h *testHost) {}, detect.Yes, detect.No, nil},
		{"a daily script", func(h *testHost) { h.exec("/etc/periodic/daily/aide", "#!/bin/sh\n/usr/bin/aide --check\n") }, detect.Yes, detect.Yes, nil},
		{"a weekly script, not executable", func(h *testHost) { h.file("/etc/periodic/weekly/aide", "#!/bin/sh\n/usr/bin/aide --check\n") }, detect.Yes, detect.No, nil},
		{"another script", func(h *testHost) {
			h.exec("/etc/periodic/daily/logrotate", "#!/bin/sh\n/usr/sbin/logrotate /etc/logrotate.conf\n")
		}, detect.Yes, detect.No, nil},
		{"a periodic directory refused", func(h *testHost) { h.AddDir("/etc/periodic/hourly", 0o755, 0, 0); h.refuse("/etc/periodic/hourly") }, detect.Yes, detect.Unknown, fs.ErrPermission},
		{"root's crontab", func(h *testHost) { h.file(alpineRoot, "0 5 * * * /usr/bin/aide --check\n") }, detect.Yes, detect.Yes, nil},
		{"as another user", func(h *testHost) {}, detect.No, detect.Unknown, fs.ErrPermission},
		{"as another user, a daily script", func(h *testHost) { h.exec("/etc/periodic/daily/aide", "#!/bin/sh\n/usr/bin/aide --check\n") }, detect.No, detect.Yes, nil},
	} {
		t.Run("Alpine: "+tc.name, func(t *testing.T) {
			h := alpineAIDE()
			tc.setup(h)
			r := norm(read(t, h, facts(detect.DistroAlpine), tc.root))
			if r.AIDE.Scheduled != tc.want || r.AIDE.ScheduledErr != tc.why {
				t.Errorf("scheduled %v (%v), want %v (%v)", r.AIDE.Scheduled, r.AIDE.ScheduledErr, tc.want, tc.why)
			}
			if slices.ContainsFunc(h.runs(), func(s string) bool { return strings.HasPrefix(s, "systemctl") }) {
				t.Errorf("asked systemd on Alpine: %q", h.runs())
			}
		})
	}
}
