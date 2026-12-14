package systemdetails

import (
	"bytes"
	"context"
	"io/fs"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/engine/details"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/tools"
	"github.com/abbott/hardn/pkg/ui/component"
)

// toolsRead says whether argv is one of the Tools section's reads: the
// package and service queries, fail2ban-client status and auditctl -l.
// Never auditctl -s, which blocked for minutes on Alpine.
func toolsRead(argv []string) bool {
	cmd := strings.Join(append([]string{path.Base(argv[0])}, argv[1:]...), " ")
	switch {
	case cmd == "fail2ban-client status", cmd == "auditctl -l":
		return true
	case len(argv) == 3 && argv[0] == "systemctl" && (argv[1] == "is-active" || argv[1] == "is-enabled"):
		return true
	case len(argv) == 3 && argv[0] == "rc-service" && argv[2] == "status":
		return true
	case len(argv) > 1 && argv[0] == "dpkg-query" && argv[1] == "--show", len(argv) > 1 && argv[0] == "rpm" && argv[1] == "-q":
		return true
	}
	return false
}

// The Tools section's rows, as the maintainer approved their words.
func toolRow(key, value string, state component.ValueState) component.KeyValue {
	return component.KeyValue{Key: key, Value: value, State: state}
}

var (
	f2bNone    = toolRow("fail2ban", "Not installed", component.ValueNone)
	aideNone   = toolRow("AIDE", "Not installed", component.ValueNone)
	auditdNone = toolRow("auditd", "Not installed", component.ValueNone)
	toolsLine  = component.KeyValue{Key: "Run as root to see jails, the database and rules.", State: component.ValueNone}
)

// TestToolRows: the Tools section in every state, in the approved words and
// glyphs: as root, each fact read; a fact not established, Not known; as
// another user, no more than Running, Not running or Installed, and the
// last line where a tool is installed; with root not established, the same
// rows without it; a jail's name made safe to show.
func TestToolRows(t *testing.T) {
	yes, no, unknown := detect.Yes, detect.No, detect.Unknown
	// f2b is fail2ban installed, running or not, its jails read unless nil.
	f2b := func(running detect.Tri, jails []string) tools.Fail2ban {
		return tools.Fail2ban{Installed: yes, Running: running, Jails: jails, JailsRead: jails != nil}
	}
	aide := func(database, scheduled detect.Tri) tools.AIDE {
		return tools.AIDE{Installed: yes, Database: database, Scheduled: scheduled}
	}
	audit := func(running detect.Tri, rules int, read bool) tools.Auditd {
		return tools.Auditd{Installed: yes, Running: running, Rules: rules, RulesRead: read}
	}
	none := tools.Reading{Root: yes, Fail2ban: tools.Fail2ban{Installed: no}, AIDE: tools.AIDE{Installed: no}, Auditd: tools.Auditd{Installed: no}}
	with := func(r tools.Reading, edit func(*tools.Reading)) tools.Reading {
		edit(&r)
		return r
	}
	for _, tt := range []struct {
		name  string
		tools tools.Reading
		want  []component.KeyValue
	}{
		{"none installed", none, []component.KeyValue{f2bNone, aideNone, auditdNone}},
		{"all working", tools.Reading{Root: yes, Fail2ban: f2b(yes, []string{"sshd"}), AIDE: aide(yes, yes), Auditd: audit(yes, 12, true)},
			[]component.KeyValue{toolRow("fail2ban", "Running, 1 jail: sshd", component.ValueOK), toolRow("AIDE", "Database present, scheduled", component.ValueOK),
				toolRow("auditd", "Running, 12 rules", component.ValueOK)}},
		{"two jails, one rule", with(none, func(r *tools.Reading) {
			r.Fail2ban, r.Auditd = f2b(yes, []string{"sshd", "recidive"}), audit(yes, 1, true)
		}),
			[]component.KeyValue{toolRow("fail2ban", "Running, 2 jails: sshd, recidive", component.ValueOK), aideNone, toolRow("auditd", "Running, 1 rule", component.ValueOK)}},
		{"stopped, no database", with(none, func(r *tools.Reading) {
			r.Fail2ban, r.AIDE, r.Auditd = f2b(no, nil), aide(no, yes), audit(no, 0, false)
		}),
			[]component.KeyValue{toolRow("fail2ban", "Not running", component.ValueWarn), toolRow("AIDE", "No database", component.ValueWarn),
				toolRow("auditd", "Not running", component.ValueWarn)}},
		{"running, nothing to do", with(none, func(r *tools.Reading) {
			r.Fail2ban, r.AIDE, r.Auditd = f2b(yes, []string{}), aide(yes, no), audit(yes, 0, true)
		}),
			[]component.KeyValue{toolRow("fail2ban", "Running, no jails", component.ValueWarn), toolRow("AIDE", "Database present, not scheduled", component.ValueWarn),
				toolRow("auditd", "Running, no rules", component.ValueWarn)}},
		{"running, the rest not read", with(none, func(r *tools.Reading) {
			r.Fail2ban, r.AIDE, r.Auditd = f2b(yes, nil), aide(unknown, yes), audit(yes, 0, false)
			r.Fail2ban.JailsErr, r.AIDE.DatabaseErr, r.Auditd.RulesErr = fs.ErrNotExist, fs.ErrInvalid, fs.ErrNotExist
		}), []component.KeyValue{toolRow("fail2ban", "Running", component.ValuePlain), toolRow("AIDE", "Installed", component.ValuePlain), toolRow("auditd", "Running", component.ValuePlain)}},
		{"installed not established", with(none, func(r *tools.Reading) {
			r.Fail2ban, r.AIDE, r.Auditd = tools.Fail2ban{Err: fs.ErrPermission}, tools.AIDE{Err: fs.ErrPermission}, tools.Auditd{Err: fs.ErrPermission}
		}), []component.KeyValue{toolRow("fail2ban", "Not known", component.ValueUnknown), toolRow("AIDE", "Not known", component.ValueUnknown),
			toolRow("auditd", "Not known", component.ValueUnknown)}},
		{"running not established, the schedule not established", with(none, func(r *tools.Reading) {
			r.Fail2ban, r.AIDE, r.Auditd = f2b(unknown, nil), aide(yes, unknown), audit(unknown, 0, false)
		}), []component.KeyValue{toolRow("fail2ban", "Not known", component.ValueUnknown), toolRow("AIDE", "Not known", component.ValueUnknown),
			toolRow("auditd", "Not known", component.ValueUnknown)}},
		{"not root", tools.Reading{Root: no, Fail2ban: f2b(yes, nil), AIDE: aide(unknown, yes), Auditd: audit(no, 0, false)},
			[]component.KeyValue{toolRow("fail2ban", "Running", component.ValuePlain), toolRow("AIDE", "Installed", component.ValuePlain),
				toolRow("auditd", "Not running", component.ValueWarn), toolsLine}},
		{"not root, none installed", with(none, func(r *tools.Reading) { r.Root = no }), []component.KeyValue{f2bNone, aideNone, auditdNone}},
		{"not root, one installed", with(none, func(r *tools.Reading) { r.Root, r.Auditd = no, audit(yes, 0, false) }),
			[]component.KeyValue{f2bNone, aideNone, toolRow("auditd", "Running", component.ValuePlain), toolsLine}},
		{"root not established", tools.Reading{Fail2ban: f2b(yes, nil), AIDE: aide(unknown, unknown), Auditd: audit(yes, 0, false)},
			[]component.KeyValue{toolRow("fail2ban", "Running", component.ValuePlain), toolRow("AIDE", "Installed", component.ValuePlain), toolRow("auditd", "Running", component.ValuePlain)}},
		{"a hostile jail", with(none, func(r *tools.Reading) { r.Fail2ban = f2b(yes, []string{"a\x1b[2Jb"}) }),
			[]component.KeyValue{toolRow("fail2ban", "Running, 1 jail: a^[[2Jb", component.ValueOK), aideNone, auditdNone}},
	} {
		if got := rowsOf(details.Report{Tools: tt.tools}, "Tools"); !slices.Equal(got, tt.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", tt.name, got, tt.want)
		}
	}
}

// toolsHost is Debian 13 under systemd with fail2ban, AIDE and auditd
// installed and at work, as Debian 13 showed them on 2026-12-14: sshd's
// jail, AIDE's timer enabled and its database there, auditd with one rule.
func toolsHost() *testHost {
	h := on("debian13")
	h.facts.Platform.Distro = detect.DistroDebian
	h.facts.Init = detect.Init{Kind: detect.Systemd, Running: detect.Yes, Source: "/run/systemd/system"}
	dpkg := func(pkg string) string { return "dpkg-query --show --showformat=${Status}\\t${Version}\\n " + pkg }
	h.m.cmds = map[string]hostfake.Response{
		dpkg("fail2ban"):                            {Stdout: "install ok installed\t1.1.0-8\n"},
		dpkg("aide"):                                {Stdout: "install ok installed\t0.19.1-2+deb13u6\n"},
		dpkg("auditd"):                              {Stdout: "install ok installed\t1:4.0.2-2+deb13u1\n"},
		"systemctl is-active fail2ban":              {Stdout: "active\n"},
		"systemctl is-active auditd":                {Stdout: "active\n"},
		"systemctl is-enabled dailyaidecheck.timer": {Stdout: "enabled\n"},
		"systemctl is-enabled aide-check.timer":     {Stdout: "not-found\n", ExitCode: 4},
		"systemctl is-enabled aidecheck.timer":      {Stdout: "not-found\n", ExitCode: 4},
		"fail2ban-client status":                    {Stdout: "Status\n|- Number of jail:\t1\n`- Jail list:\tsshd\n"},
		"auditctl -l":                               {Stdout: "-w /etc/hostname -p wa -k ht-probe\n"},
	}
	h.add("/etc/aide/aide.conf", "database_in=file:/var/lib/aide/aide.db\n")
	h.add("/var/lib/aide/aide.db", "")
	return h
}

// TestToolsOnAHost: the section read from a host, through Print: as root,
// each tool's state; as another user, the tools that need root say no more,
// fail2ban-client and auditctl do not run, and the last line says why.
// Either way nothing but reads.
func TestToolsOnAHost(t *testing.T) {
	ran := func(h *testHost, name string) bool {
		return slices.ContainsFunc(h.Calls()[h.base:], func(c hostfake.Call) bool { return c.Op == "run" && c.Argv[0] == name })
	}
	h := toolsHost()
	out := printed(t, h, offEnv())
	want := "  Tools " + strings.Repeat("-", 56) + "\n\n" +
		"  [+] fail2ban             Running, 1 jail: sshd\n" +
		"  [+] AIDE                 Database present, scheduled\n" +
		"  [+] auditd               Running, 1 rule\n"
	if !strings.HasSuffix(out, want) {
		t.Errorf("as root:\n%s", out)
	}
	assertOnlyReads(t, "as root", h)

	asUser := toolsHost()
	asUser.add(details.SelfStatusFile, userStatus)
	var b bytes.Buffer
	if err := Print(context.Background(), PrintOptions{Out: &b, Env: offEnv(), System: refusing{asUser}, Facts: asUser.facts, Now: clock}); err != nil {
		t.Fatal(err)
	}
	want = "  Tools " + strings.Repeat("-", 56) + "\n\n" +
		"   -  fail2ban             Running\n" +
		"   -  AIDE                 Installed\n" +
		"   -  auditd               Running\n" +
		"   -  Run as root to see jails, the database and rules.\n"
	if !strings.HasSuffix(b.String(), want) {
		t.Errorf("as alice:\n%s", b.String())
	}
	if ran(asUser, "fail2ban-client") || ran(asUser, "auditctl") {
		t.Error("as alice, a command only root's answer is read from ran")
	}
	assertOnlyReads(t, "as alice", asUser)
}

// TestLongJails: every jail is listed, in fail2ban's order. A list longer
// than its row is cut on a terminal with the ellipsis, as every value is,
// and whole off one (DEV-067): no words of the section's own say so.
func TestLongJails(t *testing.T) {
	const whole = "Running, 5 jails: sshd, recidive, nginx-http-auth, postfix, dovecot"
	h := toolsHost()
	h.m.cmds["fail2ban-client status"] = hostfake.Response{Stdout: "Status\n|- Number of jail:\t5\n`- Jail list:\tsshd, recidive, nginx-http-auth, postfix, dovecot\n"}
	if s := printed(t, h, offEnv()); !strings.Contains(s, "  [+] fail2ban             "+whole+"\n") {
		t.Errorf("off a terminal:\n%s", s)
	}
	if s := strip(printed(t, h, terminalEnv())); strings.Contains(s, whole) || !strings.Contains(s, "fail2ban             Running, 5 jails: sshd, recidive, ng…") {
		t.Errorf("on a terminal:\n%s", s)
	}
}
