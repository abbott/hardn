package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/abbott/hardn/pkg/engine/details"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/ui/component"
)

// System Details' Tools section (next/tools-report): fail2ban, AIDE and
// auditd, read only, on Debian 13. Every other host here has none of the
// three installed, so its section reads "Not installed" three times. These
// forms show the rest: each tool at work as root, the faults, what is not
// established, and as a user other than root. The outputs are those Debian
// 13 printed on 2026-12-14 (fail2ban 1.1.0-8, aide 0.19.1, auditd 4.0.2), but
// where a form says [I].

// toolsModel is what a host answers the Tools section's reads beyond
// detailsModel: each command's answer by its line, and AIDE's files.
type toolsModel struct {
	cmds  map[string]hostfake.Response
	files map[string]string
}

// dpkgLine is dpkg-query's call for pkg, as detect.DpkgInstalled makes it.
func dpkgLine(pkg string) string {
	return "dpkg-query --show --showformat=${Status}\\t${Version}\\n " + pkg
}

// The Tools section's answers on Debian 13.
var (
	toolsInstalled = map[string]hostfake.Response{
		dpkgLine("fail2ban"): {Stdout: "install ok installed\t1.1.0-8\n"},
		dpkgLine("aide"):     {Stdout: "install ok installed\t0.19.1-2+deb13u6\n"},
		dpkgLine("auditd"):   {Stdout: "install ok installed\t1:4.0.2-2+deb13u1\n"},
	}
	unitActive   = hostfake.Response{Stdout: "active\n"}
	unitInactive = hostfake.Response{Stdout: "inactive\n", ExitCode: 3}
	timerAbsent  = hostfake.Response{Stdout: "not-found\n", ExitCode: 4}
	// aideConf is Debian's aide.conf's database line; aideDB, the database
	// aideinit leaves there.
	aideConf = map[string]string{"/etc/aide/aide.conf": "database_in=file:/var/lib/aide/aide.db\n"}
	aideDB   = "/var/lib/aide/aide.db"
)

// jailList is fail2ban-client status's answer for jails, as it lists them.
func jailList(jails ...string) hostfake.Response {
	return hostfake.Response{Stdout: fmt.Sprintf("Status\n|- Number of jail:\t%d\n`- Jail list:\t%s\n", len(jails), strings.Join(jails, ", "))}
}

// auditRules is auditctl -l's answer for n rules: "No rules" for none.
func auditRules(n int) hostfake.Response {
	if n == 0 {
		return hostfake.Response{Stdout: "No rules\n"}
	}
	rules := []string{"-w /etc/passwd -p wa -k identity", "-w /etc/group -p wa -k identity", "-w /etc/shadow -p wa -k identity",
		"-w /etc/gshadow -p wa -k identity", "-w /etc/sudoers -p wa -k scope", "-w /etc/sudoers.d -p wa -k scope",
		"-w /etc/ssh/sshd_config -p wa -k sshd", "-w /var/log/sudo.log -p wa -k actions", "-w /etc/hosts -p wa -k system-locale",
		"-w /etc/hostname -p wa -k system-locale", "-w /sbin/insmod -p x -k modules", "-w /sbin/modprobe -p x -k modules"}
	return hostfake.Response{Stdout: strings.Join(rules[:n], "\n") + "\n"}
}

// toolsAt is the model: the three installed, then edit's answers.
func toolsAt(edit map[string]hostfake.Response, files map[string]string) toolsModel {
	t := toolsModel{cmds: map[string]hostfake.Response{}, files: files}
	for k, v := range toolsInstalled {
		t.cmds[k] = v
	}
	for _, timer := range []string{"dailyaidecheck.timer", "aide-check.timer", "aidecheck.timer"} {
		t.cmds["systemctl is-enabled "+timer] = timerAbsent
	}
	for k, v := range edit {
		t.cmds[k] = v
	}
	return t
}

// withTools adds t to h, its answers first.
func withTools(h *fakeHost, t toolsModel) *fakeHost {
	for p, data := range t.files {
		h.f.AddFile(p, []byte(data), 0o600, 0, 0)
	}
	run := h.f.Handler
	h.f.Handler = func(argv []string, stdin []byte) hostfake.Response {
		if r, ok := t.cmds[strings.Join(argv, " ")]; ok {
			return r
		}
		return run(argv, stdin)
	}
	return h
}

// aideFiles are AIDE's configuration and the empty files named.
func aideFiles(files ...string) map[string]string {
	out := map[string]string{}
	for k, v := range aideConf {
		out[k] = v
	}
	for _, f := range files {
		out[f] = ""
	}
	return out
}

// The tools' hosts, each Debian 13 as debian13.
func toolsWorking() *fakeHost {
	return withTools(vmDetails(debian13Platform)(), toolsAt(map[string]hostfake.Response{
		"systemctl is-active fail2ban":              unitActive,
		"fail2ban-client status":                    jailList("sshd", "recidive", "nginx-http-auth", "postfix", "dovecot"),
		"systemctl is-enabled dailyaidecheck.timer": {Stdout: "enabled\n"},
		"systemctl is-active auditd":                unitActive,
		"auditctl -l":                               auditRules(12),
	}, aideFiles(aideDB)))
}

func toolsStopped() *fakeHost {
	return withTools(vmDetails(debian13Platform)(), toolsAt(map[string]hostfake.Response{
		"systemctl is-active fail2ban":              unitInactive,
		"systemctl is-enabled dailyaidecheck.timer": {Stdout: "enabled\n"},
		"systemctl is-active auditd":                unitActive,
		"auditctl -l":                               auditRules(0),
	}, aideFiles()))
}

func toolsIdle() *fakeHost {
	return withTools(vmDetails(debian13Platform)(), toolsAt(map[string]hostfake.Response{
		"systemctl is-active fail2ban":              unitActive,
		"fail2ban-client status":                    jailList(),
		"systemctl is-enabled dailyaidecheck.timer": {Stdout: "disabled\n", ExitCode: 1},
		"systemctl is-active auditd":                unitInactive,
	}, aideFiles(aideDB)))
}

func toolsUnread() *fakeHost {
	return withTools(vmDetails(debian13Platform)(), toolsAt(map[string]hostfake.Response{
		"systemctl is-active fail2ban": {Stderr: "Failed to connect to bus: No such file or directory\n", ExitCode: 1},
		"systemctl is-active auditd":   unitActive,
		"auditctl -l":                  {Err: fmt.Errorf("host: %q: not in %s: %w", "auditctl", host.SearchPath, host.ErrNotFound), ExitCode: -1},
	}, map[string]string{"/etc/aide/aide.conf": "database_in=file:@@{DBDIR}/aide.db\n"}))
}

// toolsHosts are the forms' hosts, by name, for the listing and its tests.
var toolsHosts = map[string]func() *fakeHost{
	"tools": toolsWorking, "tools-stopped": toolsStopped, "tools-idle": toolsIdle, "tools-unread": toolsUnread,
}

// toolsPrinted is a drawing of what hardn system-details writes to a
// terminal of c's size on the tools host named name; as alice, not through
// sudo, with notRoot.
func toolsPrinted(name string, notRoot bool) func(context.Context, component.Ctx) (string, error) {
	return func(ctx context.Context, c component.Ctx) (string, error) {
		h := toolsHosts[name]()
		if !notRoot {
			return printDetails(ctx, h.sys(), printEnv(c, true))
		}
		h.f.AddFile(details.SelfStatusFile, []byte(userStatus), 0o444, 0, 0)
		return printDetails(ctx, asUserSys{h.sys()}, printEnv(c, true))
	}
}

// toolsMocks are the listing's Tools forms.
func toolsMocks() []listMock {
	return []listMock{
		{name: "cli-tools", note: "Tools, last, as root on Debian 13 with fail2ban, AIDE and auditd each at work: five jails, in fail2ban's order, all of them; AIDE's database there and its daily timer enabled; 12 rules. A list longer than its row is cut on a terminal, as every value is, and whole off one. Read only: hardn never installs or configures them.",
			draw: toolsPrinted("tools", false)},
		{name: "cli-tools-stopped", note: "Faults as root: fail2ban installed and stopped; AIDE installed with no database (aideinit not run); auditd running with no rules.",
			draw: toolsPrinted("tools-stopped", false)},
		{name: "cli-tools-idle", note: "Faults as root: fail2ban running with no jail [I: the form of an empty list]; AIDE's database there and its timer disabled; auditd stopped.",
			draw: toolsPrinted("tools-idle", false)},
		{name: "cli-tools-unread", note: "What is not established, as root: systemctl does not answer for fail2ban [I], so Not known; aide.conf names its database through a variable it never defines [I], so AIDE is Installed alone; auditd runs and auditctl is not installed, as on the RHEL 10 family without audit-rules [I on Debian], so no count.",
			draw: toolsPrinted("tools-unread", false)},
		{name: "cli-tools-not-root", note: "As alice, not through sudo, the three at work: the jails, AIDE's database and auditd's rules need root, so fail2ban-client and auditctl are not run and the rows say no more than Running and Installed. The last line says why.",
			draw: toolsPrinted("tools", true)},
	}
}
