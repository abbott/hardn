package mainmenu

import (
	"context"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine/header"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/output"
	"github.com/abbott/hardn/pkg/screens/cvefixes"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/screen"
	"github.com/abbott/hardn/pkg/ui/term"
	"github.com/abbott/hardn/pkg/ui/uitest"
)

// The main menu's warning of a pending reboot not read for a lasting cause
// (the maintainer, 2026-12-14), on the debian13 status host made into
// each cause. Synthetic hosts only.

// rockyRelease is Rocky Linux 10.1's os-release.
const rockyRelease = "NAME=\"Rocky Linux\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"10.1\"\nPRETTY_NAME=\"Rocky Linux 10.1 (Red Quartz)\"\n"

// archRelease is an os-release of a distribution the check has no source for.
const archRelease = "NAME=\"Arch Linux\"\nPRETTY_NAME=\"Arch Linux\"\nID=arch\nBUILD_ID=rolling\n"

// noPluginStderr is dnf 4.20's stderr without needs-restarting
// (alma10-test-112).
const noPluginStderr = "No such command: needs-restarting. Please use /usr/bin/dnf --help\nIt could be a DNF plugin command, try: \"dnf install 'dnf-command(needs-restarting)'\"\n"

// The causes' hosts.
const (
	causeNoPlugin = "no-plugin" // Rocky Linux 10.1, dnf without needs-restarting, dnf-plugins-core not installed
	causeDisabled = "disabled"  // Rocky Linux 10.1, dnf without needs-restarting, dnf-plugins-core installed
	causeRPM      = "rpm"       // Rocky Linux 10.1, dnf without needs-restarting, rpm -q's answer in no form known
	causeNoCheck  = "no-check"  // Arch Linux
	causeUnread   = "unread"    // Debian 13 without /proc/sys/kernel/osrelease
	causeLocked   = "locked"    // Rocky Linux 10.1, another dnf holding dnf's lock: passing
)

// rpm -q dnf-plugins-core's answers by cause, in the forms rpm -q gives
// (packages.Installed).
var pluginAnswers = map[string]hostfake.Response{
	causeNoPlugin: {Stdout: "package dnf-plugins-core is not installed\n", ExitCode: 1},
	causeDisabled: {Stdout: "dnf-plugins-core-4.7.0-9.el10.noarch\n"},
	causeRPM:      {Stderr: "error: rpmdb open failed\n", ExitCode: 1},
}

// rebootStatus is the debian13 status host made into cause's, its main
// menu read once as a pass draws it, the warning of CVEs read through
// fixes where it is not nil.
func rebootStatus(t *testing.T, cause string, fixes cvefixes.Load) screen.MainMenu {
	t.Helper()
	vm, _ := rebootStatusLog(t, cause, fixes)
	return vm
}

// rebootStatusLog is rebootStatus with the lines the pass gave its log
// (StatusOptions.Log).
func rebootStatusLog(t *testing.T, cause string, fixes cvefixes.Load) (screen.MainMenu, []string) {
	t.Helper()
	ctx := context.Background()
	f, sys := loadStatusHost(t, "debian13")
	el := false
	switch cause {
	case causeNoPlugin, causeDisabled, causeRPM, causeLocked:
		el = true
		f.AddFile("/etc/os-release", []byte(rockyRelease), 0o644, 0, 0)
		f.AddFile("/sys/fs/selinux/enforce", []byte("1"), 0o644, 0, 0)
		f.AddFile("/etc/selinux/config", []byte("SELINUX=enforcing\n"), 0o644, 0, 0)
		f.AddFile("/proc/cmdline", []byte("ro quiet\n"), 0o444, 0, 0)
		r := hostfake.Response{ExitCode: 1, Stderr: noPluginStderr}
		if cause == causeLocked {
			r = hostfake.Response{ExitCode: 200}
		}
		f.Respond(r, "dnf", "--setopt=exit_on_lock=True", "needs-restarting", "-r")
		if a, ok := pluginAnswers[cause]; ok {
			f.Respond(a, "rpm", "-q", "dnf-plugins-core")
		}
	case causeNoCheck:
		f.AddFile("/etc/os-release", []byte(archRelease), 0o644, 0, 0)
	case causeUnread:
		if err := f.Remove(ctx, header.KernelReleaseFile); err != nil {
			t.Fatal(err)
		}
	}
	var logged []string
	o := StatusOptions{System: sys, Detect: detect.Detect, Config: config.DefaultConfig(), Version: "v0.4.0", Now: statusDay,
		Log: func(line string) { logged = append(logged, line) }}
	if fixes != nil {
		o.Fixes = cvefixes.Alert(fixes)
	}
	vm, err := Status(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	vm.Heading, vm.Prompt = mainHeading, mainPrompt
	vm.Menu = Options{FirewallEL: func() bool { return el }}.items().View()
	return vm, logged
}

// TestRebootMenuGolden pins the main menu with the warning, on the core
// set: each cause, and the CVE count's warning with this one. The files
// are testdata/golden/reboot/menu-*.golden.
func TestRebootMenuGolden(t *testing.T) {
	for name, vm := range map[string]screen.MainMenu{
		"menu-no-plugin": rebootStatus(t, causeNoPlugin, nil),
		"menu-no-check":  rebootStatus(t, causeNoCheck, nil),
		"menu-unread":    rebootStatus(t, causeUnread, nil),
		"menu-with-cve":  rebootStatus(t, causeUnread, saved(cveResult(12))),
	} {
		uitest.Golden(t, "reboot/"+name, uitest.Core(), func(env term.Env) string {
			return vm.Render(component.NewCtx(env))
		})
	}
}

// TestRebootMenuWarning: each lasting cause's words, plain at 80 columns,
// the route for the plugin missing alone, and only where the menu has the
// Auto Updates item; a passing cause shows nothing and costs nothing; the
// host block draws no line for any.
func TestRebootMenuWarning(t *testing.T) {
	const title = "   # Warning: Pending reboot status unknown\n"
	for _, tc := range []struct {
		cause, want string
	}{
		{causeNoPlugin, title + "   # Install dnf-plugins-core.\n   # Select option: 5) Auto Updates\n\n"},
		{causeDisabled, title + "   # See /var/log/hardn.log.\n\n"},
		{causeRPM, title + "   # See /var/log/hardn.log.\n\n"},
		{causeNoCheck, title + "   # Not supported on Arch Linux.\n\n"},
		{causeUnread, title + "   # See /var/log/hardn.log.\n\n"},
	} {
		vm, logged := rebootStatusLog(t, tc.cause, nil)
		out := plain80(t, vm)
		if !strings.Contains(out, tc.want) || strings.Count(out, "Pending reboot status unknown") != 1 || strings.Contains(out, "Reboot pending") {
			t.Errorf("%s: drawn\n%s", tc.cause, out)
		}
		// The log has the warning's reason where the warning sends the
		// user there, and nothing for another cause.
		toLog := strings.Contains(tc.want, "See /var/log/hardn.log.")
		if len(logged) != map[bool]int{true: 1, false: 0}[toLog] {
			t.Errorf("%s: logged %q", tc.cause, logged)
		}
		if tc.cause == causeDisabled && (len(logged) != 1 || !strings.Contains(logged[0], "the needs-restarting command is missing although dnf-plugins-core is installed")) {
			t.Errorf("disabled: logged %q, want the command missing although dnf-plugins-core is installed", logged)
		}
	}

	vm := rebootStatus(t, causeLocked, nil)
	if out := plain80(t, vm); vm.Reboot != nil || strings.Contains(out, "Pending reboot") || strings.Contains(out, "Reboot pending") {
		t.Errorf("passing: warning %+v, drawn\n%s", vm.Reboot, out)
	}
	with := rebootStatus(t, causeNoPlugin, nil)
	if with.Risk == vm.Risk {
		t.Errorf("the plugin missing and passing score alike: %+v", with.Risk)
	}

	vm = rebootStatus(t, causeNoPlugin, nil)
	var items []component.MenuItem
	for _, it := range vm.Menu.Items {
		if it.Label != "Auto Updates" {
			items = append(items, it)
		}
	}
	vm.Menu.Items = items
	if out := plain80(t, vm); !strings.Contains(out, title+"   # Install dnf-plugins-core.\n\n") {
		t.Errorf("no Auto Updates item: drawn\n%s", out)
	}
}

// TestRebootMenuOrder: with all four callouts, the sshd CVE warning, the
// CVE count's, this one, then end of support.
func TestRebootMenuOrder(t *testing.T) {
	vm := rebootStatus(t, causeUnread, saved(cveResult(12)))
	vm.Alert = &screen.Alert{Title: output.AlertCVE, Fix: output.AlertFix, Item: screen.SSHTitle}
	vm.Notice = screen.EndOfSupport{Release: "Debian 13", Date: "2028-06-30", Upgrade: "Debian 14"}.Alert()
	out := plain80(t, vm)
	last := -1
	for _, w := range []string{"# Warning: CVE-2026-123158", "# Warning: 12 CVEs fixed by updates", "# Warning: Pending reboot status unknown", "# Warning: Debian 13 support ends"} {
		i := strings.Index(out, w)
		if i <= last {
			t.Fatalf("%q at %d, after %d: drawn\n%s", w, i, last, out)
		}
		last = i
	}
}
