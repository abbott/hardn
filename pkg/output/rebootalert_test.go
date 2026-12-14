package output_test

import (
	"errors"
	"testing"

	"github.com/abbott/hardn/pkg/engine/header"
	"github.com/abbott/hardn/pkg/engine/risk"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/output"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/screen"
)

// TestRebootAlertOf: the main menu's warning of a pending reboot not read
// follows the reboot factor (risk.RebootFactor): one for each lasting
// cause, in the maintainer's words (2026-12-14); none for a passing
// unknown, a reboot pending or none, or inside a container; and
// MainMenuOf draws it in MainMenu.Reboot while the host block draws no
// line for it.
func TestRebootAlertOf(t *testing.T) {
	const title = "Pending reboot status unknown"
	unknown := func(k header.UnknownKind, name string) header.Header {
		return header.Header{OS: header.OS{Name: name}, Reboot: header.Reboot{Pending: detect.Unknown, Unknown: k}}
	}
	for _, tc := range []struct {
		name string
		h    header.Header
		want *screen.Alert
	}{
		{"the plugin missing", unknown(header.UnknownNoPlugin, "Rocky Linux"), &screen.Alert{Title: title, Fix: "Install dnf-plugins-core.", Item: "Auto Updates"}},
		{"no reboot check", unknown(header.UnknownNoCheck, "Arch Linux"), &screen.Alert{Title: title, Fix: "Not supported on Arch Linux."}},
		{"no reboot check, no name", unknown(header.UnknownNoCheck, ""), &screen.Alert{Title: title, Fix: "See /var/log/hardn.log."}},
		{"not read", unknown(header.UnknownUnread, "Debian"), &screen.Alert{Title: title, Fix: "See /var/log/hardn.log."}},
		{"the zero header", header.Header{}, &screen.Alert{Title: title, Fix: "See /var/log/hardn.log."}},
		{"passing", unknown(header.UnknownPassing, "Rocky Linux"), nil},
		{"pending", header.Header{Reboot: header.Reboot{Pending: detect.Yes}}, nil},
		{"none pending", header.Header{Reboot: header.Reboot{Pending: detect.No}}, nil},
		{"container: the plugin missing", header.Header{Reboot: header.Reboot{Pending: detect.Unknown, Unknown: header.UnknownNoPlugin, HostKernel: true}}, nil},
	} {
		got := output.RebootAlertOf(tc.h)
		if (got == nil) != (tc.want == nil) || got != nil && *got != *tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
		vm := output.MainMenuOf(screen.MainMenu{}, tc.h, nil, risk.Assess(nil, tc.h))
		if (vm.Reboot == nil) != (tc.want == nil) || (vm.Host.Reboot == component.RebootPending) != (tc.h.Reboot.Pending == detect.Yes) {
			t.Errorf("%s: MainMenuOf: warning %+v, host block %v", tc.name, vm.Reboot, vm.Host.Reboot)
		}
	}
}

// TestRebootLogOf: the log's line is the reboot's error on one line, only
// where the warning sends the user to the log; none for another cause,
// for no warning, or with no error.
func TestRebootLogOf(t *testing.T) {
	err := errors.Join(errors.New("dnf needs-restarting -r: the needs-restarting command is missing although dnf-plugins-core is installed"), errors.New("second"))
	with := func(k header.UnknownKind, name string) header.Header {
		return header.Header{OS: header.OS{Name: name}, Reboot: header.Reboot{Pending: detect.Unknown, Unknown: k, Err: err}}
	}
	const want = "pending reboot not read: dnf needs-restarting -r: the needs-restarting command is missing although dnf-plugins-core is installed; second"
	for _, tc := range []struct {
		name string
		h    header.Header
		want string
	}{
		{"not read", with(header.UnknownUnread, "Rocky Linux"), want},
		{"no reboot check, no name", with(header.UnknownNoCheck, ""), want},
		{"not read, no error", header.Header{Reboot: header.Reboot{Pending: detect.Unknown}}, ""},
		{"the plugin missing", with(header.UnknownNoPlugin, "Rocky Linux"), ""},
		{"no reboot check", with(header.UnknownNoCheck, "Arch Linux"), ""},
		{"passing", with(header.UnknownPassing, "Rocky Linux"), ""},
		{"container", header.Header{Reboot: header.Reboot{Pending: detect.Unknown, HostKernel: true, Err: err}}, ""},
	} {
		if got := output.RebootLogOf(tc.h); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}
