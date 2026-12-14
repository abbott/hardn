package output

import (
	"slices"
	"strings"
	"time"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/header"
	"github.com/abbott/hardn/pkg/engine/risk"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/ui/screen"
)

// MainMenuOf is base with the blocks the status model owns filled from one
// reading of a host (refactor plan Phase 4, next/p4-vmcheck): the header,
// the distribution's bar and the host block from the header probe's h
// (HeaderViewOf, with base's version), the risk summary and the status
// rows, and the rows of what has a problem, from Engine.Check's reports
// and their risk level l (StatusViewOf), and the alert from l (AlertOf),
// whose factors are then no line under a row, and the warning of a
// pending reboot not read (RebootAlertOf). base keeps its menu items,
// heading, mode and prompt, which are not the status model's: the
// gallery's status hosts pass the mock's,
// screen.MainMenuFixture, and internal/tools/p4status the mock with the
// items hardn's main menu draws on the host (pkg/screens/mainmenu's
// MenuOf). Both draw the status blocks with it, so those cannot differ. It
// is pure.
func MainMenuOf(base screen.MainMenu, h header.Header, reports []engine.Report, l risk.Level) screen.MainMenu {
	hv := HeaderViewOf(base.Header.Version, h)
	alert, rest := AlertOf(l)
	sv := StatusViewOf(reports, rest)
	base.Header, base.Context, base.Host = hv.Header, hv.Context, hv.Host
	base.Risk, base.Status, base.Info, base.Alert = sv.Risk, sv.Status, sv.Info, alert
	base.Reboot = RebootAlertOf(h)
	return base
}

// RebootAlertOf is the main menu's warning of a pending reboot not read
// for a lasting cause (the maintainer, 2026-12-14), nil for none: where
// risk.RebootFactor costs a reboot not established, so that the warning
// and the cost are one rule; a passing unknown, a reboot pending (the
// host block's line) and the kernel read as the host's have none. Its
// second line by cause: dnf-plugins-core missing, routed to Auto Updates;
// no reboot check for the distribution, named as the header names it
// (h.OS.Name); else the log. A distribution with no name has no words of
// its own and takes the log's. It is pure.
func RebootAlertOf(h header.Header) *screen.Alert {
	cause, ok := rebootCause(h)
	if !ok {
		return nil
	}
	return screen.RebootAlert(cause, h.OS.Name)
}

// rebootCause is the cause RebootAlertOf words, and whether there is a
// warning at all.
func rebootCause(h header.Header) (screen.RebootCause, bool) {
	if f, ok := risk.RebootFactor(h.Reboot); !ok || f.Established {
		return 0, false
	}
	switch {
	case h.Reboot.Unknown == header.UnknownNoPlugin:
		return screen.RebootNoPlugin, true
	case h.Reboot.Unknown == header.UnknownNoCheck && screen.RebootAlert(screen.RebootNoCheck, h.OS.Name) != nil:
		return screen.RebootNoCheck, true
	}
	return screen.RebootUnread, true
}

// RebootLogOf is the line hardn's log takes where the main menu's warning
// sends the user there (screen.RebootUnread): why the pending reboot was
// not read, h.Reboot.Err on one line; "" for any other cause, or none. It
// is not screen text. It is pure.
func RebootLogOf(h header.Header) string {
	if cause, ok := rebootCause(h); !ok || cause != screen.RebootUnread || h.Reboot.Err == nil {
		return ""
	}
	return "pending reboot not read: " + strings.ReplaceAll(h.Reboot.Err.Error(), "\n", "; ")
}

// The CVE alert's words (the maintainer, 2026-11-08).
const (
	AlertCVE = screen.CVEUnfixed
	AlertFix = "Upgrade openssh."
)

// alertKinds are the factors the main menu raises as its alert: an sshd
// that lacks CVE-2026-123158's fix, established, whether anyone can log
// in (risk.KindPasswordBypass), no account is exposed yet
// (risk.KindSSHDUnfixed) or no password path to it is established
// (risk.KindUnfixedLatent). Whether sshd has the fix not established
// (risk.KindFixUnknown) stays a muted line under SSH Auth: an alert is for
// a fact hardn established.
var alertKinds = []risk.Kind{risk.KindPasswordBypass, risk.KindSSHDUnfixed, risk.KindUnfixedLatent}

// AlertOf is the main menu's alert from l, nil for none, and l without
// the factors it raises, so that each is drawn once: the CVE's, its fix
// and the route to SSH Login, where item 5 upgrades openssh. The level,
// its band and glosses are l's; only the factors differ. SSH Login's rows
// take l without them too, its screen raising its own alert
// (pkg/screens/ssh, the maintainer, 2026-11-09). It is pure.
func AlertOf(l risk.Level) (*screen.Alert, risk.Level) {
	var alert *screen.Alert
	rest := l
	rest.Factors = nil
	for _, f := range l.Factors {
		if slices.Contains(alertKinds, f.Kind) {
			alert = &screen.Alert{Title: AlertCVE, Fix: AlertFix, Item: screen.SSHTitle}
			continue
		}
		rest.Factors = append(rest.Factors, f)
	}
	return alert, rest
}

// NoticeOf is the main menu's end-of-support notice for the platform p on
// the day today, the host's clock; nil for none (_internal/docs/engineering/engine/gallery-eol.md,
// adopted 2026-11-13): from detect.EndNear days before the release's last
// day of support, and after it for good, at every support level. A release
// with no matrix row or no date (Proxmox VE 9) has none. On a release the
// engine's gate refuses to change (refuseApply: any level but Supported
// and Best effort) it says so. It is a notice alone: nothing hardn does
// follows from it. Its words are hardn's own, detect's name and the
// matrix's version and date, never the host's text. On TrueNAS it is
// TrueNAS's notice instead, on every day: the engine refuses every change
// there (design-custom-distros.md, decision 1 (a)), and Debian's upgrade
// is TrueNAS's to make. It is pure.
func NoticeOf(p detect.Platform, today time.Time) *screen.Alert {
	if p.Variant == detect.VariantTrueNAS {
		return screen.TrueNAS()
	}
	end := p.End(today)
	if !end.Due() {
		return nil
	}
	e := screen.EndOfSupport{
		Release: p.Distro.Name() + " " + p.Version,
		Date:    end.Words,
		Ended:   end.State == detect.Ended,
		Refused: p.Support != detect.Supported && p.Support != detect.BestEffort,
	}
	if r, ok := p.Upgrade(); ok {
		e.Upgrade = r.Distro.Name() + " " + r.Version
	}
	return e.Alert()
}
