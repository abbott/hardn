package header_test

import (
	"context"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/engine/header"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

// noSuchCommand is dnf 4.20's stderr with the plugin disabled
// (alma10-test-112).
const noSuchCommand = "No such command: needs-restarting. Please use /usr/bin/dnf --help\nIt could be a DNF plugin command, try: \"dnf install 'dnf-command(needs-restarting)'\"\n"

// TestRebootUnknownKind: every unknown says its kind (the maintainer,
// 2026-12-14). Passing: another dnf holding dnf's lock (exit 200), the
// read cancelled. Lasting: dnf without needs-restarting, the plugin
// missing only where rpm says dnf-plugins-core is not installed; with it
// installed (the plugin disabled) or rpm's answer not clear, not read; a
// distribution with no source; anything else not read or not recognised,
// the kernel's files among them, and os-release not read. A lasting cause
// beside a passing one is lasting. The own-lock timeout is
// TestRebootDnfLock's.
func TestRebootUnknownKind(t *testing.T) {
	deb, alp, rocky := debian13(), alpine324(), rocky102()
	other := deb
	other.facts.OS = detect.OSRelease{ID: "arch", PrettyName: "Arch Linux"}
	other.facts.Platform = detect.Platform{Distro: detect.DistroOther, Support: detect.Unlisted}
	noOS := deb
	noOS.facts.OS = detect.OSRelease{Err: fmt.Errorf("detect: os-release: %w", fs.ErrPermission)}
	noOS.facts.Platform = detect.Platform{Err: noOS.facts.OS.Err}
	alpContainer := alp.without("/lib/modules")
	alpContainer.facts.Container = detect.Container{Detected: detect.Yes, Signal: detect.DockerEnvFile, Manager: "docker"}
	noCommand := rocky.restartingAnswer(hostfake.Response{ExitCode: 1, Stderr: noSuchCommand})
	noPlugin := noCommand.pluginAnswer(pluginAbsent)
	disabled := noCommand.pluginAnswer(pluginInstalled)
	locked := rocky.restartingAnswer(hostfake.Response{ExitCode: 200})
	for _, c := range []struct {
		name string
		site site
		want header.UnknownKind
	}{
		{"dnf without needs-restarting", noPlugin, header.UnknownNoPlugin},
		{"dnf without needs-restarting, the release unreadable", noPlugin.denying(releaseFile), header.UnknownNoPlugin},
		{"dnf without needs-restarting, dnf-plugins-core installed", disabled, header.UnknownUnread},
		{"dnf without needs-restarting, rpm's answer in no form known", noCommand.pluginAnswer(hostfake.Response{Stderr: "error: rpmdb open failed\n", ExitCode: 1}), header.UnknownUnread},
		{"dnf without needs-restarting, rpm -q fails to start", noCommand.pluginAnswer(hostfake.Response{Err: fmt.Errorf("host: rpm: %w", host.ErrNotFound)}), header.UnknownUnread},
		{"another dnf holds dnf's lock", locked, header.UnknownPassing},
		{"another dnf holds dnf's lock, the release unreadable", locked.denying(releaseFile), header.UnknownUnread},
		{"needs-restarting exit 2", rocky.restartingAnswer(hostfake.Response{ExitCode: 2}), header.UnknownUnread},
		{"no dnf", rocky.restartingAnswer(hostfake.Response{Err: fmt.Errorf("host: dnf: %w", host.ErrNotFound)}), header.UnknownUnread},
		{"a distribution with no reboot check", other, header.UnknownNoCheck},
		{"os-release not read", noOS, header.UnknownUnread},
		{"Alpine in a container: no source applies", alpContainer, header.UnknownNoCheck},
		{"Debian: no /boot", deb.without("/boot"), header.UnknownUnread},
		{"Debian: /boot unreadable", deb.denying("/boot"), header.UnknownUnread},
		{"Debian: the release in no form known", deb.with(releaseFile, "\n"), header.UnknownUnread},
		{"Alpine: the modules a file", alp.without("/lib/modules").with("/lib/modules/6.12.40-0-lts", ""), header.UnknownUnread},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := read(t, c.site).Reboot
			if r.Pending != detect.Unknown || r.Unknown != c.want || r.Unknown.Lasting() != (c.want != header.UnknownPassing) {
				t.Errorf("reboot %v, kind %d (%v), want Unknown, kind %d", r.Pending, r.Unknown, r.Err, c.want)
			}
		})
	}

	if r := read(t, disabled).Reboot; !strings.Contains(r.Err.Error(), "the needs-restarting command is missing although dnf-plugins-core is installed") {
		t.Errorf("dnf-plugins-core installed: %v, want the command missing although it is installed", r.Err)
	}

	s := debian13()
	sys, _ := s.build()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := header.Read(ctx, sys, s.facts).Reboot; r.Pending != detect.Unknown || r.Unknown != header.UnknownPassing || r.Unknown.Lasting() {
		t.Errorf("cancelled: %v, kind %d, want Unknown, passing", r.Pending, r.Unknown)
	}
}

// cancelAfter is a System that cancels its read once argv has run.
type cancelAfter struct {
	host.System
	argv   []string
	cancel context.CancelFunc
}

func (c cancelAfter) Run(ctx context.Context, name string, args ...string) (host.Result, error) {
	res, err := c.System.Run(ctx, name, args...)
	if slices.Equal(append([]string{name}, args...), c.argv) {
		c.cancel()
	}
	return res, err
}

// TestRebootCancelledKeepsLasting: a read cancelled after a lasting cause
// the user can act on was established keeps it: the plugin missing, rpm
// having answered before the cancel; no source for the distribution
// (Alpine in a container). A cause read after the cancel, or none, is
// passing (TestRebootUnknownKind).
func TestRebootCancelledKeepsLasting(t *testing.T) {
	header.ForgetRestarting()
	defer header.ForgetRestarting()
	s := rocky102().restartingAnswer(hostfake.Response{ExitCode: 1, Stderr: noSuchCommand}).pluginAnswer(pluginAbsent)
	sys, _ := s.build()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := header.Read(ctx, cancelAfter{System: sys, argv: []string{"rpm", "-q", header.PluginPackage}, cancel: cancel}, s.facts).Reboot
	if ctx.Err() == nil || r.Pending != detect.Unknown || r.Unknown != header.UnknownNoPlugin {
		t.Errorf("cancelled after rpm said not installed: ctx %v, %v, kind %d (%v), want Unknown, the plugin missing", ctx.Err(), r.Pending, r.Unknown, r.Err)
	}

	alp := alpine324().without("/lib/modules")
	alp.facts.Container = detect.Container{Detected: detect.Yes, Signal: detect.DockerEnvFile, Manager: "docker"}
	asys, _ := alp.build()
	actx, acancel := context.WithCancel(context.Background())
	acancel()
	if r := header.Read(actx, asys, alp.facts).Reboot; r.Pending != detect.Unknown || r.Unknown != header.UnknownNoCheck {
		t.Errorf("Alpine in a container, cancelled: %v, kind %d, want Unknown, no check", r.Pending, r.Unknown)
	}
}
