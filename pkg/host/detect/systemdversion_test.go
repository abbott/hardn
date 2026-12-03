package detect_test

import (
	"context"
	"testing"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

// TestParseSystemdVersion: the number on the first line of systemctl
// --version, as Ubuntu, Debian and RHEL print it; anything else is 0.
func TestParseSystemdVersion(t *testing.T) {
	for line, want := range map[string]int{
		"systemd 249 (249.11-0ubuntu3.23)":  249,
		"systemd 252 (252.33-1~deb12u1)":    252,
		"systemd 252 (252-46.el9_5.2)":      252,
		"systemd 257":                       257,
		"":                                  0,
		"systemd":                           0,
		"systemd two (2.0)":                 0,
		"systemd 0":                         0,
		"systemd -1":                        0,
		"udev 249":                          0,
		"Usage: systemctl [OPTIONS...] ...": 0,
	} {
		if got := detect.ParseSystemdVersion(line); got != want {
			t.Errorf("%q: %d, want %d", line, got, want)
		}
	}
}

// TestReadSystemdVersion: systemctl's answer, or 0 when it fails or is not
// scripted (a fake that predates the question).
func TestReadSystemdVersion(t *testing.T) {
	ctx := context.Background()
	f := hostfake.New(host.Options{})
	f.Respond(hostfake.Response{Stdout: "systemd 249 (249.11-0ubuntu3.23)\n+PAM +AUDIT\n"}, "systemctl", "--version")
	if got := detect.ReadSystemdVersion(ctx, f); got != 249 {
		t.Errorf("got %d, want 249", got)
	}
	f = hostfake.New(host.Options{})
	f.Respond(hostfake.Response{Stdout: "systemd 249\n", ExitCode: 1}, "systemctl", "--version")
	if got := detect.ReadSystemdVersion(ctx, f); got != 0 {
		t.Errorf("exit 1: got %d, want 0", got)
	}
	if got := detect.ReadSystemdVersion(ctx, hostfake.New(host.Options{})); got != 0 {
		t.Errorf("unscripted: got %d, want 0", got)
	}
}
