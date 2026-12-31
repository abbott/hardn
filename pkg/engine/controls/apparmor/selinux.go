package apparmor

import (
	"context"
	"fmt"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/selinux"
)

// TitleSELinux is the row's label on a distribution that uses SELinux.
const TitleSELinux = "SELinux"

// SELinux's lines (the maintainer, 2026-12-31); DetailCantRead is the
// Unknown one, as AppArmor's.
const (
	DetailEnforcing              = "enforcing"                // Configured
	DetailPermissiveAfterRestart = "permissive after restart" // Partial: enforcing now
	DetailDisabledAfterRestart   = "disabled after restart"   // Partial: enforcing now
	DetailPermissive             = "permissive"               // Partial: logs, denies nothing
	DetailDisabled               = "disabled"                 // NotConfigured
)

// checkSELinux reads the mode SELinux runs in and, where it enforces, the
// one it starts in at the next boot: setenforce changes the first alone.
func checkSELinux(ctx context.Context, sys host.System) (engine.Status, error) {
	now, read, err := selinux.Now(ctx, sys)
	ev := []string{read}
	switch {
	case err != nil:
		return unread(ev, fmt.Errorf("apparmor: %w", err))
	case now == selinux.ModePermissive:
		return status(engine.Partial, DetailPermissive, ev), nil
	case now == selinux.ModeDisabled:
		return status(engine.NotConfigured, DetailDisabled, ev), nil
	}
	boot, lines, err := selinux.AtBoot(ctx, sys)
	ev = append(ev, lines...)
	switch {
	case err != nil:
		return unread(ev, fmt.Errorf("apparmor: %w", err))
	case boot == selinux.ModePermissive:
		return status(engine.Partial, DetailPermissiveAfterRestart, ev), nil
	case boot == selinux.ModeDisabled:
		return status(engine.Partial, DetailDisabledAfterRestart, ev), nil
	}
	return status(engine.Configured, DetailEnforcing, ev), nil
}
