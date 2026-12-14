package updates

import (
	"context"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/header"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/packages"
)

// PluginPackage is dnf's package that brings its needs-restarting
// command, which the pending-reboot check runs on dnf's family
// (pkg/engine/header). Without it whether a reboot is pending is not read,
// on every start: the main menu warns, and the Auto Updates screen offers
// its install, Reboot check (the maintainer, 2026-12-14), only where the
// header's rpm -q says it is not installed (header.UnknownNoPlugin), the
// same read planPlugin's packages.PlanInstall makes, so the option is
// never offered with nothing to install.
const PluginPackage = header.PluginPackage

// planPlugin is AutoPlugin's plan: PluginPackage's install, as
// dnf-automatic's install is planned (planDnfOn): packages.PlanInstall,
// which only reads, simulated first, one change with RiskPackageInstall
// and its undo journaled; a simulation that would upgrade, remove or
// replace another package, or bring a kernel, a refusal in
// dnfInstallWords' words, before anything changes. Nothing where it is
// installed. A host dnf does not manage is packages.ToolFor's refusal.
func planPlugin(ctx context.Context, sys host.System, f detect.Facts) ([]engine.Change, error) {
	tool, err := packages.ToolFor(f)
	switch {
	case err != nil:
		return nil, steps.PackageToolRefusal(err)
	case tool != packages.Dnf:
		return nil, steps.PackageToolRefusal(packages.ErrNoTool)
	}
	p, err := packages.PlanInstall(ctx, sys, packages.Dnf, PluginPackage)
	if err != nil {
		return nil, dnfInstallWords(PluginPackage, err)
	}
	if p.Empty() {
		return nil, nil
	}
	return []engine.Change{dnfPackageChange(ChangePlugin, p)}, nil
}
