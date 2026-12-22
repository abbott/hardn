package dns

import (
	"context"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	hostdns "github.com/abbott/hardn/pkg/host/dns"
	"github.com/abbott/hardn/pkg/host/revert"
)

// The ids of the changes Restore makes.
const (
	changeRestore = ID + "/restore/"
	changeReload  = ID + "/reload"
)

// restoreIDs are the last part of a restored file's change id.
var restoreIDs = map[string]string{hostdns.ResolvConf: "resolv.conf", hostdns.DropIn: "resolved", hostdns.UDHCPCConf: "udhcpc"}

// Restore plans fs, a backup run's DNS files, put back
// (pkg/engine/controls/restore); for hardn's systemd-resolved drop-in, then
// resolved reloaded, which must show the drop-in's servers where the run has
// one (hostdns.Loaded). It refuses a host whose DNS another program manages
// now, or is not read, as a change of the nameservers does (refusal), and a
// drop-in while systemd-resolved does not run (steps.NotRunning): nothing
// would read it.
func Restore(ctx context.Context, sys host.System, in engine.Input, fs []steps.Restored) ([]engine.Change, error) {
	s, err := hostdns.Read(ctx, sys, in.Facts)
	if err == nil {
		err = s.Changeable()
	}
	if err != nil {
		return nil, refusal(s, nil, in.Config, err)
	}
	var cs []engine.Change
	var reload *engine.Change
	for _, f := range fs {
		name := f.Diff.Entry.Path
		f.ID, f.Control, f.ListedFor, f.Stage = changeRestore+restoreIDs[name], ID, ID, engine.StageFiles
		cs = append(cs, steps.RestoreFile(f))
		if name != hostdns.DropIn {
			continue
		}
		state, err := detect.SystemctlIsActive(ctx, sys, hostdns.ResolvedUnit)
		if err != nil || (detect.UnitState{Active: state}).IsActive() != detect.Yes {
			return nil, steps.NotRunning("systemd-resolved")
		}
		servers, check := hostdns.DropInServers(f.Diff.Copy)
		reload = &engine.Change{ID: changeReload, Summary: "Reload systemd-resolved", Title: "Reload systemd-resolved", Target: hostdns.ResolvedUnit,
			Commands: []string{host.FormatArgv(hostdns.ReloadArgv)}, Risk: engine.RiskServiceRestart, Stage: engine.StageReload,
			Resources: []string{ID}, After: []string{f.ID},
			Rollback: engine.Undo{Steps: []revert.Step{{Op: revert.OpRun, Argv: hostdns.StartArgv, Why: ID}}},
			Apply: func(ctx context.Context, sys host.System, _ engine.Run) (engine.Ran, error) {
				if _, err := sys.Run(ctx, hostdns.ReloadArgv[0], hostdns.ReloadArgv[1:]...); err != nil {
					return engine.Ran{}, err
				}
				if check {
					if err := hostdns.Loaded(ctx, sys, servers); err != nil {
						return engine.Ran{}, steps.NotReloaded(err)
					}
				}
				return engine.Ran{Detail: "systemd-resolved: reloaded"}, nil
			}}
	}
	if reload != nil {
		cs = append(cs, *reload)
	}
	return cs, nil
}

// Owns reports whether name is a file this control's changes write.
func Owns(name string) bool { return restoreIDs[name] != "" }
