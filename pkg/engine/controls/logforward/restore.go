package logforward

import (
	"context"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/logfwd"
)

// Restore plans f, a backup run's file of the logger, put back
// (pkg/engine/controls/restore), then the logger restarted, which reads its
// settings at start alone. rsyslog's file, where the run has one, is checked
// with rsyslogd -N1 once it is written, before the restart: a refusal is the
// change failed, and the engine puts the file back. It refuses a run whose
// file is another logger's than the host's, or, for rsyslog, one that does
// not run (steps.NotRunning), and a file that is not hardn's where hardn's
// goes (dropInBefore).
func Restore(ctx context.Context, sys host.System, in engine.Input, f steps.Restored) ([]engine.Change, error) {
	h := logfwd.Read(ctx, sys, in.Facts)
	own, words, unit, service := logfwd.Rsyslog, rsyslogService, rsyslogService, ""
	if f.Diff.Entry.Path == logfwd.ConfD {
		own, words, unit, service = logfwd.Busybox, "syslogd", "", logfwd.BusyboxService
	}
	if h.Logger != own {
		return nil, steps.NotRunning(words)
	}
	if own == logfwd.Rsyslog {
		state, err := detect.SystemctlIsActive(ctx, sys, unit)
		if err != nil || (detect.UnitState{Active: state}).IsActive() != detect.Yes {
			return nil, steps.NotRunning(words)
		}
		if _, err := dropInBefore(ctx, sys); err != nil {
			return nil, err
		}
	}
	f.ID, f.Control, f.ListedFor, f.Stage = ChangeFile, ID, ID, engine.StageFiles
	c := steps.RestoreFile(f)
	if own == logfwd.Rsyslog && f.Diff.Entry.File != nil {
		check := []string{"rsyslogd", "-N1"}
		c.Commands = []string{host.FormatArgv(check)}
		write := c.Apply
		c.Apply = func(ctx context.Context, sys host.System, run engine.Run) (engine.Ran, error) {
			ran, err := write(ctx, sys, run)
			if err != nil {
				return ran, err
			}
			if res, err := sys.Run(ctx, check[0], check[1:]...); err != nil {
				return ran, steps.Refuse(codeCheck, ErrCheckFailed, err, "rsyslogd refuses its settings with the backup's file: "+checkWords(res, err), "")
			}
			return ran, nil
		}
	}
	restart, err := steps.RestartRestored(ID, ChangeRestart, words, in.Facts, unit, service, []string{c.ID})
	if err != nil {
		return nil, err
	}
	return []engine.Change{c, restart}, nil
}

// Owns reports whether name is a file this control's changes write.
func Owns(name string) bool { return name == logfwd.DropIn || name == logfwd.ConfD }
