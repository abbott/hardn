package timesync

import (
	"context"
	"path"
	"strings"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	tshost "github.com/abbott/hardn/pkg/host/timesync"
)

// Restore plans fs, a backup run's files of the time service, put back
// (pkg/engine/controls/restore), then the service restarted, which reads
// them. It refuses a run whose files are another service's than the one that
// keeps the host's time now, or whose service does not run: nothing would
// read them (steps.NotRunning); and a file that is not hardn's where hardn's
// own goes (outside).
func Restore(ctx context.Context, sys host.System, in engine.Input, fs []steps.Restored) ([]engine.Change, error) {
	h := tshost.Read(ctx, sys, in.Facts)
	var cs []engine.Change
	for _, f := range fs {
		name := f.Diff.Entry.Path
		if s := ownerOf(name); h.Service != s || h.Running != detect.Yes {
			return nil, steps.NotRunning(serviceWords(s))
		}
		if own := name == tshost.TimesyncdDropIn || name == tshost.ChronySources; own && f.Diff.Now.File != nil && !strings.HasPrefix(string(f.Diff.Current), tshost.Header) {
			return nil, outside(name)
		}
		f.ID, f.Control, f.ListedFor, f.Stage = ChangeEdit+path.Base(name), ID, ID, engine.StageFiles
		cs = append(cs, steps.RestoreFile(f))
	}
	c, err := steps.RestartRestored(ID, ChangeRestart, serviceWords(h.Service), in.Facts, h.Unit, h.RC, steps.IDs(cs))
	if err != nil {
		return nil, err
	}
	return append(cs, c), nil
}

// Owns reports whether name is a file this control's changes write.
func Owns(name string) bool { return ownerOf(name) != tshost.NoService }

// ownerOf is the service that reads name, a file this control's changes
// write; NoService for any other.
func ownerOf(name string) tshost.Service {
	switch {
	case name == tshost.ChronyConfDebian, name == tshost.ChronyConfEL, strings.HasPrefix(name, tshost.SourcesDir+"/"):
		return tshost.Chrony
	case name == tshost.TimesyncdDropIn:
		return tshost.Timesyncd
	case name == tshost.ConfD:
		return tshost.Busybox
	}
	return tshost.NoService
}

// serviceWords is s as a restart's title names it.
func serviceWords(s tshost.Service) string {
	if s == tshost.Busybox {
		return "ntpd"
	}
	return s.String()
}
