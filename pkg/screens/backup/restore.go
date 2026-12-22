package backup

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/restore"
	hostbackup "github.com/abbott/hardn/pkg/host/backup"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/screens/screenkit"
	sshscreen "github.com/abbott/hardn/pkg/screens/ssh"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/flow"
	"github.com/abbott/hardn/pkg/ui/nav"
	"github.com/abbott/hardn/pkg/ui/screen"
)

// restore puts run m's files back (pkg/engine/controls/restore), as any
// change goes: planned first, its refusal said before anything is asked, and
// so is a run whose files are all as they were; then the review, the plan
// from a fresh reading, the question, the apply. A plan that could lock the
// user out asks for the hostname typed, and says so in the question's place
// where it can't be read (screenkit.Hostname), as the SSH screen does.
func (r *runner) restore(ctx context.Context, m hostbackup.Manifest, run screen.BackupRun) error {
	var found restore.Found
	files := restore.Files{Dir: filepath.Dir(m.Dir), Run: filepath.Base(m.Dir), Getenv: r.o.Getenv, Found: &found}
	cfg := *r.o.Config
	p, err := r.o.NewEngine(func(engine.Event) {}).Plan(ctx, []engine.Control{files}, &cfg)
	switch {
	case err != nil && ctx.Err() != nil:
		return err
	case err != nil:
		return r.say(screenkit.RefusalWords(err))()
	case len(p.Refused) > 0:
		return r.say(screenkit.RefusalWords(p.Refused[0]))()
	case p.Empty():
		return r.s.Say(component.Messages{{Text: screen.BackupSame}})()
	}
	if p.Risk == engine.RiskLockout && !r.o.DryRun {
		if _, _, err := screenkit.Hostname(ctx, r.o.System); err != nil {
			return r.s.CantConfirm(err)
		}
	}
	review := func() flow.Review {
		v := screen.BackupRestore{Run: run, Left: found.Left}
		if s := found.SSH; s != nil {
			v.Settings = sshscreen.Restored(s.Before, s.After)
		}
		out := v.Review()
		if p.Risk == engine.RiskLockout && p.Facts.Platform.Variant == detect.VariantRaspiOS {
			out.Notice = &flow.Notice{Callout: component.Callout{Kind: component.MessageInfo, Body: []string{screen.SSHPiLockout}}}
		}
		return out
	}
	var phraseErr error
	confirm := func(p flow.Plan) flow.Confirm {
		c := flow.Confirm{Question: screen.BackupRestoreAsk}
		if p.Typed() {
			c.Label = screenkit.TypeTheHostname
			c.Phrase, c.Short, phraseErr = screenkit.Hostname(ctx, r.o.System)
		}
		return c
	}
	err = r.s.Change(ctx, screenkit.Change{
		Step:     screen.BackupRestore{}.Step(),
		Flow:     flow.Flow{Review: review, Confirm: confirm},
		Controls: func(*config.Config) []engine.Control { return []engine.Control{files} },
	})
	if phraseErr != nil && errors.Is(err, nav.ErrPhrase) {
		return r.s.CantConfirm(phraseErr)
	}
	return err
}
