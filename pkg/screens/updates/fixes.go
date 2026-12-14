package updates

import (
	"context"

	"github.com/abbott/hardn/pkg/ui/nav"
	"github.com/abbott/hardn/pkg/ui/screen"
)

// fixes is the CVE check's saved result as this draw shows it
// (Options.Fixes, on Facts at Now): the row and, with a list, the Security
// Fixes screen's view; nil, nil while checkCVEs is off.
func (r *runner) fixes(ctx context.Context, autoUpdates bool) (*screen.Fixes, *screen.SecurityFixes) {
	if r.o.Fixes == nil {
		return nil, nil
	}
	return r.o.Fixes(ctx, r.o.Facts, r.o.Now(), autoUpdates)
}

// showFixes is the Security fixes option: the Security Fixes screen, s
// as the Auto Updates screen read it, from a cleared screen (nav.Prompter.Sub);
// it reads and changes nothing, and has Return alone: 0 goes back to Auto
// Updates, q quits.
func (r *runner) showFixes(s screen.SecurityFixes) func() error {
	return func() error {
		return r.o.Prompter.Sub(func() nav.Screen {
			sub := s.SubMenu()
			return sub.Screen(r.o.Prompter.Ctx, nav.Menu{Exit: sub.Menu.Exit})
		})
	}
}
