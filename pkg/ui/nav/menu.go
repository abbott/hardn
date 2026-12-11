package nav

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/keys"
	"github.com/abbott/hardn/pkg/ui/term"
	"github.com/abbott/hardn/pkg/ui/theme"
)

// Option is one choice of a Menu: the item the menu shows and the action
// that choosing it runs. The item stays plain data, as every view-model
// is; the action lives here, beside it, so that one list holds both.
type Option struct {
	Item component.MenuItem
	// Action runs when the item is chosen. A sub-menu's action runs its
	// own screen (Run) and returns when the user goes back from it.
	Action func() error
	// Refusal, when set, is asked each time the item is chosen, before
	// Action: a reason other than "" refuses the line under the prompt as
	// a line no item takes is refused (Refuse), and the prompt is asked
	// again, Action not run and the screen not drawn again. It is for an
	// item that the session, not the item, rules out, such as the main
	// menu's User Management under plan only (pkg/menu): the item stays
	// shown and its key in the hint, where a disabled one is left out.
	Refusal func() string
}

// Menu is a menu bound to its actions. Its one list of options gives the
// items it shows (View), the inputs its prompt accepts and their hint
// (Accepts), and the action each input runs (Choose), so that no input
// reaches an action the menu does not show and no item it shows lacks
// one (see the package doc).
type Menu struct {
	// Options are the numbered items, in order; each key is a whole
	// number from 1 (Check).
	Options []Option
	// Exit is the Exit or Return item shown after the options, such as
	// Figma's "0) Exit" on the main menu and "0) Return" on a sub-menu.
	// Its key is 0, which goes back at every prompt; at the top level
	// that exits. With no label it is not shown, and 0 still goes back.
	Exit component.MenuItem
}

// View returns the menu's view-model, which a screen renders.
func (m Menu) View() component.Menu {
	items := make([]component.MenuItem, len(m.Options))
	for i, o := range m.Options {
		items[i] = o.Item
	}
	return component.Menu{Items: items, Exit: m.Exit}
}

// Accepts returns the inputs the menu's prompt accepts, from which its
// hint is generated: the key of each item shown that can be chosen and
// the exit item's (component.Menu.Bindings), then 0 and q
// (keys.Navigation), as "0-10 or q", where 0 is shown once, as the exit
// item's. A disabled item's key is left out, so the hint lists only what
// is accepted ("0-2, 4-10 or q"); typed anyway, it is answered with the
// item's being unavailable.
func (m Menu) Accepts() keys.Set {
	return append(m.View().Bindings(), keys.Navigation()...)
}

// Check returns nil when m keeps the grammar, and else an error wrapping
// ErrMenu that names the first item breaking it:
//   - every item shown has a key that is a whole number from 1, written
//     as such ("1", not "01" or " 1"), and no other item has it: digits
//     select, each one item;
//   - every item shown that is not disabled has an Action;
//   - an exit item shown has the key 0.
//
// An item that is not shown (component.MenuItem.Shown: no label, or one
// that is only escape sequences or invisible) accepts nothing, so it is
// not checked. Choose and Run check the menu before they write anything.
func (m Menu) Check() error {
	seen := map[string]bool{}
	for i, o := range m.Options {
		it := o.Item
		if !it.Shown() {
			continue
		}
		n, err := strconv.Atoi(it.Key)
		switch {
		case err != nil || n < 1 || strconv.Itoa(n) != it.Key:
			return fmt.Errorf("%w: item %d, %q, has the key %q, not a whole number from 1", ErrMenu, i+1, it.Label, it.Key)
		case seen[it.Key]:
			return fmt.Errorf("%w: item %d, %q, has the key %s, as an item before it does", ErrMenu, i+1, it.Label, it.Key)
		case !it.Disabled && o.Action == nil:
			return fmt.Errorf("%w: item %d, %q, has no action", ErrMenu, i+1, it.Label)
		}
		seen[it.Key] = true
	}
	if m.Exit.Shown() && m.Exit.Key != "0" {
		return fmt.Errorf("%w: the exit item, %q, has the key %q, not 0", ErrMenu, m.Exit.Label, m.Exit.Key)
	}
	return nil
}

// resolve returns the index of the option that line chooses, or ErrBack,
// ErrQuit or the refusal to write. Past the navigation inputs, among them
// 0, the exit item's key, it matches the line against the item bindings
// Accepts generates the hint from, so the menu accepts exactly what its
// hint shows. m has passed Check.
func (m Menu) resolve(line string) (int, error) {
	if err := Navigate(line); err != nil {
		return -1, err
	}
	typed := strings.TrimSpace(line)
	shown := func(it component.MenuItem) bool { return it.Shown() && it.Key == typed }
	if _, ok := m.View().Bindings().Match(typed); ok {
		for i, o := range m.Options {
			if !shown(o.Item) || o.Item.Disabled {
				continue
			}
			if o.Refusal != nil {
				if why := o.Refusal(); why != "" {
					return -1, Refuse(why)
				}
			}
			return i, nil
		}
	}
	for _, o := range m.Options {
		if shown(o.Item) && o.Item.Disabled {
			return -1, Refuse(fmt.Sprintf(unavailable, strings.TrimSpace(o.Item.Label)))
		}
	}
	return -1, Refuse(InvalidOption)
}

// Choose asks label, such as "Option", as a PromptLine
// whose hint is generated from Accepts, and returns the option chosen;
// the caller runs its Action, or Run does. It returns ErrBack for 0 and
// ErrQuit for q, and asks again for any other line, b included: "Invalid
// option", that a disabled item is unavailable, or an item's Refusal. A
// menu that fails Check returns its error before anything is written.
// Where stdin and stdout are a terminal, the choice is read key by key
// (prompt.Reader.AskChoice), so a key no answer has, such as an arrow,
// shows nothing.
func (p Prompter) Choose(m Menu, label string) (Option, error) {
	if err := m.Check(); err != nil {
		return Option{}, err
	}
	question := component.PromptLine{Label: label, Accepts: m.Accepts()}.Render(p.Ctx)
	var chosen Option
	err := p.ask(question, InvalidOption, true, func(line string) error {
		i, err := m.resolve(line)
		if err == nil {
			chosen = m.Options[i]
		}
		return err
	})
	return chosen, err
}

// Screen is one drawing of a menu screen.
type Screen struct {
	// Above is what the screen shows above the menu, rendered: on the
	// main menu, the header, the status rows and the menu heading. Empty
	// shows the menu alone.
	Above string
	// Menu is the screen's menu, rendered under Above and asked.
	Menu Menu
	// Label is the prompt's question, such as "Option".
	Label string
	// Compact lays the menu out in two columns (component.Menu.Compact),
	// on the line under Above, with no blank line between them, as the
	// main menu's compact form does on a short terminal (pkg/ui/screen).
	Compact bool
	// Drawn, where set, is called once the screen is written and before its
	// prompt asks, each time Run draws it: the main menu clears the change
	// journal's notice it has now shown.
	Drawn func()
}

// Run shows a menu screen and runs what the user chooses until they go
// back or quit. Each round it calls draw, so that the screen shows the
// state the last action left, and writes Above, theme.SectionGap blank
// lines and the menu, or with Compact set the menu in two columns on the
// line under Above, then theme.PromptGap blank lines; then it asks (Choose)
// and runs the option's Action. The next round draws the screen again
// under what the action wrote, clearing nothing (brief 1C: never wipe a
// result); only a sub-menu, run with Sub, clears, as it opens and as the
// user goes back from it. A line the prompt refuses does not draw the
// screen again.
//
// Once any prompt has been asked (prompt.Reader.Asked), something stands
// above the drawing: the answer that opened this menu, for a sub-menu, or
// the last round's answer and what its action wrote. Run then writes
// theme.SectionGap blank lines before the drawing, so that the screen
// keeps the system's rhythm between blocks; only the first drawing of a
// run, with nothing above it, starts at once. An action starts on the
// line under the answer that chose it, so one that writes, such as a
// result Message or a flow's first step, writes theme.SectionGap blank
// lines first, as Run does; a sub-menu's Run does so itself, under the
// clear Sub writes.
//
// Run returns nil when the user goes back with 0: the caller returns
// to the screen above, and at the top level exits. It returns ErrQuit
// when they quit with q, or when an action returns it, so that q quits
// from any depth. An action that returns ErrBack, such as a flow left at
// its first step, returns to this menu. Any other error from an action,
// the prompt or the writer ends Run with that error.
func (p Prompter) Run(draw func() Screen) error {
	for {
		s := draw()
		if err := s.Menu.Check(); err != nil {
			return err
		}
		view := s.Menu.View()
		view.Compact = s.Compact
		var parts []string
		for _, part := range []string{s.Above, view.Render(p.Ctx)} {
			if part != "" {
				parts = append(parts, part)
			}
		}
		var out string
		if p.In.Asked() {
			out = strings.Repeat("\n", theme.SectionGap)
		}
		if len(parts) > 0 {
			sep := strings.Repeat("\n", theme.SectionGap+1)
			if s.Compact {
				sep = "\n"
			}
			out += strings.Join(parts, sep) + strings.Repeat("\n", theme.PromptGap+1)
		}
		if out != "" {
			if _, err := io.WriteString(p.Out, out); err != nil {
				return fmt.Errorf("nav: write: %w", err)
			}
		}
		if s.Drawn != nil {
			s.Drawn()
		}
		opt, err := p.Choose(s.Menu, s.Label)
		switch {
		case errors.Is(err, ErrBack):
			return nil
		case err != nil:
			return err
		}
		if err := opt.Action(); err != nil && !errors.Is(err, ErrBack) {
			return err
		}
	}
}

// Sub runs a sub-menu, an action of another menu that shows a menu of its
// own: Run(draw) from a cleared screen (Open), so that the sub-menu, and
// the menu it came from once the user goes back with 0, starts at the top
// of the screen, as the main menu's items do (the maintainer,
// 2026-11-16). A question flow and its result are no sub-menu: they come
// under the menu that started them, and Run's redraw after an action
// clears nothing.
func (p Prompter) Sub(draw func() Screen) error {
	return p.Open(func() error { return p.Run(draw) })
}

// Open runs run, a sub-menu's screen, from a cleared screen on a terminal
// (clearTop), and clears again when it returns nil or ErrBack, the user
// gone back, so that the menu above is drawn again at the top; it returns
// what run returned. ErrQuit and any other error clear nothing: the main
// menu's end clears for q. Off a terminal (term.Env.Plain) nothing is
// cleared. Use Sub where run is a Run of its own.
func (p Prompter) Open(run func() error) error {
	p.clearTop()
	err := run()
	if err == nil || errors.Is(err, ErrBack) {
		p.clearTop()
	}
	return err
}

// clearTop clears the screen (term.Env.Clear) on the stream Out forwards
// to (term.Stream), then writes the blank lines that leave theme.TopRows
// of them above the next drawing, less the theme.SectionGap Run writes
// itself once a prompt has been asked. It measures the terminal through
// Terminal when set. On a Plain Env it writes nothing.
func (p Prompter) clearTop() {
	env := p.Ctx.Env
	if p.Terminal != nil {
		env = p.Terminal()
	}
	if env.Plain {
		return
	}
	own := 0
	if p.In != nil && p.In.Asked() {
		own = theme.SectionGap
	}
	_ = env.Clear(term.Stream(p.Out))
	_, _ = io.WriteString(p.Out, strings.Repeat("\n", max(0, theme.TopRows-own)))
}
