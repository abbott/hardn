// Package nav is hardn's navigation grammar (brief 1C): what each typed
// line does at a prompt, the same at every level, and the loops that ask
// until a line is accepted. Its inputs are data in pkg/ui/keys, read
// through pkg/ui/prompt and rendered by pkg/ui/component; nav binds each
// input to what it does.
//
// # The grammar
//
// Every input is a line, typed and confirmed with Enter (brief §2). A line
// is matched without the white space around it, and letters in any case
// (keys.Set.Match).
//
//   - Numbers select a menu's items.
//   - 0 goes back one level from any prompt (ErrBack). At the top level,
//     back exits: Run returns, and its caller ends hardn. On a menu 0 is
//     also the number of the Exit or Return item, shown as "0)". Back is
//     0 only, as origin/main, v0.3.2 and Figma have it: the maintainer
//     decided so on 2026-10-17, over brief 1C, which had b go back too
//     (P-25).
//   - q quits hardn from any prompt (ErrQuit): each level returns it to
//     the one above.
//   - A y/N question (Confirm) takes y or yes, n or no, and Enter alone
//     for its default, the capital in the hint.
//   - A typed confirmation (Typed) takes its phrase, such as the
//     hostname, exactly, case included. An Enter alone never confirms.
//   - A free-text question (Text) takes any other line, b among them.
//
// So 0 and q navigate wherever they are typed, as brief 1C and the
// refactor plan have it (the same at every level), and are never an
// answer: not a "no" at a y/N question, not a free-text value (a user
// named q cannot be typed in, P-25 (a)), nor a phrase (CheckPhrase
// refuses one). Any other line is the prompt's own: b is refused by a
// menu and a y/N question as any input they do not take, compared with
// the phrase by a typed confirmation, and a value of free text.
//
// Each prompt's hint is generated from what it accepts (keys.Set.Hint):
// the prompt's own inputs, then the navigation inputs, so that these end
// every hint alike: "[0-10 or q]" on the main menu, where 0 is the Exit
// item's number too, as Figma draws it, "[0-2 or q]" on a sub-menu,
// "[y/N, 0 or q]" for a y/N question, "[web-01, 0 or q]" for a typed
// confirmation and "[0 or q]" for free text (DEV-044, DEV-045; P-25 puts
// the free-text and typed forms, and how the navigation inputs are
// explained, to the maintainer).
//
// # Asking again
//
// A line a prompt does not accept is answered under the prompt by a failed
// component.InlineResult, ⨳ and the words in status.bad with no word for
// the kind (P-42, DEV-062), or by a warning one in status.warn when refused
// with Warn, then the prompt is asked again; the screen above is not drawn
// again (brief 1C: re-ask only that field, keeping context). The words are
// origin/main's "Invalid option. Please try again." on a menu, and P-25's
// for the rest: a disabled item's key says the item is unavailable, a y/N
// question says "Invalid answer", and so does a free-text question for the
// one line it refuses, one longer than prompt.MaxLine (which every prompt
// refuses with its own words); a typed confirmation says the line does not
// match exactly, and the prompt under it shows the phrase whole (Typed).
//
// Prompter.Ask is that loop. Other packages ask with it too: a form
// (pkg/ui/form) asks each field with it, hands each line to Navigate
// first, and refuses a value its validation rejects with RefuseFor, so a
// validation error shows under the prompt as every refused line does, a
// failure unless the validation refused with Warn.
//
// # Aborting
//
// The end of the input and Ctrl-C are returned as the reader reports them
// (prompt.ErrAborted): they abort hardn, exit 130 (prompt.ExitCode), and
// never go back. A script that runs out of answers must not unwind to the
// top as though the user had chosen to leave, and exit 0 there.
//
// # Menus bound to actions
//
// A Menu pairs each item it shows (component.MenuItem, plain data) with
// the action that choosing it runs (Option). The one list gives the items
// the menu renders, the inputs its prompt accepts and the action each
// runs, so no input reaches an action the menu does not show and no item
// it shows lacks one: origin/main's menus keep their options as data but
// dispatch with a separate switch, and hidden options stay selectable
// (_internal/docs/engineering/refactor/phase0/interaction.md §1 item 4). The pairing follows
// arch3's option ↔ action binding (refactor plan §6), as an idea; nothing
// was copied. A disabled item is shown, not accepted, and its key is left
// out of the hint (P-22). An item the session rules out for now is shown
// and in the hint, and refused as it is chosen, in its Refusal's words.
//
// # Writing and reading
//
// A Prompter holds the render context, the one line reader over stdin and
// the writer around stdout. It writes only to that writer and reads only
// through that reader; the reader discards typeahead before each prompt
// on a terminal (prompt.Reader.Ask).
//
// # Clears
//
// Run never clears: what an action wrote stays above the menu drawn
// again (brief 1C: never wipe a result). A sub-menu is opened with Sub
// (or Open), which clears the screen on a terminal as the sub-menu opens
// and again as the user goes back from it with 0, so that each menu
// starts at the top, theme.TopRows blank rows above it, as the main
// menu's items do (the maintainer, 2026-11-16). A question flow and its
// result come under the menu that started them; q clears nothing here.
// Each clear measures the terminal through Prompter.Terminal when set,
// so that it fits a window resized since the screen opened.
package nav
