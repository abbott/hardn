package mainmenu

import (
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/ui/screen"
)

// TestJournal: the change journal's notices (Options.Journal) are drawn on
// every pass of the main menu, and JournalShown is called once each pass the
// main menu with them is drawn; with no notice it is never called.
func TestJournal(t *testing.T) {
	const title = "Change rolled back"
	m := liveMenu(t, plainEnv(), fixtureStatus(new(int)), "10", "q")
	setLogs(m, func() error { return nil })
	m.Journal = []screen.Alert{{Title: title, Why: "Change 20261204T093022Z-8d4e70c6 (3 changes: SSH Login) was rolled back."}}
	shown := 0
	m.JournalShown = func() { shown++ }
	out, _, ended := session(t, func() { show(m) })
	if ended || strings.Count(out, "Warning: "+title) != 2 || shown != 2 {
		t.Errorf("ended %v; drawn %d times, JournalShown called %d times, want 2 each:\n%s", ended, strings.Count(out, "Warning: "+title), shown, out)
	}

	m = liveMenu(t, plainEnv(), fixtureStatus(new(int)), "q")
	m.JournalShown = func() { t.Error("JournalShown called with no notice") }
	if out, _, _ := session(t, func() { show(m) }); strings.Contains(out, title) {
		t.Errorf("a notice drawn with none given:\n%s", out)
	}
}
