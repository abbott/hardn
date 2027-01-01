package screen

import (
	"slices"

	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/nav"
	"github.com/abbott/hardn/pkg/ui/term"
	"github.com/abbott/hardn/pkg/ui/theme"
)

// CompactMainMenu is whether the main menu takes its compact form on a
// short terminal.
//
// DISABLED 2026-10-23. Flip to true to restore. With it true, the main
// menu takes its compact form on a terminal (term.Env.TTY) shorter than
// theme.CompactBelow, 40 rows, or too short for its full form, prompt
// included: the Header and the Divider left out, the risk line and the
// status rows one group, and the menu in two columns of keys and labels on
// the line under its heading (component.Menu.Compact, nav.Screen.Compact),
// so that Figma's content fits theme.CompactBudget lines, an 80x24
// console (DEV-052); and StatusBlocks draws the blocks a caller's own menu
// goes under in the same forms. It is off because the maintainer adopted
// slice 2b's decision 5 with the full form at every height (2026-10-23):
// "i'd like to avoid using a compact menu. if we need to reduce row
// counts, we can explore that later, but a two-column menu is not a
// desired method" (refactor plan §3.15, its compact main menu withdrawn;
// _internal/docs/engineering/engine/gallery-dryrun.md §4). The compact form's code, its tests
// and its goldens are kept: the layouts take the gate as a parameter
// (render, screen, statusBlocks), which Render, Screen and StatusBlocks
// pass this constant and the tests pass true, as TitleTrail's tests do.
// Flipped, Render draws what main-menu/00-tui-main-compact's golden
// holds, and only golden comparisons fail: regenerate them with make
// golden-update, then go test ./pkg/menu -update, whose goldens are its
// own. TestHeights follows the constant; TestFullAtEveryHeight and
// pkg/menu's TestMainMenuHeights, which pin the full form, skip. Fewer
// rows, when wanted, are for later, by other means.
const CompactMainMenu = false

// MainMenu is the main-menu layout (brief 1B), after Figma's 00-TUI-MAIN.
// Here its full form with no colour and ASCII glyphs, Figma's fixture
// (MainMenuFixture) cut short, the blank lines being theme.SectionGap:
//
//	hardn  v0.4.0              https://hardn.sh
//
//	# Debian 12 (Bookworm) #########################################
//
//	  [BOS-SAN-L01]            192.0.2.10
//	                           182 days, 2 hours, 26 minutes
//
//	  [*] Risk Level           Moderate ~ medium security
//
//	  [+] User                 + non-root, sudo
//	  [ ] Auto Updates         Review
//
//	----------------------------------------------------------------
//
//	  Select an option         Mode Live
//
//	   1) User                 Create, manage (sudo, SSH keys)
//	  10) Logs                 View hardn logs
//
//	   0) Exit                 q to quit
//
//	    > Option [0-4, 6-10 or q]:
//
// The blocks follow Figma's order: Header, ContextBar, HostBlock,
// RiskSummary, StatusList, Divider, the MenuHeading with the
// ModeIndicator beside it, Menu, then the PromptLine after
// theme.PromptGap blank lines. An empty StatusList is left out with its
// gap. Info, a second group of rows which Figma does not draw (DNS, NTP
// and Syslog, each only with a problem), follows the StatusList after a
// blank line, and is left out with its gap when it has no row. Four
// callouts, which Figma does not draw, stand between the StatusList and
// the Divider, in the compact form after the rows, each its own,
// theme.SectionGap blank lines between: Alert, then Fixes (FixesAlert),
// then Reboot (RebootAlert), then Notice (EndOfSupport), each left out
// when nil. Alert and Fixes take three lines and a gap more, Notice, which
// has no route, two; Reboot three with its route, else two:
//
//	# Warning: CVE-2026-123158
//	# Upgrade openssh.
//	# Select option: 2) SSH
//
//	# Warning: 12 CVEs fixed by updates
//	# Install updates.
//	# Select option: 5) Auto Updates
//
//	# Warning: Pending reboot status unknown
//	# Install dnf-plugins-core.
//	# Select option: 5) Auto Updates
//
//	# Warning: Alpine 3.22 support ends 2027-05-01
//	# Upgrade to Alpine 3.24.
//
// From theme.StackBelow columns up Figma's content, seven rows,
// takes 35 lines; a host's six take 34 since 2026-11-15 (one SSH row,
// Kernel, no DNS), with each line under a row one more; below that width the rows stack (DEV-021), and at 60 columns
// Figma's content takes 57. The main menu takes this form at every height
// (CompactMainMenu): on a terminal shorter than its lines, its top
// scrolls off, the prompt staying on the terminal's last line.
//
// Gated by CompactMainMenu, its compact form: on a terminal shorter than
// theme.CompactBelow, or too short for the full form, prompt included, it
// fits theme.CompactBudget lines, an 80x24 console, with Figma's content
// from theme.StackBelow columns up (DEV-052), and a host's seven rows too;
// each line under a row, and each row of Info with its gap, takes one
// more, so that at 80x24 the first lines scroll off. In the compact form the
// Header and the Divider are left out; the ContextBar keeps the blank line
// under it, as a bar always has, Figma's and the sub-screens' title bar
// alike; the RiskSummary and the StatusList are one group, with no blank
// line inside it; the menu's items start on the line under the heading,
// with no blank line between; and the menu is laid out in two columns,
// its items' keys and labels alone (component.Menu.Compact). Here plain,
// at 80x24, cut short:
//
//	# Debian 12 (Bookworm) #########################################
//
//	  [BOS-SAN-L01]            192.0.2.10
//	                           182 days, 2 hours, 26 minutes
//
//	  [*] Risk Level           Moderate ~ medium security
//	  [+] User                 + non-root, sudo
//	  [ ] Auto Updates         Review
//
//	  Select an option         Mode Live
//	   1) User                  6) Run All
//	   5) Backup               10) Logs
//
//	   0) Exit                 q to quit
//
//	    > Option [0-4, 6-10 or q]:
//
// The host, the risk, every status row, the mode and every item stay on
// screen, Figma's content in theme.CompactBudget lines: the blank line
// the heading leaves out is the one the bar keeps. Below
// theme.StackBelow columns the compact form stacks its rows too, 34 lines
// at 60 columns, so a 60-column terminal shows the full form from 57 rows
// and the compact form below. Output that is not a terminal has no height
// to fit, and gets the full form. StatusBlocks draws the blocks above the
// heading alone, in the same forms, for a caller that draws its own menu
// under them, as hardn's live main menu did until its menu moved onto this
// layout (slice 2b, next/s2b-menu).
type MainMenu struct {
	// Header is the wordmark, the version and the website link.
	Header component.Header
	// Release is what the release check found, drawn in the Header under
	// the link; the zero value, the check off, draws nothing (Release).
	Release Release
	// Context is the distribution bar.
	Context component.ContextBar
	// Host is the hostname badge, the address and the uptime.
	Host component.HostBlock
	// Risk is the risk level, one line.
	Risk component.RiskSummary
	// Status is the controls' status rows, the risk level's factors as
	// lines under the rows they are about; with no rows the block is left
	// out.
	Status component.StatusList
	// Info is a second group of rows under Status, SectionGap blank lines
	// from it: DNS, NTP and Syslog, each only while it has a problem
	// (component.StatusRow.Info; the maintainer, 2026-11-14). With no row
	// it is left out with its gap.
	Info component.StatusList
	// Journal are the change journal's notices, such as a change the revert
	// timer rolled back, each drawn as Alert is, before it; none for none.
	// hardn also writes them on stderr at start, where the main menu's
	// clear takes them; here they stay on screen above the prompt, on every
	// pass, whatever the terminal's height.
	Journal []Alert
	// Alert is a fact the main menu raises between the status rows and the
	// Divider, nil for none (Alert).
	Alert *Alert
	// Fixes is the CVE check's warning, CVEs fixed by available updates
	// (FixesAlert), drawn as Alert is, after it and before Notice; nil for
	// none.
	Fixes *Alert
	// Reboot is the warning of a pending reboot not read for a lasting
	// cause (RebootAlert), drawn as Alert is, after Fixes and before
	// Notice; nil for none.
	Reboot *Alert
	// Notice is a second fact, the release's end of support
	// (EndOfSupport), drawn as Alert is, after it, nil for none.
	Notice *Alert
	// Heading is the menu heading's title, such as "Select an option".
	Heading string
	// Mode is the mode hardn runs in, live or plan only, and what set
	// plan only, always shown beside the heading.
	Mode component.ModeIndicator
	// Menu is the numbered menu and its Exit item. Its Compact is set by
	// the layout, from the terminal's height, where CompactMainMenu allows
	// the compact form.
	Menu component.Menu
	// Prompt is the prompt's label, such as "Option".
	Prompt string
}

// Render renders the main menu for c, down to its prompt: its full form,
// or, where CompactMainMenu allows it, the form the terminal calls for.
// See MainMenu.
func (vm MainMenu) Render(c component.Ctx) string {
	return vm.render(c, CompactMainMenu)
}

// render renders the main menu for c in its full form, or in its compact
// form where compact is set and the terminal calls for it. Render passes
// CompactMainMenu; the tests pass true too, to hold the compact form while
// it is gated.
func (vm MainMenu) render(c component.Ctx, compact bool) string {
	if out, ok := vm.full(c, compact); ok {
		return out
	}
	return vm.form(c, true)
}

// Screen returns what nav.Run draws for the main menu, with m as its menu
// in place of vm.Menu: Above holds every block down to the menu heading,
// and Compact, which lays the menu out in two columns on the line under
// the heading, is set where CompactMainMenu allows it on a terminal too
// short for the full form drawn with m, the menu nav.Run draws, so that
// nav.Run draws what Render renders for a view-model whose Menu holds m's
// items. Call it in each round of Run's draw, so that the screen shows
// the state the last action left.
func (vm MainMenu) Screen(c component.Ctx, m nav.Menu) nav.Screen {
	return vm.screen(c, m, CompactMainMenu)
}

// screen is Screen with the compact form allowed where compact is set:
// Screen passes CompactMainMenu, the tests true too.
func (vm MainMenu) screen(c component.Ctx, m nav.Menu, compact bool) nav.Screen {
	vm.Menu = m.View()
	short := vm.compact(c, compact)
	return nav.Screen{Above: vm.above(c, short), Menu: m, Label: vm.Prompt, Compact: short}
}

// form renders the main menu down to its prompt, in its compact form when
// short is set and in its full form otherwise.
func (vm MainMenu) form(c component.Ctx, short bool) string {
	menu := vm.Menu
	menu.Compact = short
	return withMenu(c, vm.above(c, short), menu, vm.Prompt)
}

// above renders every block above the menu: the full form's, or the
// compact form's when short is set, whose menu is drawn on the line under
// the heading (withMenu, nav.Screen.Compact).
func (vm MainMenu) above(c component.Ctx, short bool) string {
	mode := vm.Mode
	heading := component.MenuHeading{Title: vm.Heading, Mode: &mode}.Render(c)
	return join(append(vm.blocks(c, short), heading)...)
}

// blocks renders the blocks above the menu heading, which the status
// model fills: the full form's Header, ContextBar, HostBlock,
// RiskSummary, StatusList, Info, the Journal's notices, Alert, Fixes,
// Reboot, Notice and Divider, or, when short is set, the compact form's
// ContextBar, HostBlock, the RiskSummary and StatusList as one group,
// Info, the Journal's notices, the Alert, Fixes, Reboot and the Notice.
// The Alert's route is vm.Menu's item.
func (vm MainMenu) blocks(c component.Ctx, short bool) []string {
	var facts []string
	for _, j := range vm.Journal {
		facts = append(facts, j.render(c, vm.Menu))
	}
	facts = append(facts, vm.Alert.render(c, vm.Menu), vm.Fixes.render(c, vm.Menu),
		vm.Reboot.render(c, vm.Menu), vm.Notice.render(c, vm.Menu))
	if short {
		return append([]string{vm.Context.Render(c), vm.Host.Render(c), stack(vm.Risk.Render(c), vm.Status.Render(c)), vm.Info.Render(c)}, facts...)
	}
	out := []string{vm.Release.header(vm.Header).Render(c), vm.Context.Render(c), vm.Host.Render(c), vm.Risk.Render(c), vm.Status.Render(c), vm.Info.Render(c)}
	return append(append(out, facts...), component.Divider{}.Render(c))
}

// The main menu's items' words that differ by host (the maintainer,
// 2026-11-14; _internal/docs/engineering/engine/gallery-menu-layout.md, decision 20 (a)).
const (
	mainFirewallUFW = "Manage rules, port listening"
	mainFirewallEL  = "Manage firewalld, port listening"
	mainFirewallPVE = "View pve-firewall"
	mainUpdates     = "Enable automatic updates"
	mainUpdatesPVE  = "Configure automatic updates"
)

// MainMenuItems are hardn's main menu's ten items, by key, with their
// words (the maintainer, 2026-11-14; _internal/docs/engineering/engine/gallery-menu-layout.md,
// decisions 3 (a) and 20 (a)): User, SSH Login, Firewall, Kernel, Auto
// Updates, Run All, Backup, Configuration, System Details, Logs. Item 4,
// Kernel, opens the Kernel Settings screen; DNS, item 4 until v0.10.0, is
// under Configuration with NTP and Syslog. Item 1's label is "User" and
// its screen's title "User Management"; its parenthesis, and item 4's, is
// its aside.
//
// Two items differ by host. Item 3: on Proxmox VE (pve) what the screen
// does there, "View pve-firewall" (gallery-firewall.md §5, decision 7); on
// Rocky Linux, AlmaLinux, RHEL, CentOS Stream and Oracle Linux (el)
// firewalld's, which has no rules to manage in hardn (el-firewalld.md
// §1.6). Item 5: on Proxmox VE, where the screen enables nothing,
// v0.10.0's words. pkg/screens/mainmenu binds each item to its screen.
//
// Item 1's aside names the host's elevation tool, tool: "doas" where the
// host runs hardn as root through doas (detect.Elevation.Command), else
// sudo; "" is sudo.
//
// MainMenuNoDNS has item 8's words without DNS.
func MainMenuItems(pve, el bool, tool string) []component.MenuItem {
	if tool == "" {
		tool = "sudo"
	}
	item := func(key, label, description, aside string) component.MenuItem {
		return component.MenuItem{Key: key, Label: label, Description: description, Aside: aside}
	}
	firewall, updates := mainFirewallUFW, mainUpdates
	switch {
	case pve:
		firewall, updates = mainFirewallPVE, mainUpdatesPVE
	case el:
		firewall = mainFirewallEL
	}
	return []component.MenuItem{
		item("1", "User", "Create, manage", tool+", SSH keys"),
		item("2", SSHTitle, "Disable root and passwords, set port", ""),
		item("3", "Firewall", firewall, ""),
		item("4", "Kernel", "Harden sysctl", "network, kernel"),
		item("5", "Auto Updates", updates, ""),
		item("6", "Run All", "Queue hardening actions", ""),
		item("7", "Backup", "Configure hardn backup", ""),
		item("8", "Configuration", "hardn.yml, dns, ntp, syslog", ""),
		item("9", "System Details", "View system info", ""),
		item("10", "Logs", "View hardn logs", ""),
	}
}

// MainMenuNoDNS returns items, the main menu's, with item 8,
// Configuration, described without DNS: "hardn.yml, ntp, syslog". The
// area's glue calls it while DNS support is off (config.DNSSupport).
func MainMenuNoDNS(items []component.MenuItem) []component.MenuItem {
	out := slices.Clone(items)
	for i, it := range out {
		if it.Label == configTitle {
			out[i].Description = "hardn.yml, ntp, syslog"
		}
	}
	return out
}

// selectOption leads an alert's route to its fix: the menu's item, by its
// key and label (the maintainer's words, 2026-11-08).
const selectOption = "Select option:"

// CVEUnfixed is the title of the alert for an sshd that lacks
// CVE-2026-123158's fix, on the main menu and SSH Login's screen.
const CVEUnfixed = "CVE-2026-123158"

// Alert is a fact the main menu raises, such as an sshd that lacks a
// CVE's fix: a warning callout between the status rows and the Divider,
// SectionGap blank lines from each, its bar in the marker column's centre
// (column 3, under a one-cell status glyph, inside "[+]") and its text at
// column 5, as the maintainer drew it (2026-11-08; DEV-075). Here with no
// colour and ASCII glyphs:
//
//	  [ ] AppArmor             Review ~ off in kernel
//
//	   # Warning: CVE-2026-123158
//	   # Upgrade openssh.
//	   # Select option: 2) SSH
//
//	----------------------------------------------------------------
//
// The title follows the warning's word; the fix is a body line, in the
// body's colour, and the route's lead too, the item's key and label in
// the menu's styles (Callout.Choice). The route names the menu's own key
// for Item, so it cannot name another; with no item of that label it is
// left out. SSH Login's screen raises the same alert with no fix, its
// route to Upgrade openssh (SubMenu.Alert).
//
// The main menu draws four, each its own callout, SectionGap blank lines
// between: Alert, then Fixes (FixesAlert), routed to Auto Updates, then
// Reboot (RebootAlert), then Notice (EndOfSupport), which has no route
// (Reboot here as for a distribution with no reboot check):
//
//	# Warning: CVE-2026-123158
//	# Upgrade openssh.
//	# Select option: 2) SSH
//
//	# Warning: 12 CVEs fixed by updates
//	# Install updates.
//	# Select option: 5) Auto Updates
//
//	# Warning: Pending reboot status unknown
//	# Not supported on Arch Linux.
//
//	# Warning: Alpine 3.22 support ends 2027-05-01
//	# Upgrade to Alpine 3.24.
type Alert struct {
	// Title names the fact: "CVE-2026-123158".
	Title string
	// Why is what the fact means here, a body line before Fix: "Out of
	// scope: hardn refuses every change."; empty for none.
	Why string
	// Fix is what to do: "Upgrade openssh."; empty for none.
	Fix string
	// Item is the label of the main menu's item where the fix is done:
	// "SSH".
	Item string
}

// render renders a for c, the route from m's item labelled a.Item; ""
// for a nil a.
func (a *Alert) render(c component.Ctx, m component.Menu) string {
	if a == nil {
		return ""
	}
	vm := component.Callout{Kind: component.MessageWarn, Title: a.Title, Body: []string{a.Why, a.Fix},
		Indent: theme.MarkerCol + theme.MarkerWidth/2, ChoiceLead: selectOption}
	for _, it := range m.Items {
		if it.Label == a.Item {
			vm.Choice = &it
			break
		}
	}
	return vm.Render(c)
}

// StatusBlocks renders the blocks the status model fills, down to the full
// form's Divider, for a caller that draws its own menu under them, its
// heading and prompt included, in below lines, after theme.SectionGap
// blank lines. hardn's live main menu drew its legacy menu under them so
// from refactor plan slice 2's next/s2-menu-live until slice 2b's
// next/s2b-menu put that menu on this layout (Screen); nothing in hardn
// calls it since, and it is kept with the compact form it can choose.
// vm.Heading, Mode, Menu and Prompt are not drawn. The blocks take the
// full form; where CompactMainMenu allows it, the form Render would
// choose for the screen they make with that menu: the full form's blocks
// on output that is not a terminal, and on a terminal from
// theme.CompactBelow rows that holds them, the gap and below; else the
// compact form's (see MainMenu).
func (vm MainMenu) StatusBlocks(c component.Ctx, below int) string {
	return vm.statusBlocks(c, below, CompactMainMenu)
}

// statusBlocks is StatusBlocks with the compact form allowed where compact
// is set: StatusBlocks passes CompactMainMenu, the tests true too.
func (vm MainMenu) statusBlocks(c component.Ctx, below int, compact bool) string {
	if !compact || !c.Env.TTY || height(c) >= theme.CompactBelow {
		if full := join(vm.blocks(c, false)...); !compact || fullFits(c, lines(full)+theme.SectionGap+below) {
			return full
		}
	}
	return join(vm.blocks(c, true)...)
}

// compact reports whether the main menu takes its compact form in c, the
// compact form allowed where compact is set.
func (vm MainMenu) compact(c component.Ctx, compact bool) bool {
	_, ok := vm.full(c, compact)
	return !ok
}

// full reports whether the main menu takes its full form in c, and if so
// returns it: always where compact is not set; else when it fits
// (fullFits), prompt included. Below theme.StackBelow columns the rows
// stack, and the full form may not fit 40 rows (57 lines at 60 columns).
func (vm MainMenu) full(c component.Ctx, compact bool) (string, bool) {
	if compact && c.Env.TTY && height(c) < theme.CompactBelow {
		return "", false
	}
	out := vm.form(c, false)
	return out, !compact || fullFits(c, lines(out))
}

// fullFits reports whether a full form of n lines fits c where the
// compact form is allowed: on output that is not a terminal, which has no
// height to fit, and on a terminal from theme.CompactBelow rows whose
// height holds the n lines.
func fullFits(c component.Ctx, n int) bool {
	return !c.Env.TTY || height(c) >= theme.CompactBelow && n <= height(c)
}

// height is c's terminal height; an unknown one counts as
// term.DefaultHeight, as term.Resolve counts it.
func height(c component.Ctx) int {
	if c.Env.Height < 1 {
		return term.DefaultHeight
	}
	return c.Env.Height
}
