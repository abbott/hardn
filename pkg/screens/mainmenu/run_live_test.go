package mainmenu

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/sysctl/sysctlfake"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/prompt"
	"github.com/abbott/hardn/pkg/ui/screen"
	"github.com/abbott/hardn/pkg/ui/term"
	"github.com/abbott/hardn/pkg/ui/theme"
	"github.com/abbott/hardn/pkg/ui/uitest"
)

// The main menu live (refactor plan slice 2, next/s2-menu-live): its
// status read through the hook cmd/hardn sets (Options.Status), and drawn
// with the rest of the main menu on its layout (slice 2b, next/s2b-menu).
// Nothing on this machine is read or run: the hook is a fake, or
// pkg/screens/mainmenu over hostfake.

// clearScreen is what a clear writes on a terminal whose height was not
// measured, as ttyEnv's (term.Env.Clear); clearOn is the clear of any env.
const clearScreen = term.ClearSequence

// ttyEnv is a terminal 80 columns wide, without colour (NO_COLOR): the
// main menu clears on it.
// statusDay is the clock the status is read with, so that no host's
// end-of-support notice appears as the real clock nears its release's date.
func statusDay() time.Time { return time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC) }

func ttyEnv() term.Env {
	return term.Resolve(term.Options{}, term.Facts{StdoutTTY: true, StdinTTY: true, Width: 80,
		Environ: []string{"TERM=xterm-256color", "NO_COLOR=1"}})
}

// clearOn is what a clear writes on env (term.Env.Clear): nothing off a
// terminal; on one, the newlines that scroll the screen away and the
// cursor home where its height was measured, clearScreen where not.
func clearOn(env term.Env) string {
	var b strings.Builder
	_ = env.Clear(&b)
	return b.String()
}

// clearTopOn is what the main menu writes as it starts and as it ends
// (clearTop): the clear, then on a terminal topRows blank lines; off one
// nothing.
func clearTopOn(env term.Env) string {
	if env.Plain {
		return ""
	}
	return clearOn(env) + strings.Repeat("\n", topRows)
}

// clearGapOn is what the main menu writes as an item's screen opens and as
// it returns (clearTop): the clear, then on a terminal the blank lines that
// with nav.Prompter.Run's gap above the next drawing make topRows; off one
// nothing. The tests' screens print without that gap (recordScreens).
func clearGapOn(env term.Env) string {
	if env.Plain {
		return ""
	}
	return clearOn(env) + strings.Repeat("\n", topRows-theme.SectionGap)
}

// noClearOff reports a clear written off a terminal, where none is.
func noClearOff(t *testing.T, env term.Env, out string) {
	t.Helper()
	if env.Plain && strings.Contains(out, clearScreen) {
		t.Errorf("cleared off a terminal:\n%q", out)
	}
}

// liveMenu is a main menu as cmd/hardn builds it, its status read by read
// and drawn on terminal env; the end of the input after lines.
func liveMenu(t *testing.T, env term.Env, read func(ctx context.Context) (screen.MainMenu, error), lines ...string) *Options {
	t.Helper()
	scripted(t, strings.Join(append(lines, ""), "\n"))
	m := &Options{Config: config.DefaultConfig(), Status: read, Terminal: func() term.Env { return env },
		Input: func() *prompt.Reader { return input() }, Out: stdout{}}
	return m
}

// plainEnv is output that is not a terminal, 80 columns wide: plain text,
// ASCII glyphs.
func plainEnv() term.Env { return term.Resolve(term.Options{}, term.Facts{Width: 80}) }

// fixtureStatus reads Figma's fixture as the status, the blocks
// pkg/screens/mainmenu fills and nothing else, counting its calls in n.
func fixtureStatus(n *int) func(context.Context) (screen.MainMenu, error) {
	return func(context.Context) (screen.MainMenu, error) {
		*n++
		f := screen.MainMenuFixture()
		return screen.MainMenu{Header: f.Header, Context: f.Context, Host: f.Host, Risk: f.Risk, Status: f.Status}, nil
	}
}

// TestLiveStatus: each pass of the main menu reads the status through
// the hook, with a context that is not done, and draws the whole main
// menu on its layout, exactly what screen.MainMenu renders for the
// status, "Select an option", the mode, origin/main's items and "Enter
// selection", in its full form, on the terminal set; the screen is
// cleared once, as hardn starts, and once as it ends; no legacy line.
func TestLiveStatus(t *testing.T) {
	n := 0
	read := fixtureStatus(&n)
	m := liveMenu(t, plainEnv(), func(ctx context.Context) (screen.MainMenu, error) {
		if ctx.Err() != nil {
			t.Error("the hook's context is done")
		}
		return read(ctx)
	}, "q")
	out, _, ended := session(t, func() { show(m) })
	vm, _ := fixtureStatus(new(int))(context.Background())
	vm.Heading, vm.Mode, vm.Prompt, vm.Menu = mainHeading, m.mode(), mainPrompt, m.items().View()
	want := written(plainEnv(), vm.Render(component.NewCtx(plainEnv()))) + " \n" // off a terminal, no clear
	if ended || out != want || n != 1 {
		t.Errorf("ended %v, the hook called %d times; the screen:\n%q\nwant:\n%q", ended, n, out, want)
	}
	for _, legacy := range []string{"Sudo Method", "Dry-run Mode", "Press Enter"} {
		if strings.Contains(out, legacy) {
			t.Errorf("%q drawn: the legacy block and menu are gone", legacy)
		}
	}
}

// written is s as written through env's writer.
func written(env term.Env, s string) string {
	var b strings.Builder
	_, _ = io.WriteString(env.Writer(&b), s)
	return b.String()
}

// TestLiveStatusEnds: a hook that returns a cancelled context's error
// ends hardn as Ctrl-C at the menu's prompt does, by SIGINT; another
// error is printed and ends hardn with 1; the main menu is not drawn. A
// main menu with no hook set, or no terminal, panics before it draws
// anything.
func TestLiveStatusEnds(t *testing.T) {
	failed := errors.New("main menu: engine: write: broken pipe")
	for _, tc := range []struct {
		name string
		err  error
		code int
	}{
		{"ctrl-c", fmt.Errorf("main menu: engine: detect: %w", context.Canceled), int(sigint)},
		{"another error", failed, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := liveMenu(t, plainEnv(), func(context.Context) (screen.MainMenu, error) { return screen.MainMenu{}, tc.err }, "q")
			out, code, ended := session(t, func() { show(m) })
			if !ended || code != tc.code || strings.Contains(out, "Select an option") {
				t.Errorf("ended %v with %d, want %d; the screen:\n%q", ended, code, tc.code, out)
			}
			if tc.code == 1 && !strings.Contains(out, failed.Error()) {
				t.Errorf("the error is not printed: %q", out)
			}
		})
	}
	for _, tc := range []struct {
		name     string
		status   bool
		terminal bool
	}{{"no hook", false, true}, {"no terminal", true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			var read func(context.Context) (screen.MainMenu, error)
			if tc.status {
				read = fixtureStatus(new(int))
			}
			m := liveMenu(t, plainEnv(), read, "q")
			if !tc.terminal {
				m.Terminal = nil
			}
			out, _, ended := session(t, func() {
				defer func() {
					if recover() == nil {
						t.Error("the main menu drew with nothing to draw it with")
					}
				}()
				show(m)
			})
			if ended || out != "" {
				t.Errorf("ended %v, printed %q", ended, out)
			}
		})
	}
}

// The status hosts: five of the gallery's (internal/tools/uigallery,
// statusHosts), as internal/tools/p4status's fixtures hold them, exported
// from the gallery's model (its testdata/README.md), and the gallery's
// own drawing of each in its golden file, plain at 80 columns.
const (
	fixtureDir = "../../../internal/tools/p4status/testdata/hosts"
	goldenDir  = "../../../internal/tools/uigallery/testdata/golden/status"
	hardnYML   = "/etc/hardn/hardn.yml"
)

// statusRuns are the commands each host's status runs, per pass of the
// main menu: detect's (on Debian, raspberrypi-sys-mods too), the eight
// rows' checks', Syslog Settings' (dpkg's word on rsyslog; none on Alpine,
// whose syslogd's options are a file) and the header probe's; with
// updates on, the last run's (apt-config dump Dir and the check's dump
// again, aptconf.Read's, for the file that turns updates on; systemctl
// show, then the journal: no start since boot).
var statusRuns = map[string]int{"debian13": 37, "ubuntu2604": 41, "alpine324": 15, "pve9": 20, "hardened": 41}

// statusDNSRuns are those of statusRuns that are the DNS check's, which
// does not run with config.DNSSupport off.
var statusDNSRuns = map[string]int{"debian13": 1, "ubuntu2604": 3, "pve9": 1, "hardened": 1}

// queries are the commands a status may run, by their first words: each
// only reads (_internal/docs/engineering/engine/vmcheck.md §2.5 has each one's arguments).
var queries = []string{"sshd -T", "/usr/sbin/sshd -T", "systemctl is-active", "systemctl is-enabled", "systemctl show",
	"ss -Htln", "ufw status", "apt-config dump", "dpkg-query --show", "sudo --version", "systemctl --version", "visudo -c", "doas -C",
	"ip -4", "apk info", "rc-service crond", "resolvectl --no-pager", "journalctl -o short-iso",
	// The NTP row's (pkg/host/timesync).
	"chronyc -N tracking", "timedatectl show", "rc-service ntpd status", "busybox adjtimex"}

// TestLiveStatusOnHosts: the main menu with cmd/hardn's status
// (pkg/screens/mainmenu over the host, hardn.yml loaded from it as hardn
// loads it) on Debian 13, Ubuntu 26.04, Alpine 3.24, Proxmox VE 9 and
// Debian 13 hardened: the whole main menu, its header, host block, risk
// level and rows, the Kernel row included, its heading, "Mode Live",
// items and prompt, is line for line the gallery's status host's main
// menu down to its prompt; the status only reads, its commands every one
// a query the host answers, as many on every pass (statusRuns), and
// nothing is written.
func TestLiveStatusOnHosts(t *testing.T) {
	ctx := context.Background()
	for name, runs := range statusRuns {
		if !config.DNSSupport {
			runs -= statusDNSRuns[name]
		}
		t.Run(name, func(t *testing.T) {
			f, sys := loadStatusHost(t, name)
			cfg, err := config.Read(ctx, sys, hardnYML)
			if errors.Is(err, fs.ErrNotExist) {
				cfg, err = config.DefaultConfig(), nil
			}
			if err != nil {
				t.Fatal(err)
			}
			facts, err := detect.Detect(ctx, sys) // cmd/hardn's Elevation hook, read once before the passes counted
			if err != nil {
				t.Fatal(err)
			}
			before := len(f.Calls())
			m := liveMenu(t, plainEnv(), func(ctx context.Context) (screen.MainMenu, error) {
				return Status(ctx, StatusOptions{System: sys, Detect: detect.Detect, Config: cfg, Version: "v0.4.0", Now: statusDay})
			}, "q")
			m.Elevation = func() string { return facts.Elevation.Command() }
			out, _, ended := session(t, func() { show(m) })
			want := galleryStatus(t, name) + " \n" // off a terminal, no clear
			if ended || out != want {
				t.Errorf("ended %v; the main menu:\n%s\nwant the gallery's status:\n%s", ended, out, want)
			}
			n := 0
			for _, c := range f.Calls()[before:] {
				switch {
				case c.Op == "run":
					n++
					if errors.Is(c.Err, hostfake.ErrUnscripted) || !slices.ContainsFunc(queries, func(q string) bool { return strings.HasPrefix(strings.Join(c.Argv, " "), q) }) {
						t.Errorf("ran %q (%v), which is not a query the host answers", c.Argv, c.Err)
					}
				case !slices.Contains([]string{"read", "read-nofollow", "stat", "lstat", "readdir", "readlink", "resolve-symlink", "lookup-user", "lookup-group"}, c.Op):
					t.Errorf("a call that does not only read: %v", c)
				}
			}
			if n != runs {
				t.Errorf("%d commands on one pass, want %d", n, runs)
			}
		})
	}
}

// TestLiveMainMenuGolden records hardn's live main menu, one pass before
// input, on the gallery's Debian 13 and hardened hosts, on a 256-colour
// UTF-8 terminal of 80 columns, at 24 and 40 rows: the two blank lines
// under the clear (clearTop), then the main menu on its layout in its full form,
// the same at both heights, its compact form gated
// (screen.CompactMainMenu; _internal/docs/engineering/engine/menu-layout.md).
func TestLiveMainMenuGolden(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{"debian13", "hardened"} {
		for _, rows := range []int{24, 40} {
			t.Run(fmt.Sprintf("%s-80x%d", name, rows), func(t *testing.T) {
				_, sys := loadStatusHost(t, name)
				cfg, err := config.Read(ctx, sys, hardnYML)
				if errors.Is(err, fs.ErrNotExist) {
					cfg, err = config.DefaultConfig(), nil
				}
				if err != nil {
					t.Fatal(err)
				}
				env := term.Resolve(term.Options{}, term.Facts{StdoutTTY: true, StdinTTY: true, Width: 80, Height: rows,
					Environ: []string{"TERM=xterm-256color", "LANG=C.UTF-8"}})
				m := liveMenu(t, env, func(ctx context.Context) (screen.MainMenu, error) {
					return Status(ctx, StatusOptions{System: sys, Detect: detect.Detect, Config: cfg, Version: "v0.4.0", Now: statusDay})
				}, "q")
				out, _, _ := session(t, func() { show(m) })
				screen, _, _ := strings.Cut(strings.TrimPrefix(out, clearOn(env)), clearOn(env))
				var b strings.Builder
				b.WriteString("# hardn's live main menu (refactor plan slice 2, next/s2-menu-live), on its layout (slice 2b, next/s2b-menu)\n")
				b.WriteString("# Generated by TestLiveMainMenuGolden (pkg/screens/mainmenu); regenerate with -update. Do not edit.\n")
				fmt.Fprintf(&b, "# Host: the gallery's status host %s (internal/tools/p4status/testdata/hosts); terminal: 80x%d, 256 colours, UTF-8\n", name, rows)
				b.WriteString("# The status: pkg/screens/mainmenu; the whole screen: screen.MainMenu, full form, origin/main's items (mainMenu)\n")
				b.WriteString("# ESC bytes are shown as the four characters \\x1b, and each screen line ends with $ (as cat -e shows it).\n")
				b.WriteString("# ----\n")
				b.WriteString(visibleScreen(screen))
				assertRenderGolden(t, fmt.Sprintf("main_menu_live/%s-80x%d.golden", name, rows), b.String())
			})
		}
	}
}

// galleryStatus is the gallery's main menu of host name, in the plain-80
// cell of its golden file: from the header's line to the prompt's, each
// line's "$" taken off; with item 5, Auto Updates, above item 6 in its
// columns and the hint "[0-10 or q]", as the main menu has them since
// slice 7's unit (d), the gallery's main menus, the mock's items
// (screen.MainMenuFixture), having no item 5 yet (withUpdatesItem).
func galleryStatus(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(uitest.GoldenPath(filepath.Join(goldenDir, name+".golden")))
	if err != nil {
		t.Fatal(err)
	}
	_, cell, ok := strings.Cut(string(data), "\n=== plain-80:")
	if !ok {
		t.Fatalf("%s: no plain-80 cell", name)
	}
	var lines []string
	for _, l := range strings.Split(cell, "\n")[1:] {
		l = strings.ReplaceAll(strings.TrimSuffix(l, "$"), "[0-4, 6-10 or q]", "[0-10 or q]")
		if strings.HasPrefix(l, "hardn ") || len(lines) > 0 {
			lines = append(lines, l)
		}
		if desc := strings.Index(l, "Queue hardening actions"); strings.HasPrefix(l, "   6) Run All ") && desc > 0 {
			item := "   5) " + updatesItem.Label
			lines = append(lines[:len(lines)-1], item+strings.Repeat(" ", desc-len(item))+updatesItem.Description, l)
		}
		if strings.HasPrefix(l, "    > ") && len(lines) > 0 {
			return strings.Join(lines, "\n")
		}
	}
	t.Fatalf("%s: no main menu in the plain-80 cell", name)
	return ""
}

// statusFixture is one p4status fixture: what one reading of the host
// used of it (internal/tools/p4status/testdata/README.md).
type statusFixture struct {
	Setuid []string `json:"setuid"`
	Users  []struct {
		Name     string `json:"name"`
		UID, GID int
		Home     string `json:"home"`
	} `json:"users"`
	Groups []struct {
		Name string `json:"name"`
		GID  int    `json:"gid"`
	} `json:"groups"`
	Commands []struct {
		Argv           []string `json:"argv"`
		Stdout, Stderr string
		Exit           int    `json:"exit"`
		Err            string `json:"err"`
	} `json:"commands"`
	Entries []struct {
		Path, Type, Mode, Data, Target string
		UID, GID                       int
	} `json:"entries"`
}

// loadStatusHost returns the fixture name as a recording fake, its
// commands scripted, and the host the checks read: the fake, with the
// setuid bit on the fixture's setuid files, which hostfake does not keep
// (as p4status's loadHost).
func loadStatusHost(t *testing.T, name string) (*hostfake.System, host.System) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(fixtureDir, name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var x statusFixture
	if err := json.Unmarshal(data, &x); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	f := hostfake.New(host.Options{})
	for _, e := range x.Entries {
		mode, _ := strconv.ParseUint(e.Mode, 8, 32)
		switch e.Type {
		case "dir":
			f.AddDir(e.Path, fs.FileMode(mode), e.UID, e.GID)
		case "file":
			f.AddFile(e.Path, []byte(e.Data), fs.FileMode(mode), e.UID, e.GID)
		case "symlink":
			f.AddSymlink(e.Path, e.Target)
		default:
			t.Fatalf("%s: %s: type %q", name, e.Path, e.Type)
		}
	}
	for _, u := range x.Users {
		f.AddUser(host.User{Name: u.Name, UID: u.UID, GID: u.GID, HomeDir: u.Home})
	}
	for _, g := range x.Groups {
		f.AddGroup(host.Group{Name: g.Name, GID: g.GID})
	}
	for _, c := range x.Commands {
		r := hostfake.Response{Stdout: c.Stdout, Stderr: c.Stderr, ExitCode: c.Exit}
		switch text, other := strings.CutPrefix(c.Err, "other: "); {
		case c.Err == "notfound":
			r.Err = fmt.Errorf("fixture: %s: %w", c.Argv[0], host.ErrNotFound)
		case other:
			r.Err = errors.New(text)
		case c.Err != "":
			t.Fatalf("%s: %v: err %q", name, c.Argv, c.Err)
		}
		f.Respond(r, c.Argv[0], c.Argv[1:]...)
	}
	// detect.ReadSystemdVersion's question, which the fixtures predate: no
	// version, as before hardn read one.
	f.Respond(hostfake.Response{}, "systemctl", "--version")
	return f, setuidHost{f, x.Setuid}
}

// setuidHost is a fake whose Stat shows the setuid bit on the files a
// fixture names: the users check counts only an elevation tool that is
// setuid root.
type setuidHost struct {
	*hostfake.System
	setuid []string
}

func (s setuidHost) Stat(ctx context.Context, name string) (fs.FileInfo, error) {
	fi, err := s.System.Stat(ctx, name)
	if err == nil && slices.Contains(s.setuid, name) {
		fi = setuidInfo{fi}
	}
	return fi, err
}

// setuidInfo is a file's information with its setuid bit set.
type setuidInfo struct{ fs.FileInfo }

func (i setuidInfo) Mode() fs.FileMode { return i.FileInfo.Mode() | fs.ModeSetuid }

// updating reports whether the test runs with -update: pkg/ui/uitest's
// flag, which this package's tests link (uitest.Interrupter), and which
// make golden-update passes. A flag of its own here would panic as
// redefined.
func updating() bool {
	f := flag.Lookup("update")
	return f != nil && f.Value.String() == "true"
}

// visibleScreen escapes ESC and marks each line end with $.
func visibleScreen(screen string) string {
	screen = strings.ReplaceAll(screen, "\x1b", `\x1b`)
	lines := strings.Split(screen, "\n")
	var b strings.Builder
	for i, l := range lines {
		if i == len(lines)-1 {
			// Text after the last newline: the prompt, printed without one.
			if l != "" {
				b.WriteString(l + "<no-newline>\n")
			}
			break
		}
		b.WriteString(l + "$\n")
	}
	return b.String()
}

func assertRenderGolden(t *testing.T, rel, got string) {
	t.Helper()
	path := uitest.GoldenPath(filepath.Join("testdata", "golden", filepath.FromSlash(rel)))
	if updating() {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v (run with -update to create it)", path, err)
	}
	if got == string(want) {
		return
	}
	wl, gl := strings.Split(string(want), "\n"), strings.Split(got, "\n")
	for i := 0; i < len(wl) || i < len(gl); i++ {
		var w, g string
		if i < len(wl) {
			w = wl[i]
		}
		if i < len(gl) {
			g = gl[i]
		}
		if w != g {
			t.Fatalf("golden %s differs at line %d\nwant: %q\ngot:  %q\n(if the change is intended, rerun with -update and explain the diff in the review description)", path, i+1, w, g)
		}
	}
}

// TestProblemRows: the main menu draws a Syslog row only with a problem
// (the maintainer, 2026-11-14; gallery-menu-layout.md, decision 17 (a)):
// none on a host that forwards nowhere and is asked nothing; "Not
// forwarding", under the scored rows, where hardn.yml names a server; none
// for NTP, in sync, and for DNS, hardn.yml listing no nameserver, and one
// for DNS, the host's nameserver with "Not hardn.yml's" under it, where
// hardn.yml lists another. The scored rows and the risk level are the same
// with the rows and without.
func TestProblemRows(t *testing.T) {
	ctx := context.Background()
	read := func(server, nameserver string) screen.MainMenu {
		t.Helper()
		_, sys := loadStatusHost(t, "debian13")
		cfg := config.DefaultConfig()
		if server != "" {
			cfg.SyslogServers = config.SyslogServers{{Server: server}}
		}
		if nameserver != "" {
			cfg.Nameservers = []string{nameserver}
		}
		vm, err := Status(ctx, StatusOptions{System: sys, Detect: detect.Detect, Config: cfg, Version: "v0.4.0", Now: statusDay})
		if err != nil {
			t.Fatal(err)
		}
		return vm
	}
	without, with := read("", ""), read("192.0.2.50", "192.0.2.53")
	if len(without.Info.Rows) != 0 {
		t.Fatalf("nothing asked, nothing wrong: rows %+v", without.Info.Rows)
	}
	for _, vm := range []screen.MainMenu{with, without} {
		for _, row := range vm.Status.Rows {
			if row.Label == "Syslog" || row.Label == "NTP" || row.Label == "DNS" || row.Info {
				t.Errorf("among the scored rows: %+v", row)
			}
		}
		if last := vm.Status.Rows[len(vm.Status.Rows)-1]; last.Label != "AppArmor" {
			t.Errorf("the last scored row %+v", last)
		}
	}
	got := with.Info.Rows
	if !config.DNSSupport { // DNS support is off: no DNS row, whatever hardn.yml lists
		if len(got) != 1 || got[0].Label != "Syslog" {
			t.Fatalf("the rows %+v, want Syslog's alone", got)
		}
		got = append([]component.StatusRow{{Label: "DNS", Info: true, Detail: "-", Lines: []component.StatusLine{{Text: "Not hardn.yml's", Warn: true}}}}, got...)
	}
	if len(got) != 2 || got[0].Label != "DNS" || !got[0].Info || got[0].Problem || got[0].Detail == "" || got[0].Detail == "192.0.2.53" ||
		len(got[0].Lines) != 1 || got[0].Lines[0] != (component.StatusLine{Text: "Not hardn.yml's", Warn: true}) {
		t.Errorf("the DNS row %+v", got)
	}
	if len(got) != 2 || got[1].Label != "Syslog" || !got[1].Info || !got[1].Problem || got[1].Detail != "Not forwarding" || len(got[1].Lines) != 0 {
		t.Errorf("the Syslog row %+v", got)
	}
	if with.Risk != without.Risk || !reflect.DeepEqual(with.Status, without.Status) {
		t.Errorf("the risk level and the scored rows with the rows %+v, without %+v", with.Risk, without.Risk)
	}
}

// TestKernelSettingsRow: the main menu draws the Kernel row on every host,
// whatever hardn.yml's kernel says, between Firewall and Auto Updates, and
// the risk level counts it (the maintainer, 2026-11-14;
// gallery-menu-layout.md, decisions 1 (a), 4 (a) and 5 (a)): the same row
// and the same level with the key and without.
func TestKernelSettingsRow(t *testing.T) {
	ctx := context.Background()
	read := func(on bool) screen.MainMenu {
		t.Helper()
		f, sys := loadStatusHost(t, "debian13")
		for name, data := range sysctlfake.Files(sysctlfake.Values([]string{"eth0"}, map[string]int{"kernel.yama.ptrace_scope": 0})) {
			f.AddFile(name, []byte(data), 0o644, 0, 0)
		}
		cfg := config.DefaultConfig()
		cfg.KernelSettings = on
		vm, err := Status(ctx, StatusOptions{System: sys, Detect: detect.Detect, Config: cfg, Version: "v0.4.0", Now: statusDay})
		if err != nil {
			t.Fatal(err)
		}
		return vm
	}
	without, with := read(false), read(true)
	if !reflect.DeepEqual(with.Status, without.Status) || with.Risk != without.Risk {
		t.Fatalf("kernel true: %+v\nkernel false: %+v", with.Status, without.Status)
	}
	rows := without.Status.Rows
	i := slices.IndexFunc(rows, func(r component.StatusRow) bool { return r.Label == "Kernel" })
	if i < 1 || i+1 >= len(rows) || rows[i-1].Label != "Firewall" || rows[i+1].Label != "Auto Updates" {
		t.Fatalf("the Kernel row at %d of %+v", i, rows)
	}
	if row := rows[i]; row.State != component.StatusNotConfigured || row.Detail != "2 unset" {
		t.Errorf("the Kernel row %+v", row)
	}
}
