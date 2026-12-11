package configscreen_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/hostfake"
	configscreen "github.com/abbott/hardn/pkg/screens/config"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/nav"
	"github.com/abbott/hardn/pkg/ui/prompt"
	"github.com/abbott/hardn/pkg/ui/screen"
	"github.com/abbott/hardn/pkg/ui/term"
	"github.com/abbott/hardn/pkg/ui/uitest"
)

// The files the Configuration screen's tests show, each loaded by the real loader
// (config.Read) from a fake host that holds the file alone. Synthetic values only.

const etc = "/etc/hardn/hardn.yml"

// typical is a hardn.yml that sets some keys and leaves the rest out.
const typical = "username: george\nsshKeys:\n  - \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISYNTHETICKEY george@laptop-1\"\n" +
	"sshPort: 2222\npermitRootLogin: \"no\"\nconfigureDns: true\nnameservers:\n  - 192.0.2.53\n  - 192.0.2.54\nenableAutoUpdates: true\n"

// rowKeys are the keys the screen has a row for: screen.ConfigKeys,
// without DNS's while config.DNSSupport is off.
func rowKeys() []string { return dnsOn(screen.ConfigKeys()...) }

// dnsOn is want, without the strings that name DNS or its keys when
// config.DNSSupport is off: the screen has no DNS section then.
func dnsOn(want ...string) []string {
	if config.DNSSupport {
		return want
	}
	return slices.DeleteFunc(want, func(w string) bool {
		return strings.Contains(w, "DNS") || strings.Contains(w, "configureDns") || strings.Contains(w, "nameservers")
	})
}

// read is yml at path as hardn loads it.
func read(t *testing.T, path, yml string) *config.Config {
	t.Helper()
	h := hostfake.New(host.Options{})
	h.AddFile(path, []byte(yml), 0o600, 0, 0)
	cfg, err := config.Read(context.Background(), h, path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// found is a file that is there, looked for by by.
func found(path string, by config.FoundBy) config.Found {
	return config.Found{Path: path, By: by, Exists: true}
}

// off is hardn's environment off a terminal, 80 columns.
func off() term.Env { return term.Resolve(term.Options{}, term.Facts{Width: 80, Height: 24}) }

// played is one run of the screen: what it wrote with the answers echoed, what Run
// returned, how many lines were left unread.
type played struct {
	out    string
	err    error
	unread int
}

// play runs the screen on cfg and f, plain at 80 columns, the user typing lines.
func play(cfg *config.Config, f config.Found, lines ...string) played {
	var out bytes.Buffer
	env := off()
	ty := uitest.NewTypist(&out, lines...)
	err := configscreen.Run(context.Background(), configscreen.Options{
		Prompter: nav.Prompter{Ctx: component.NewCtx(env), In: prompt.New(ty, false), Out: env.Writer(&out)},
		Config:   cfg, Found: f,
		System: hostfake.New(host.Options{}), NewEngine: func(progress func(engine.Event)) *engine.Engine {
			return newEngine(hostfake.New(host.Options{}), progress)
		},
	})
	return played{out.String(), err, ty.Unread()}
}

// has fails t for each of want that out does not hold.
func has(t *testing.T, name, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("%s: no %q in:\n%s", name, w, out)
		}
	}
}

// TestFrom: the file and how it was found, in the decided words: -f, HARDN_CONFIG,
// the search path; then the screen's sections, Return alone and its hint.
func TestFrom(t *testing.T) {
	for _, tt := range []struct {
		path string
		by   config.FoundBy
		from string
	}{
		{"/root/site.yml", config.FoundFlag, "-f"},
		{"/home/george/.config/hardn/hardn.yml", config.FoundEnv, "HARDN_CONFIG"},
		{etc, config.FoundSearch, "Search path"},
	} {
		p := play(read(t, tt.path, typical), found(tt.path, tt.by), "0")
		if p.err != nil || p.unread != 0 {
			t.Errorf("%s: Run = %v, %d unread", tt.from, p.err, p.unread)
		}
		has(t, tt.from, p.out, dnsOn("# Configuration ###", "  File ---", "   -  Path                 "+tt.path+"\n", "   -  From                 "+tt.from+"\n",
			"  Users ---", "  SSH ---", "  Firewall ---", "  DNS ---", "  Auto Updates ---", "  Backup ---", "  General ---",
			"  Select an option", "   1) Edit a setting       Change a key in hardn.yml", "   0) Return", "[0-1 or q]:")...)
		not := []string{"not found", "hardn is using its defaults.", "Not used", "None found", "2)", "Start hardn again"}
		if !config.DNSSupport { // typical's DNS keys are under Not used, and the screen has no DNS section
			not = append(slices.DeleteFunc(not, func(w string) bool { return w == "Not used" }), "  DNS ---")
		}
		for _, w := range not {
			if strings.Contains(p.out, w) {
				t.Errorf("%s: %q in:\n%s", tt.from, w, p.out)
			}
		}
	}
}

// TestNoFile: with no file anywhere, and with one that -f or HARDN_CONFIG names and
// is not there, the screen says so, that the defaults are in use and how to create
// one, with no item to edit, every row a default. A configuration loaded from no file reads so whatever found says is there.
func TestNoFile(t *testing.T) {
	for _, tt := range []struct {
		name string
		f    config.Found
		want []string
		not  string
	}{
		{"none", config.Found{}, []string{"   -  Path                 None found\n"}, "From"},
		{"-f missing", config.Found{Path: "/root/site.yml", By: config.FoundFlag},
			[]string{"  [ ] Path                 /root/site.yml not found\n", "   -  From                 -f\n"}, "None found"},
		{"HARDN_CONFIG missing", config.Found{Path: "/home/george/hardn.yml", By: config.FoundEnv},
			[]string{"  [ ] Path                 /home/george/hardn.yml not found\n", "   -  From                 HARDN_CONFIG\n"}, "None found"},
		{"none loaded, one on the search path", found(etc, config.FoundSearch), []string{"   -  Path                 None found\n"}, etc},
		{"none loaded, -f's there", found("/root/site.yml", config.FoundFlag), []string{"  [ ] Path                 /root/site.yml not found\n"}, "None found"},
	} {
		p := play(config.DefaultConfig(), tt.f, "0")
		if p.err != nil {
			t.Errorf("%s: Run = %v", tt.name, p.err)
		}
		has(t, tt.name, p.out, append(tt.want, "   -  hardn is using its defaults.\n   -  Start hardn again to create one.\n", "[0 or q]:", "   -  users                None (default)\n",
			"   -  sshPort              22 (default)\n", "   -  confirmTimeout       3m (default)\n")...)
		if strings.Contains(p.out, tt.not) || strings.Contains(p.out, "Edit a setting") {
			t.Errorf("%s: %q in:\n%s", tt.name, tt.not, p.out)
		}
		for _, l := range strings.Split(p.out, "\n") {
			if rest, ok := strings.CutPrefix(l, "   -  "); ok && !strings.HasSuffix(l, "(default)") &&
				!slices.ContainsFunc([]string{"Path", "From", "hardn is using", "Start hardn again"}, func(k string) bool { return strings.HasPrefix(rest, k) }) {
				t.Errorf("%s: a row that is no default: %q", tt.name, l)
			}
		}
	}
}

// TestDefaultsMarked: a key the file sets shows its value alone, a key it leaves out
// or leaves null "(default)"; an empty confirmTimeout is the default; permitRootLogin
// is what the file asks, the deprecated disableRoot: true as "no", and Not set where
// it asks nothing; users is the deprecated username and sshKeys as one user, their
// keys a count, never a key.
func TestDefaultsMarked(t *testing.T) {
	p := play(read(t, etc, typical), found(etc, config.FoundSearch), "0")
	has(t, "typical", p.out, dnsOn(
		"   -  users                george (1 key)\n",
		"   -  sshPort              2222\n", "   -  permitRootLogin      no\n",
		"   -  enableUfwSshPolicy   false (default)\n", "   -  ufwAppProfiles       None (default)\n", "   -  ufwTrustedInterfaces None (default)\n",
		"   -  configureDns         true\n", "   -  nameservers          2: 192.0.2.53, 192.0.2.54\n",
		"   -  enableAutoUpdates    true\n",
		"   -  enableBackups        true (default)\n", "   -  backupPath           /var/backups/hardn (default)\n",
		"   -  dryRun               false (default)\n", "   -  confirmTimeout       3m (default)\n")...)
	if strings.Contains(p.out, "AAAAC3") || strings.Contains(p.out, "george@laptop-1") {
		t.Errorf("a key's text:\n%s", p.out)
	}
	p = play(read(t, etc, "sshPort:\nnameservers: ~\nconfirmTimeout: \"\"\ndisableRoot: true\nsshKeys: [a, b]\nenableBackups: true\nufwTrustedInterfaces: [tailscale0]\n"+
		"ufwAppProfiles:\n  - name: tailscale\n    ports: [\"41641/udp\"]\n  - name: web\n    ports: [\"443/tcp\"]\n"), found(etc, config.FoundSearch), "0")
	has(t, "as the loader reads", p.out, dnsOn("   -  sshPort              22 (default)\n", "   -  nameservers          None (default)\n",
		"   -  confirmTimeout       3m (default)\n", "   -  permitRootLogin      no\n", "   -  users                None (default)\n",
		"   -  enableBackups        true\n", "   -  ufwTrustedInterfaces 1: tailscale0\n", "   -  ufwAppProfiles       tailscale, web\n")...)
	for _, k := range []string{"username", "sshKeys", "adminNoPassword"} {
		if strings.Contains(p.out, k) {
			t.Errorf("the deprecated %s has a row:\n%s", k, p.out)
		}
	}
	for yml, row := range map[string]string{
		"username: george\n":                               "   -  permitRootLogin      Not set (default)\n",
		"permitRootLogin: false\n":                         "   -  permitRootLogin      no\n",
		"permitRootLogin: true\n":                          "   -  permitRootLogin      yes\n",
		"permitRootLogin: prohibit-password\n":             "   -  permitRootLogin      prohibit-password\n",
		"permitRootLogin: \"forced-commands-only\"\n":      "   -  permitRootLogin      forced-commands-only\n",
		"disableRootSSH: true\npermitRootLogin: \"yes\"\n": "   -  permitRootLogin      yes\n",
		"disableRootSSH: false\n":                          "   -  permitRootLogin      Not set (default)\n",
	} {
		p = play(read(t, etc, yml), found(etc, config.FoundSearch), "0")
		has(t, yml, p.out, row)
		if strings.Contains(p.out, "disableRoot") {
			t.Errorf("%q: disableRootSSH has a row:\n%s", yml, p.out)
		}
	}
}

// TestLongValueKeepsItsNote: a value too wide to sit beside its key with its note
// goes under the key, that row alone, the note whole: a missing file's long
// path; one too wide even there is cut ahead of the note. (A long default
// is pkg/ui/screen's TestConfigRows.)
func TestLongValueKeepsItsNote(t *testing.T) {
	long := "/home/george/" + strings.Repeat("deep/", 12) + "hardn.yml"
	p := play(config.DefaultConfig(), config.Found{Path: long, By: config.FoundEnv}, "0")
	has(t, "a long missing path", p.out, "  [ ] Path\n      /home/george/deep/deep/deep/deep/deep/deep/de... not found\n")
	uitest.AssertFits(t, p.out, 80)
}

// TestSyslogServersRow: syslogServers is its servers' addresses alone
// (_internal/docs/engineering/engine/design-syslog-servers.md §2.1); three over the row's width go
// under the key, whole; a list that is not valid says so; none is None; and
// logForwarding, the key before it, is not read and not listed.
func TestSyslogServersRow(t *testing.T) {
	const three = "syslogServers:\n  - server: logs.example.net\n    protocol: tls\n    caFile: /etc/ssl/example-ca.pem\n  - server: 192.0.2.51\n  - server: 192.0.2.52\n    protocol: udp\n"
	p := play(read(t, etc, three), found(etc, config.FoundSearch), "0")
	has(t, "three", p.out, "   -  syslogServers\n      logs.example.net, 192.0.2.51, 192.0.2.52\n")
	p = play(read(t, etc, "syslogServers:\n  - server: 192.0.2.51\n    port: 1514\n"), found(etc, config.FoundSearch), "0")
	has(t, "one", p.out, "   -  syslogServers        192.0.2.51\n")
	p = play(read(t, etc, "syslogServers:\n  - server: 192.0.2.51\n  - server: 192.0.2.51\n"), found(etc, config.FoundSearch), "0")
	has(t, "a server twice", p.out, "   -  syslogServers        Not valid\n")
	p = play(read(t, etc, "syslogServers:\n  - protocol: udp\n"), found(etc, config.FoundSearch), "0")
	has(t, "a block with no server", p.out, "   -  syslogServers        Not valid\n")
	p = play(read(t, etc, "syslogServers: []\n"), found(etc, config.FoundSearch), "0")
	has(t, "an empty list", p.out, "   -  syslogServers        None\n")
	p = play(read(t, etc, "logForwarding:\n  server: 192.0.2.50\n"), found(etc, config.FoundSearch), "0")
	has(t, "logForwarding", p.out, "   -  syslogServers        None (default)\n")
	if strings.Contains(p.out, "logForwarding") || strings.Contains(p.out, "192.0.2.50") {
		t.Errorf("logForwarding is shown:\n%s", p.out)
	}
	uitest.AssertFits(t, p.out, 80)
}

// TestNotUsed: the keys the file sets that nothing reads, in the start-up warning's
// order: logFile where it names another path, then the retired keys, each with its
// value where that is one word or number; a retired key at its old default, and a
// mistyped key, are not listed. permitRootLogin, which Run All reads, is never
// listed, whatever its value (_internal/docs/engineering/engine/design-root-login-key.md §7); nor
// is sshListenAddress, used again and a row of SSH's
// (_internal/docs/engineering/engine/design-ssh-listen-address.md).
func TestNotUsed(t *testing.T) {
	yml := typical + "sudoNoPassword: false\nenableLynis: true\nsshListenAddress: 192.0.2.10\nsshAllowedUsers: [bob]\n" +
		"logFile: /srv/log/hardn.log\nenableAppArmor: false\nusernme: typo\n"
	yml = strings.Replace(yml, "permitRootLogin: \"no\"", "permitRootLogin: \"yes\"", 1)
	p := play(read(t, etc, yml), found(etc, config.FoundSearch), "0")
	_, section, ok := strings.Cut(p.out, "  Not used ---")
	if !ok {
		t.Fatalf("no Not used section:\n%s", p.out)
	}
	rows, _, _ := strings.Cut(strings.TrimLeft(section, "-\n"), "\n\n")
	want := "  [ ] logFile              /srv/log/hardn.log\n" +
		"  [ ] enableLynis          true\n  [ ] sudoNoPassword       false"
	if !config.DNSSupport { // typical's DNS keys, not used either
		want += "\n  [ ] configureDns         true\n  [ ] nameservers          [\"192.0.2.53\",\"192.0.2.54\"]"
	}
	if rows != want {
		t.Errorf("Not used:\n%s\nwant:\n%s", rows, want)
	}
	has(t, "permitRootLogin's row", p.out, "   -  permitRootLogin      yes\n")
	has(t, "sshListenAddress' row", p.out, "   -  sshListenAddress     192.0.2.10\n")
	if strings.Contains(p.out, "enableAppArmor") || strings.Contains(p.out, "usernme") {
		t.Errorf("a key at its old default, or a mistyped one, is listed:\n%s", p.out)
	}
}

// TestSafe: a control character in any string of the file's, or in the path, never
// reaches the terminal.
func TestSafe(t *testing.T) {
	yml := "username: \"a\\e[2Jb\"\nbackupPath: \"/var/\\u202Ebackups\"\nnameservers: [\"192.0.2.53\\a\"]\nufwTrustedInterfaces: [\"t\\e]0;x\\a\"]\n" +
		"confirmTimeout: \"3m\\e[1m\"\nsshConfigFile: \"/etc/ssh/\\r\\nx\"\nlogFile: \"/srv/\\e[31mlog\"\nsshKeyPath: \".ssh\\e[0m\"\n" +
		"ufwAppProfiles:\n  - name: \"web\\e[5m\"\n    ports: [\"443/tcp\"]\n"
	const odd = "/etc/hardn/\x1b[2Jhardn.yml"
	p := play(read(t, odd, yml), found(odd, config.FoundFlag), "0")
	if p.err != nil {
		t.Fatal(p.err)
	}
	for _, r := range p.out {
		if (r < 0x20 && r != '\n') || r == 0x7f || r == 0x202e {
			t.Fatalf("%U reaches the terminal:\n%q", r, p.out)
		}
	}
	has(t, "safe", p.out, "users                Not valid\n", "/var/<U+202E>backups\n", "/etc/hardn/^[[2Jhardn.yml\n", ".ssh^[[0m\n")
}

// TestTheFilesOwn: dryRun is the file's, not the session's: -n makes the session
// plan only, and the screen does not show it.
func TestTheFilesOwn(t *testing.T) {
	cfg := read(t, etc, "sshPort: 2222\n")
	cfg.ResolveDryRun(true, true) // -n
	p := play(cfg, found(etc, config.FoundSearch), "0")
	has(t, "-n", p.out, "   -  dryRun               false (default)\n", "   -  users                None (default)\n")
	cfg = read(t, etc, "username: george\ndryRun: true\n")
	cfg.ResolveDryRun(true, false) // --dry-run=false
	p = play(cfg, found(etc, config.FoundSearch), "0")
	has(t, "the file's", p.out, "   -  dryRun               true\n", "   -  users                george (no key)\n")
}

// TestTheFileRead: the screen names the file hardn read and how it found it then,
// whatever found says of another path: -f's file, relative, by its absolute path; a
// file read where found says none was there, as the first run's offer creates one,
// with no "From", a mistyped -f's and a missing HARDN_CONFIG's too.
func TestTheFileRead(t *testing.T) {
	const site = "/root/site.yml"
	for _, tt := range []struct {
		name, path string
		f          config.Found
		want       string
		not        []string
	}{
		{"-f, relative", site, found("site.yml", config.FoundFlag), "   -  Path                 " + site + "\n   -  From                 -f\n", nil},
		{"created, said to be on the search path", etc, found(etc, config.FoundSearch), "   -  Path                 " + etc + "\n   -  From                 Search path\n", nil},
		{"another path found", etc, found("/root/other.yml", config.FoundSearch), "   -  Path                 " + etc + "\n   -  From                 Search path\n", []string{"other.yml"}},
		{"created, none found", site, config.Found{}, "   -  Path                 " + site + "\n\n", []string{"From"}},
		{"created, -f mistyped", etc, config.Found{Path: "/root/typo.yml", By: config.FoundFlag},
			"   -  Path                 " + etc + "\n\n", []string{"From", "typo.yml"}},
		{"created, HARDN_CONFIG's missing", etc, config.Found{Path: "/home/george/hardn.yml", By: config.FoundEnv},
			"   -  Path                 " + etc + "\n\n", []string{"From", "/home/george"}},
	} {
		p := play(read(t, tt.path, typical), tt.f, "0")
		if p.err != nil {
			t.Errorf("%s: Run = %v", tt.name, p.err)
		}
		has(t, tt.name, p.out, tt.want, "   -  users                george (1 key)\n", "   -  sshPort              2222\n")
		for _, w := range append(tt.not, "not found", "None found", "hardn is using its defaults.", "[ ] Path") {
			if strings.Contains(p.out, w) {
				t.Errorf("%s: %q in:\n%s", tt.name, w, p.out)
			}
		}
	}
}

// TestUsersRow: users' row lists each user with their keys counted, and
// adminNoPassword where their entry sets it; a list too long for the row goes
// under its key; an empty list the file writes is None, no default; one that
// is not valid says so; the deprecated username is the string hardn uses, not
// the number its YAML scalar also reads as.
func TestUsersRow(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISYNTHETICKEY "
	for yml, row := range map[string]string{
		"users:\n  - name: george\n    sshKeys: [\"" + key + "a\"]\n": "   -  users                george (1 key)\n",
		"users:\n  - name: george\n    sshKeys: [\"" + key + "a\"]\n  - name: carol\n    adminNoPassword: true\n    sshKeys: [\"" + key + "b\", \"" + key + "c\"]\n": "   -  users\n      george (1 key), carol (2 keys, adminNoPassword)\n",
		"users: []\n": "   -  users                None\n",
		"users:\n  - name: george\n  - name: george\n": "   -  users                Not valid\n",
		"users:\n  - name: root\n":                     "   -  users                Not valid\n",
		"username: 0755\n":                             "   -  users                0755 (no key)\n",
		"username: george\nusers:\n  - name: carol\n":  "   -  users                carol (no key)\n",
	} {
		p := play(read(t, etc, yml), found(etc, config.FoundSearch), "0")
		has(t, yml, p.out, row)
		if strings.Contains(p.out, "AAAAC3") {
			t.Errorf("%q: a key's text:\n%s", yml, p.out)
		}
	}
}

// TestStatusGroupRow: statusGroup's row is the name the file gives; None,
// the default, where it gives none; Not valid where it is no plain name.
func TestStatusGroupRow(t *testing.T) {
	for yml, row := range map[string]string{
		"sshPort: 22\n":                "   -  statusGroup          None (default)\n",
		"statusGroup: monitor\n":       "   -  statusGroup          monitor\n",
		"statusGroup: \"two words\"\n": "   -  statusGroup          Not valid\n",
	} {
		has(t, yml, play(read(t, etc, yml), found(etc, config.FoundSearch), "0").out, row)
	}
}

// TestMergedKeys: a key the file sets through a YAML merge shows the value hardn
// loaded and is no default.
func TestMergedKeys(t *testing.T) {
	cfg := read(t, etc, "base: &b {sshPort: 2222, username: al}\n<<: *b\n")
	if cfg.SshPort != 2222 || cfg.Username != "al" {
		t.Fatalf("loaded sshPort %d, username %q", cfg.SshPort, cfg.Username)
	}
	p := play(cfg, found(etc, config.FoundSearch), "0")
	has(t, "merged", p.out, "   -  sshPort              2222\n", "   -  users                al (no key)\n")
}

// TestKeys: 0 goes back (nil) and q quits (nav.ErrQuit); any other line is refused
// and asked again, the screen has one item; the end of the input aborts.
func TestKeys(t *testing.T) {
	cfg, f := read(t, etc, typical), found(etc, config.FoundSearch)
	if p := play(cfg, f, "0"); p.err != nil || p.unread != 0 {
		t.Errorf("0: Run = %v, %d unread", p.err, p.unread)
	}
	if p := play(cfg, f, "q", "0"); !errors.Is(p.err, nav.ErrQuit) || p.unread != 1 {
		t.Errorf("q: Run = %v, %d unread", p.err, p.unread)
	}
	p := play(cfg, f, "2", "x", "0")
	if p.err != nil || strings.Count(p.out, "Invalid option. Please try again.") != 2 || strings.Count(p.out, "# Configuration ###") != 1 {
		t.Errorf("1, x, 0: Run = %v:\n%s", p.err, p.out)
	}
	if p := play(cfg, f); !errors.Is(p.err, prompt.ErrAborted) {
		t.Errorf("the end of the input: Run = %v", p.err)
	}
}

// TestInvalidOptions: without a Prompter's In and Out or a Config, Run refuses and
// writes nothing.
func TestInvalidOptions(t *testing.T) {
	var out bytes.Buffer
	in := prompt.New(uitest.NewTypist(&out, "0"), false)
	for name, o := range map[string]configscreen.Options{
		"no In":     {Prompter: nav.Prompter{Out: &out}, Config: config.DefaultConfig()},
		"no Out":    {Prompter: nav.Prompter{In: in}, Config: config.DefaultConfig()},
		"no Config": {Prompter: nav.Prompter{In: in, Out: &out}},
	} {
		if err := configscreen.Run(context.Background(), o); !errors.Is(err, fs.ErrInvalid) || out.Len() != 0 {
			t.Errorf("%s: Run = %v, wrote %q", name, err, out.String())
		}
	}
}

// TestViewHasEveryKey: View gives a value for every key the screen has a row for,
// and no other.
func TestViewHasEveryKey(t *testing.T) {
	v := configscreen.View(config.DefaultConfig(), config.Found{})
	keys := rowKeys()
	if len(v.Values) != len(keys) {
		t.Errorf("%d values for %d keys", len(v.Values), len(keys))
	}
	for _, k := range keys {
		if _, ok := v.Values[k]; !ok {
			t.Errorf("no value for %s", k)
		}
	}
}

// TestEveryConfigKeyHasARow: every top-level yaml key of config.Config has a row,
// but for logFile, shown under "Not used" alone (TestNotUsed), disableRootSSH,
// deprecated and read as permitRootLogin's row, and username, sshKeys and
// adminNoPassword, deprecated and read as users' row; and every row is a key
// of Config's: a new key cannot go without a row unseen.
func TestEveryConfigKeyHasARow(t *testing.T) {
	notUsed := []string{"logFile", "disableRootSSH", "username", "sshKeys", "adminNoPassword"}
	if !config.DNSSupport {
		notUsed = append(notUsed, "configureDns", "nameservers") // no row: under Not used where the file sets them
	}
	rows := rowKeys()
	var keys []string
	for f := range reflect.TypeFor[config.Config]().Fields() {
		tag, ok := f.Tag.Lookup("yaml")
		if !ok {
			if f.IsExported() {
				t.Errorf("config.Config.%s has no yaml tag", f.Name)
			}
			continue
		}
		key, _, _ := strings.Cut(tag, ",")
		keys = append(keys, key)
		if slices.Contains(rows, key) == slices.Contains(notUsed, key) {
			t.Errorf("hardn.yml's %s: a row %t, Not used alone %t; want one of the two", key, slices.Contains(rows, key), slices.Contains(notUsed, key))
		}
	}
	for _, k := range append(rows, notUsed...) {
		if !slices.Contains(keys, k) {
			t.Errorf("%s is no yaml key of config.Config", k)
		}
	}
	if len(keys) < 10 {
		t.Errorf("read %d keys of config.Config: %v", len(keys), keys)
	}
}

// TestPrint: the report is View's, with no menu and no prompt; off a terminal plain,
// whatever the environment says of colour; nothing written without Out or a Config.
func TestPrint(t *testing.T) {
	cfg, found := config.DefaultConfig(), config.Found{Path: "/root/typo.yml", By: config.FoundFlag}
	var out bytes.Buffer
	env := term.Resolve(term.Options{Color: term.ColorAlways}, term.Facts{Width: 80, Height: 24})
	if err := configscreen.Print(configscreen.PrintOptions{Out: &out, Env: env, Config: cfg, Found: found}); err != nil {
		t.Fatal(err)
	}
	c := component.OffTerminal()
	var want bytes.Buffer
	_, _ = io.WriteString(c.Env.Writer(&want), configscreen.View(cfg, found).Report(c)+"\n")
	if got := out.String(); got != want.String() || strings.Contains(got, "\x1b") || strings.Contains(got, "Return") ||
		!strings.Contains(got, "/root/typo.yml") || !strings.Contains(got, "not found") {
		t.Errorf("the report:\n%s\nwant:\n%s", got, want.String())
	}
	out.Reset()
	for _, o := range []configscreen.PrintOptions{{Config: cfg}, {Out: &out}} {
		if err := configscreen.Print(o); !errors.Is(err, fs.ErrInvalid) || out.Len() != 0 {
			t.Errorf("configscreen.Print(%+v) = %v, wrote %q", o, err, out.String())
		}
	}
}
