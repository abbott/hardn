package configscreen_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/host"
	alpinepkg "github.com/abbott/hardn/pkg/host/alpine"
	"github.com/abbott/hardn/pkg/host/backup"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/logfwd"
	"github.com/abbott/hardn/pkg/host/revert"
	"github.com/abbott/hardn/pkg/output"
	configscreen "github.com/abbott/hardn/pkg/screens/config"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/nav"
	"github.com/abbott/hardn/pkg/ui/prompt"
	"github.com/abbott/hardn/pkg/ui/screen"
	"github.com/abbott/hardn/pkg/ui/term"
	"github.com/abbott/hardn/pkg/ui/theme"
	"github.com/abbott/hardn/pkg/ui/uitest"
	"github.com/abbott/hardn/pkg/version"
)

var now = time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)

var debian = detect.Facts{Platform: detect.Platform{Distro: detect.DistroDebian, Version: "13", Support: detect.Supported},
	Init: detect.Init{Kind: detect.Systemd, Running: detect.Yes}, Container: detect.Container{Detected: detect.No}}

// newEngine is an engine on h, progress its Options.Progress.
func newEngine(h *hostfake.System, progress func(engine.Event)) *engine.Engine {
	return engine.New(h, engine.Options{
		Revert:   revert.Options{Now: func() time.Time { return now }, Hardn: "/usr/local/bin/hardn"},
		Detect:   func(context.Context, host.System) (detect.Facts, error) { return debian, nil },
		Hold:     func() func() { return func() {} },
		PID:      5000,
		Backups:  backup.Settings{Path: backup.DefaultPath, Enabled: true},
		Progress: progress,
	})
}

// site is a host that holds yml at etc, and the file as hardn loads it.
func site(t *testing.T, yml string) (*hostfake.System, *config.Config) {
	t.Helper()
	h := hostfake.New(host.Options{})
	for _, d := range []string{"/etc", "/etc/hardn", "/var/lib", "/var/backups", "/run", "/var/log"} {
		h.AddDir(d, 0o755, 0, 0)
	}
	h.AddFile(etc, []byte(yml), 0o600, 0, 0)
	cfg, err := config.Read(context.Background(), h, etc)
	if err != nil {
		t.Fatal(err)
	}
	return h, cfg
}

// edit runs the screen on h and cfg, the user typing lines; set, when not
// nil, changes the options first.
func edit(h *hostfake.System, cfg *config.Config, set func(*configscreen.Options), lines ...string) played {
	var out bytes.Buffer
	env := off()
	ty := uitest.NewTypist(&out, lines...)
	o := configscreen.Options{
		Prompter: nav.Prompter{Ctx: component.NewCtx(env), In: prompt.New(ty, false), Out: env.Writer(&out)},
		Config:   cfg, Found: found(etc, config.FoundSearch), System: h, Facts: debian, LogPath: output.LegacyLogPath,
		Now:       func() time.Time { return now },
		NewEngine: func(progress func(engine.Event)) *engine.Engine { return newEngine(h, progress) },
	}
	if set != nil {
		set(&o)
	}
	err := configscreen.Run(context.Background(), o)
	return played{out.String(), err, ty.Unread()}
}

// file is hardn.yml on h now.
func file(t *testing.T, h *hostfake.System) string {
	t.Helper()
	data, err := h.ReadFile(context.Background(), etc)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// key is a whole ed25519 public key, synthetic: its blob is seed 32 times.
func key(seed byte, comment string) string {
	blob := binary.BigEndian.AppendUint32(nil, 11)
	blob = append(blob, "ssh-ed25519"...)
	blob = binary.BigEndian.AppendUint32(blob, 32)
	blob = append(blob, bytes.Repeat([]byte{seed}, 32)...)
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + " " + comment
}

// item is key's number under "Edit a setting", as the user types it: the
// keys after configureDns are one lower with config.DNSSupport off.
func item(key string) string {
	keys := screen.ConfigEditKeys()
	if !config.DNSSupport {
		keys = slices.DeleteFunc(keys, func(k string) bool { return k == "configureDns" })
	}
	return strconv.Itoa(slices.Index(keys, key) + 1)
}

// row is key's row under "Edit a setting", up to its value.
func row(key string) string { return fmt.Sprintf("%4s) %-21s", item(key), key) }

// done is the transcript's part that ends one save.
const done = "  [+] Save the configuration  Done\n\n# Operation Successful\n"

// TestEditSaves: each kind of key saved, "Edit a setting" (1) then the key:
// only its lines change, comments kept; a key the file does not hold is
// added, one set back to its default written as that; a list takes one
// entry a save and its last one leaves []; then the line saying where the
// key acts, and the screen drawn again from the saved file.
func TestEditSaves(t *testing.T) {
	k1, k2 := key(1, "george@laptop-1"), key(2, "bob@pc")
	for _, tt := range []struct {
		name  string
		yml   string
		lines []string
		file  string
		saves int
		want  []string
	}{
		{"a yes/no key the file does not hold", "# site\nusername: george\n", []string{item("kernel"), "y"}, "# site\nusername: george\nkernel: true\n", 1,
			[]string{"# kernel ####", "  Save kernel: true? [y/N, 0 or q]: y", "\n  Run All applies it.\n", row("kernel") + "true\n"}},
		{"a yes/no key back to its default", "kernel: true # on\n", []string{item("kernel"), "y"}, "kernel: false # on\n", 1, []string{"  Save kernel: false? [y/N, 0 or q]: y"}},
		{"permitRootLogin typed, its comment kept", "permitRootLogin: false # root\nenableUfwSshPolicy: true\n", []string{"3", "prohibit-password", "y"},
			"permitRootLogin: prohibit-password # root\nenableUfwSshPolicy: true\n", 1,
			[]string{"  Enter root login [no] [0 or q]: prohibit-password\n", "      -permitRootLogin: false # root\n      +permitRootLogin: prohibit-password # root\n",
				"  Save permitRootLogin? [y/N, 0 or q]: y", "\n  Run All applies it.\n", "   3) permitRootLogin      prohibit-password\n"}},
		{"permitRootLogin: forced-commands-only", "permitRootLogin: \"no\"\n", []string{"3", "forced-commands-only", "y"}, "permitRootLogin: \"forced-commands-only\"\n", 1,
			[]string{"   3) permitRootLogin      forced-commands-only\n"}},
		{"permitRootLogin: yes over the bool", "permitRootLogin: false\n", []string{"3", "yes", "y"}, "permitRootLogin: \"yes\"\n", 1, []string{"   3) permitRootLogin      yes\n"}},
		{"permitRootLogin: no, where the file has no line", "username: george\n", []string{"3", "no", "y"}, "username: george\npermitRootLogin: \"no\"\n", 1,
			[]string{"   3) permitRootLogin      Not set\n", "  Enter root login, as sshd's PermitRootLogin [0 or q]: no\n", "   3) permitRootLogin      no\n"}},
		{"permitRootLogin: no over disableRootSSH true", "disableRootSSH: true\n", []string{"3", "", "y"}, "disableRootSSH: true\npermitRootLogin: \"no\"\n", 1,
			[]string{"  Enter root login [no] [0 or q]: \n"}},
		{"permitRootLogin: a value that is none of the four", "permitRootLogin: \"no\"\n", []string{"3", "sometimes", "without-password", "yes", "y"}, "permitRootLogin: \"yes\"\n", 1,
			[]string{"Not no, prohibit-password, forced-commands-only or yes"}},
		{"permitRootLogin: without-password, Enter writes the new spelling", "permitRootLogin: without-password # root\nusername: george\n", []string{"3", "", "y"},
			"permitRootLogin: prohibit-password # root\nusername: george\n", 1,
			[]string{"  Enter root login [prohibit-password] [0 or q]: \n", "      -permitRootLogin: without-password # root\n      +permitRootLogin: prohibit-password # root\n"}},
		{"permitRootLogin: without-password, another key saved", "permitRootLogin: without-password\nusername: george\n", []string{"2", "2022", "y"},
			"permitRootLogin: without-password\nusername: george\nsshPort: 2022\n", 1, nil},
		{"permitRootLogin as it is", "permitRootLogin: \"no\"\n", []string{"3", ""}, "permitRootLogin: \"no\"\n", 0, []string{"  Nothing needs changing.\n"}},
		{"enableUfwSshPolicy", "disableRootSSH: true\nenableUfwSshPolicy: true\nconfigureDns: true\n", []string{"4", "y"}, "disableRootSSH: true\nenableUfwSshPolicy: false\nconfigureDns: true\n", 1,
			[]string{"  Save enableUfwSshPolicy: false? [y/N, 0 or q]: y", "\n  Run All applies it.\n", "   4) enableUfwSshPolicy   false\n"}},
		{"configureDns", "disableRootSSH: true\nenableUfwSshPolicy: true\nconfigureDns: true\n", []string{item("configureDns"), "y"}, "disableRootSSH: true\nenableUfwSshPolicy: true\nconfigureDns: false\n", 1,
			[]string{"  Save configureDns: false? [y/N, 0 or q]: y", "\n  Run All applies it.\n", row("configureDns") + "false\n"}},
		{"checkReleases", "username: george\n", []string{item("checkReleases"), "y"}, "username: george\ncheckReleases: true\n", 1, []string{"\n  From the next start.\n"}},
		{"enableAutoUpdates", "username: george\n", []string{item("enableAutoUpdates"), "y"}, "username: george\nenableAutoUpdates: true\n", 1, []string{"\n  Run All applies it.\n"}},
		{"sshPort, its comment kept", "username: george\nsshPort: 2222 # moved\ndisableRootSSH: true\n", []string{"2", "2022", "y"},
			"username: george\nsshPort: 2022 # moved\ndisableRootSSH: true\n", 1,
			[]string{"  Enter SSH port [2222] [0 or q]: 2022\n", "      -sshPort: 2222 # moved\n      +sshPort: 2022 # moved\n", "  Save sshPort? [y/N, 0 or q]: y",
				"\n  sshd's port is not changed. Change it under SSH (2).\n", "   2) sshPort              2022\n"}},
		{"sshPort back to its default", "sshPort: 2222\n", []string{"2", "22", "y"}, "sshPort: 22\n", 1, nil},
		{"sshPort as it is", "username: george\n", []string{"2", ""}, "username: george\n", 0, []string{"  Nothing needs changing.\n"}},
		{"sshPort declined", "sshPort: 2222\n", []string{"2", "2022", "n"}, "sshPort: 2222\n", 0, []string{"# Operation Cancelled"}},
		{"confirmTimeout set, then emptied", "username: george\n", []string{item("confirmTimeout"), "5m", "y", item("confirmTimeout"), "", "y"}, "username: george\nconfirmTimeout: \"\"\n", 2,
			[]string{row("confirmTimeout") + "5m\n", "+confirmTimeout: 5m\n"}},
		{"users: two added, a key each, all removed", "sshPort: 22\n",
			[]string{"1", "1", "george", "y", "1", "carol", "y", "3", "1", k1, "y", "3", "2", k2, "y", "4", "1", "y", "2", "1", "y", "2", "1", "y"}, "sshPort: 22\nusers: []\n", 7,
			[]string{"  Enter username [0 or q]: george\n", "      +users:\n      +  - name: george\n", "  Save users? [y/N, 0 or q]: y", "\n  Run All applies it.\n",
				"   -  User                 george, no key\n   -  User                 carol, no key\n", "   1. Select a user\n", "   2. Enter SSH public key [0 or q]: ",
				"   -  User                 george, 1 key\n", "  Select a key to remove\n", "george: ssh-ed25519 george@laptop-1 SHA256:", "carol: ssh-ed25519 bob@pc SHA256:",
				"  Select a user to remove\n", "   -  User                 None\n", "   1) Add user\n\n   0) Return"}},
		{"users: a key for the one user, the entry's comment kept", "users:\n  - name: george # admin\n    adminNoPassword: true\n", []string{"1", "3", k1, "y"},
			"users:\n  - name: george # admin\n    adminNoPassword: true\n    sshKeys:\n      - " + k1 + "\n", 1,
			[]string{"   -  User                 george, no key, adminNoPassword\n", "   1) Add user\n   2) Remove user\n   3) Add key\n\n   0) Return", "  Enter SSH public key [0 or q]: ",
				"   -  User                 george, 1 key, adminNoPassword\n", "   4) Remove key\n"}},
		{"users: the deprecated keys' user carried over", "username: george # him\nsshKeys:\n  - \"" + k1 + "\"\nadminNoPassword: true\nsshPort: 22\n", []string{"1", "1", "carol", "y"},
			"username: \"\" # him\nsshKeys: []\nadminNoPassword: false\nsshPort: 22\nusers:\n  - name: george\n    adminNoPassword: true\n    sshKeys:\n      - " + k1 + "\n  - name: carol\n", 1,
			[]string{"   1) users                george (1 key, adminNoPassword)\n", "      -username: george # him\n", "      +username: \"\" # him\n      +sshKeys: []\n      +adminNoPassword: false\n",
				"   -  User                 george, 1 key, adminNoPassword\n   -  User                 carol, no key\n"}},
		{"users: old keys with no username stay as written", "sshKeys:\n  - \"" + k1 + "\"\nadminNoPassword: true\n", []string{"1", "1", "carol", "y"},
			"sshKeys:\n  - \"" + k1 + "\"\nadminNoPassword: true\nusers:\n  - name: carol\n", 1, nil},
		{"users: old keys beside users stay as written", "username: george\nsshKeys:\n  - \"" + k1 + "\"\nusers:\n  - name: dave\n", []string{"1", "1", "carol", "y"},
			"username: george\nsshKeys:\n  - \"" + k1 + "\"\nusers:\n  - name: dave\n  - name: carol\n", 1, nil},
		{"users: the deprecated keys' user removed", "username: george\n", []string{"1", "2", "1", "y"}, "username: \"\"\n", 1, []string{"   -  User                 None\n"}},
		{"ntpServers: one added, both removed", "ntpServers:\n  - time.example.net # ours\n", []string{item("ntpServers"), "1", "192.0.2.10", "y", "2", "1", "y", "2", "1", "y"}, "ntpServers: []\n", 3,
			[]string{"      +  - 192.0.2.10\n", "\n  Set them under NTP Settings, or with Run All.\n", "   -  Server               time.example.net\n   -  Server               192.0.2.10\n",
				"  Select a server to remove\n", "   1) Add server\n\n   0) Return"}},
		{"syslogServers: two added, both removed", "username: george\n",
			[]string{item("syslogServers"), "1", "192.0.2.50", "udp", "1514", "y", "1", "logs.example.net", "", "", "y", "2", "1", "y", "2", "1", "y"}, "username: george\nsyslogServers: []\n", 4,
			[]string{"      +  - server: 192.0.2.50\n      +    port: 1514\n      +    protocol: udp\n", "      +  - server: logs.example.net\n\n",
				"\n  Set them under Syslog Settings, or with Run All.\n", "   -  Server               192.0.2.50:1514 UDP\n   -  Server               logs.example.net:514 TCP\n", "   3. Enter port [514] [0 or q]: "}},
		{"sshListenAddress: the one address made a list, one added, both removed", "sshListenAddress: 192.0.2.10 # lan\n",
			[]string{item("sshListenAddress"), "1", "2001:db8::10", "y", "2", "1", "y", "2", "1", "y"}, "sshListenAddress: [] # lan\n", 3,
			[]string{row("sshListenAddress") + "192.0.2.10\n", "      +sshListenAddress: [192.0.2.10, '2001:db8::10'] # lan\n",
				"\n  Run All adds no address. Add it under SSH, Listen address.\n", "\n  Run All applies it.\n",
				"   -  Address              192.0.2.10\n   -  Address              2001:db8::10\n", "  Select an address to remove\n", "   1) Add address\n\n   0) Return"}},
		{"sshListenAddress: where the file has no line", "username: george\n", []string{item("sshListenAddress"), "1", "192.0.2.10", "y"}, "username: george\nsshListenAddress:\n  - 192.0.2.10\n", 1,
			[]string{"   -  Address              None\n", "   1) Add address\n   2) Remove address\n"}},
		{"syslogServers: tls", "username: george\n", []string{item("syslogServers"), "1", "logs.example.net", "tls", "", "/etc/ssl/ca.pem", "y"},
			"username: george\nsyslogServers:\n  - server: logs.example.net\n    protocol: tls\n    caFile: /etc/ssl/ca.pem\n", 1,
			[]string{"   3. Enter port [6514] [0 or q]: ", "   4. Enter CA file [0 or q]: /etc/ssl/ca.pem", "   -  Server               logs.example.net:6514 TLS\n"}},
	} {
		if tt.name == "configureDns" && !config.DNSSupport {
			continue // DNS support is off: Edit a setting has no configureDns
		}
		h, cfg := site(t, tt.yml)
		p := edit(h, cfg, nil, append(append([]string{"1"}, tt.lines...), "q")...)
		if !errors.Is(p.err, nav.ErrQuit) || p.unread != 0 {
			t.Errorf("%s: Run = %v, %d unread", tt.name, p.err, p.unread)
		}
		if got := file(t, h); got != tt.file {
			t.Errorf("%s: the file is\n%s\nwant\n%s\n%s", tt.name, got, tt.file, p.out)
		}
		if n := strings.Count(p.out, done); n != tt.saves {
			t.Errorf("%s: %d saves, want %d:\n%s", tt.name, n, tt.saves, p.out)
		}
		has(t, tt.name, p.out, tt.want...)
		if data := []byte(file(t, h)); !cfg.LoadedFrom(data) {
			t.Errorf("%s: the screen does not hold the file as saved", tt.name)
		}
	}
}

// TestEditListenActs: what sshListenAddress's save says of Run All, which
// only narrows sshd to the list: an address added is not Run All's to add;
// one removed with another left, Run All applies; the last removed, nothing.
func TestEditListenActs(t *testing.T) {
	const add, applies = "Run All adds no address. Add it under SSH, Listen address.", "Run All applies it."
	for _, tt := range []struct {
		name, yml    string
		lines        []string
		adds, applys int
	}{
		{"one added", "sshListenAddress: 192.0.2.10\n", []string{item("sshListenAddress"), "1", "2001:db8::10", "y"}, 1, 0},
		{"the first added", "username: george\n", []string{item("sshListenAddress"), "1", "192.0.2.10", "y"}, 1, 0},
		{"one of two removed", "sshListenAddress: [192.0.2.10, 192.0.2.11]\n", []string{item("sshListenAddress"), "2", "1", "y"}, 0, 1},
		{"the last removed", "sshListenAddress: 192.0.2.10\n", []string{item("sshListenAddress"), "2", "1", "y"}, 0, 0},
	} {
		h, cfg := site(t, tt.yml)
		p := edit(h, cfg, nil, append(append([]string{"1"}, tt.lines...), "q")...)
		if a, r := strings.Count(p.out, add), strings.Count(p.out, applies); a != tt.adds || r != tt.applys || strings.Count(p.out, done) != 1 {
			t.Errorf("%s: %d of %q, %d of %q, want %d and %d, one save:\n%s", tt.name, a, add, r, applies, tt.adds, tt.applys, p.out)
		}
	}
}

// TestEditListKept: one entry removed from a list leaves the others,
// each with its comment.
func TestEditListKept(t *testing.T) {
	h, cfg := site(t, "syslogServers:\n  - server: 192.0.2.50 # first\n  - server: 192.0.2.51 # second\n    protocol: udp\nsshPort: 2222\n")
	p := edit(h, cfg, nil, "1", item("syslogServers"), "2", "1", "y", "q")
	if got, want := file(t, h), "syslogServers:\n  - server: 192.0.2.51 # second\n    protocol: udp\nsshPort: 2222\n"; got != want {
		t.Errorf("the file is\n%s\n%s", got, p.out)
	}
}

// TestEditRefused: an answer that is not valid is refused under its field
// and asked again, and nothing is saved: a port, a user name, a timeout, a
// key, an NTP server and each field of a syslog server, the whole list's
// check among them.
func TestEditRefused(t *testing.T) {
	yml := "username: george\nsshKeys:\n  - \"" + key(1, "george@laptop-1") + "\"\nntpServers:\n  - time.example.net\nsyslogServers:\n  - server: 192.0.2.50\n"
	for _, tt := range []struct {
		name  string
		lines []string
		want  []string
	}{
		{"port", []string{"2", "99999", "0", "22x", "65536", "-1"}, []string{"  (x) Not a port between 1 and 65535\n  Enter SSH port [22] [0 or q]: "}},
		{"user", []string{"1", "1", "George", "1bob", "a b", "", "root", "george"}, []string{"  (x) Use lower-case letters, digits, - and _, starting with a\n      letter or _, up to 32\n  Enter username [0 or q]: ",
			"root can't be listed\n", "george is in users already"}},
		{"timeout", []string{item("confirmTimeout"), "soon", "30s", "59"}, []string{"  (x) Not a time of 1m or more, such as 90s or 5m\n  Enter confirm timeout (Enter for 3m) [0 or q]: "}},
		{"key", []string{"1", "3", "ssh-ed25519 AAAA george", "not a key", ""}, []string{"  (x) Not an SSH public key hardn takes\n  Enter SSH public key [0 or q]: "}},
		{"key twice", []string{"1", "3", key(1, "again")}, []string{"george has this key already"}},
		{"ntp", []string{item("ntpServers"), "1", "2001:db8::1", "time_example", "", "TIME.example.net"},
			[]string{"  (x) An IPv6 address, which hardn does not set yet\n  Enter NTP server [0 or q]: ", "  (x) Not an IPv4 address or a host name\n", "  (x) Server 2 is named twice\n"}},
		{"listen address", []string{item("sshListenAddress"), "1", "web-01", "192.0.2.10:22", "fe80::1", ""},
			[]string{"  (x) \"web-01\" is not an IPv4 or IPv6 address\n  Enter listen address [0 or q]: ", "  (x) \"192.0.2.10:22\" has a port, which is sshPort's\n",
				"  (x) \"fe80::1\" is a link-local address, which needs a zone\n"}},
		{"syslog server", []string{item("syslogServers"), "1", "2001:db8::1", "[::1]:514", ""}, []string{"  (x) An IPv6 address, which hardn does not set yet\n", "  (x) Not an IPv4 address or a host name\n"}},
		{"syslog protocol", []string{item("syslogServers"), "1", "192.0.2.51", "relp", "TCP", "tls"}, []string{"  (x) Not udp, tcp or tls\n", "  (x) TLS needs the server's name, as its certificate has it\n"}},
		{"syslog port", []string{item("syslogServers"), "1", "192.0.2.50", "udp", "70000", "x", ""}, []string{"  (x) Not a port between 1 and 65535\n", "  (x) The same address and port as server 1\n"}},
		{"syslog CA file", []string{item("syslogServers"), "1", "logs.example.net", "tls", "", "", "ca.pem", "/etc/ssl/my ca.pem"},
			[]string{"  (x) TLS needs caFile\n", "  (x) caFile is not an absolute path of letters, digits and . _\n      + - /\n"}},
	} {
		h, cfg := site(t, yml)
		p := edit(h, cfg, nil, append(append([]string{"1"}, tt.lines...), "q")...)
		if !errors.Is(p.err, nav.ErrQuit) || p.unread != 0 {
			t.Errorf("%s: Run = %v, %d unread", tt.name, p.err, p.unread)
		}
		has(t, tt.name, p.out, tt.want...)
		if got := file(t, h); got != yml || strings.Contains(p.out, "Save the configuration") {
			t.Errorf("%s: saved, or planned:\n%s\n%s", tt.name, got, p.out)
		}
	}
	// A fifth server is refused by the whole list's check.
	h, cfg := site(t, "ntpServers: [192.0.2.1, 192.0.2.2, 192.0.2.3, 192.0.2.4]\n")
	p := edit(h, cfg, nil, "1", item("ntpServers"), "1", "192.0.2.5", "q")
	has(t, "a fifth", p.out, "  (x) More than 4 servers\n")
	// A fault of an entry the file already holds keeps its number, so that
	// it does not read as the typed server's.
	const held = "syslogServers:\n  - server: logs.example.net\n    protocol: tls\n"
	h, cfg = site(t, held)
	p = edit(h, cfg, nil, "1", item("syslogServers"), "1", "192.0.2.60", "", "", "q")
	has(t, "an entry already not valid", p.out, "  (x) Server 1: tls needs caFile\n")
	if got := file(t, h); got != held || strings.Contains(p.out, "Save the configuration") {
		t.Errorf("an entry already not valid: saved, or planned:\n%s\n%s", got, p.out)
	}
}

// TestEditFlags: -n's mode, held in memory, is never written: an edit of
// another key leaves dryRun as the file had it, and under plan only the
// plan is shown and nothing is written.
func TestEditFlags(t *testing.T) {
	const yml = "username: george\nsshPort: 2222\n"
	h, cfg := site(t, yml)
	cfg.ResolveDryRun(true, false)
	p := edit(h, cfg, nil, "1", "2", "2022", "y", "q")
	if got := file(t, h); got != "username: george\nsshPort: 2022\n" {
		t.Errorf("--dry-run=false, another key: file\n%s\n%s", got, p.out)
	}

	h, cfg = site(t, yml)
	cfg.ResolveDryRun(true, true)
	p = edit(h, cfg, func(o *configscreen.Options) { o.DryRun = true }, "1", "2", "2022", item("kernel"), "1", "1", "bob", "q")
	if got := file(t, h); got != yml || cfg.SshPort != 2222 || len(cfg.Users) != 0 || strings.Contains(p.out, "[y/N") || strings.Contains(p.out, "dryRun: ") {
		t.Errorf("-n: file\n%s\n%s", got, p.out)
	}
	has(t, "-n", p.out, "      -sshPort: 2222\n      +sshPort: 2022\n", "      +kernel: true\n", "      +users:\n      +  - name: george\n      +  - name: bob\n")
	for _, w := range []string{"sshd's port is not changed", "Run All applies it", "Operation Successful"} {
		if strings.Contains(p.out, w) {
			t.Errorf("-n: %q in:\n%s", w, p.out)
		}
	}
}

// TestEditSaveRefused: the save's own refusals, in its words, nothing
// saved and no line after: the file a link, changed since it was read, and
// one that merges keys (<<) into the mapping edited.
func TestEditSaveRefused(t *testing.T) {
	t.Run("a link", func(t *testing.T) {
		h := hostfake.New(host.Options{})
		for _, d := range []string{"/etc", "/etc/hardn", "/srv", "/var/lib", "/var/backups", "/run", "/var/log"} {
			h.AddDir(d, 0o755, 0, 0)
		}
		h.AddFile("/srv/hardn.yml", []byte("sshPort: 2222\n"), 0o600, 0, 0)
		h.AddSymlink(etc, "/srv/hardn.yml")
		cfg, err := config.Read(context.Background(), h, etc)
		if err != nil {
			t.Fatal(err)
		}
		p := edit(h, cfg, nil, "1", "2", "2022", "q")
		has(t, "a link", p.out, "# Operation Failed\n# "+etc+" is a link", "To go on: edit the file it links to by hand.")
		if data, _ := h.ReadFile(context.Background(), "/srv/hardn.yml"); string(data) != "sshPort: 2222\n" || strings.Contains(p.out, "sshd's port") {
			t.Errorf("saved through a link:\n%s", p.out)
		}
	})
	t.Run("changed since read", func(t *testing.T) {
		h, cfg := site(t, "sshPort: 2222\n")
		h.AddFile(etc, []byte("sshPort: 2222\nkernel: true\n"), 0o600, 0, 0)
		p := edit(h, cfg, nil, "1", "2", "2022", "q")
		has(t, "changed", p.out, "# Operation Failed\n# "+etc+" changed since it was read", "To go on: start again, so that the file is read as it is now.")
		if got := file(t, h); got != "sshPort: 2222\nkernel: true\n" || strings.Contains(p.out, "sshd's port") {
			t.Errorf("saved over a change:\n%s\n%s", got, p.out)
		}
	})
	t.Run("a merge", func(t *testing.T) {
		const yml = "base: &base\n  sshPort: 2222\n<<: *base\nusername: george\n"
		h, cfg := site(t, yml)
		p := edit(h, cfg, nil, "1", "2", "2022", "q")
		has(t, "a merge", p.out, "# Operation Failed\n# "+etc+" merges settings with <<", "To go on: set sshPort in "+etc+" by hand, then")
		if got := file(t, h); got != yml || strings.Contains(p.out, "sshd's port") {
			t.Errorf("saved into a merge:\n%s\n%s", got, p.out)
		}
	})
}

// alpine is a host whose logger is busybox syslogd, with yml at etc.
func alpine(t *testing.T, yml string) (*hostfake.System, *config.Config, detect.Facts) {
	t.Helper()
	h, cfg := site(t, yml)
	for _, d := range []string{"/etc/conf.d", "/lib", "/lib/apk", "/lib/apk/db"} {
		h.AddDir(d, 0o755, 0, 0)
	}
	h.AddFile(alpinepkg.InstalledDB, []byte("P:busybox\nV:1.37.0-r30\n\n"), 0o644, 0, 0)
	h.AddFile(logfwd.ConfD, []byte("SYSLOGD_OPTS=\"-t\"\n"), 0o644, 0, 0)
	f := debian
	f.Platform.Distro, f.Platform.Version = detect.DistroAlpine, "3.23"
	f.Init = detect.Init{Kind: detect.OpenRC, Running: detect.Yes}
	return h, cfg, f
}

// TestLoggerNote: decision 13. Where the host's logger is busybox syslogd
// and hardn.yml lists a TCP or TLS syslog server, the hardn.yml screen says
// so under syslogServers, and its editor on its screen and after a save;
// nothing with UDP servers alone, on a host with another logger, or where
// the logger is not read.
func TestLoggerNote(t *testing.T) {
	// The line, as a row draws it: it wraps.
	const note = "busybox syslogd is UDP only. Change protocol under Edit a\n      setting."
	const said = "# Warning\n# busybox syslogd is UDP only. Change protocol under Edit a\n# setting.\n"
	const tcp, udp = "syslogServers:\n  - server: 192.0.2.50\n", "syslogServers:\n  - server: 192.0.2.50\n    protocol: udp\n"
	facts := func(f detect.Facts) func(*configscreen.Options) {
		return func(o *configscreen.Options) { o.Facts = f }
	}
	h, cfg, f := alpine(t, tcp)
	p := edit(h, cfg, facts(f), "1", item("syslogServers"), "q")
	has(t, "tcp on busybox", p.out, "   -  syslogServers        192.0.2.50\n  [ ] "+note+"\n", "   -  Server               192.0.2.50:514 TCP\n  [ ] "+note+"\n")

	h, cfg, f = alpine(t, udp)
	p = edit(h, cfg, facts(f), "1", item("syslogServers"), "1", "192.0.2.51", "", "", "y", "q")
	if n, m := strings.Count(p.out, said), strings.Count(p.out, note); n != 1 || m != 1 || strings.Index(p.out, said) < strings.Index(p.out, "Set them under Syslog Settings") {
		t.Errorf("after a save: the warning %d times, the row %d:\n%s", n, m, p.out)
	}
	has(t, "after a save", p.out, "  Set them under Syslog Settings, or with Run All.\n")

	for name, run := range map[string]func() played{
		"udp on busybox": func() played {
			h, cfg, f := alpine(t, udp)
			return edit(h, cfg, facts(f), "1", item("syslogServers"), "q")
		},
		"tcp on rsyslog's host": func() played {
			h, cfg := site(t, tcp)
			return edit(h, cfg, nil, "1", item("syslogServers"), "q")
		},
		"the logger not read": func() played {
			h, cfg := site(t, tcp)
			f := debian
			f.Platform.Distro = detect.DistroAlpine // no apk database on h
			return edit(h, cfg, facts(f), "1", item("syslogServers"), "q")
		},
	} {
		if p := run(); strings.Contains(p.out, "busybox") || !errors.Is(p.err, nav.ErrQuit) {
			t.Errorf("%s: Run = %v:\n%s", name, p.err, p.out)
		}
	}
}

// TestRunNeeds: Run refuses, writing nothing, without a System or NewEngine.
func TestRunNeeds(t *testing.T) {
	h, cfg := site(t, "sshPort: 2222\n")
	for name, set := range map[string]func(*configscreen.Options){
		"no System":    func(o *configscreen.Options) { o.System = nil },
		"no NewEngine": func(o *configscreen.Options) { o.NewEngine = nil },
	} {
		if p := edit(h, cfg, set, "0"); !errors.Is(p.err, fs.ErrInvalid) || p.out != "" {
			t.Errorf("%s: Run = %v, wrote %q", name, p.err, p.out)
		}
	}
}

// TestEditKeysAreTheScreens: every key the editor numbers has a row on the
// hardn.yml screen, and none is a key another screen saves or one that
// stays read-only (decisions 1 (a) and 3 (a)).
func TestEditKeysAreTheScreens(t *testing.T) {
	rows := screen.ConfigKeys()
	for _, k := range screen.ConfigEditKeys() {
		if !slices.Contains(rows, k) {
			t.Errorf("%s has no row", k)
		}
	}
	for _, k := range []string{"dryRun", "adminNoPassword", "sshConfigFile", "nameservers", "ufwAppProfiles", "ufwTrustedInterfaces", "enableBackups", "backupPath"} {
		if slices.Contains(screen.ConfigEditKeys(), k) {
			t.Errorf("%s is edited", k)
		}
	}
	h, cfg := site(t, "dryRun: false\nadminNoPassword: false\n")
	p := edit(h, cfg, nil, "1", "q")
	_, menu, _ := strings.Cut(p.out, "# Edit a setting")
	for _, k := range []string{"dryRun", "adminNoPassword", "sshConfigFile"} {
		if strings.Contains(menu, k) {
			t.Errorf("%s in the editor's menu:\n%s", k, menu)
		}
	}
}

// TestEditChangeProtocol: syslogServers' Change protocol. The server picked
// by number; its protocol asked with the current as the default; a port that
// was the default follows the new protocol's, an explicit one is kept and not
// asked; tls asks the CA file; a refused answer is asked again; the same
// protocol changes nothing; only that server's lines change, the file's
// comments kept, those of the changed server too; under -n only the plan
// is shown.
func TestEditChangeProtocol(t *testing.T) {
	const two = "# site\nsyslogServers:\n  - server: 192.0.2.50 # first\n  - server: logs.example.net # second\n    port: 1514\nsshPort: 2222\n"
	for _, tt := range []struct {
		name  string
		yml   string
		lines []string
		file  string
		saves int
		want  []string
	}{
		{"tcp to udp, the port follows", two, []string{"1", "udp", "", "y"},
			"# site\nsyslogServers:\n  - server: 192.0.2.50 # first\n    protocol: udp\n  - server: logs.example.net # second\n    port: 1514\nsshPort: 2222\n", 1,
			[]string{"   1. Select a server\n", "   2. Enter protocol [tcp] [0 or q]: udp\n", "   3. Enter port [514] [0 or q]: ", "   -  Server               192.0.2.50:514 UDP\n"}},
		{"an explicit port kept", two, []string{"2", "udp", "y"},
			"# site\nsyslogServers:\n  - server: 192.0.2.50 # first\n  - server: logs.example.net # second\n    port: 1514\n    protocol: udp\nsshPort: 2222\n", 1,
			[]string{"   -  Server               logs.example.net:1514 UDP\n"}},
		{"to tls, the CA file", two, []string{"2", "tls", "/etc/ssl/ca.pem", "y"},
			"# site\nsyslogServers:\n  - server: 192.0.2.50 # first\n  - server: logs.example.net # second\n    port: 1514\n    protocol: tls\n    caFile: /etc/ssl/ca.pem\nsshPort: 2222\n", 1,
			[]string{"   3. Enter CA file [0 or q]: /etc/ssl/ca.pem", "   -  Server               logs.example.net:1514 TLS\n"}},
		{"udp back to tcp", "syslogServers:\n  - server: 192.0.2.50\n    protocol: udp\n", []string{"1", "tcp", "", "y"},
			"syslogServers:\n  - server: 192.0.2.50\n", 1, []string{"   2. Enter protocol [udp] [0 or q]: tcp\n"}},
		{"a default port to tls, the port then the CA file",
			"syslogServers:\n  - server: a.example.net\n  # backup site\n  - server: logs.example.net # second\n    port: 514 # p\n",
			[]string{"2", "tls", "", "/etc/ssl/ca.pem", "y"},
			"syslogServers:\n  - server: a.example.net\n  # backup site\n  - server: logs.example.net # second\n    protocol: tls\n    caFile: /etc/ssl/ca.pem\n", 1,
			[]string{"   3. Enter port [6514] [0 or q]: \n", "   4. Enter CA file [0 or q]: /etc/ssl/ca.pem", "   -  Server               logs.example.net:6514 TLS\n"}},
		{"tls to udp, the CA file cleared, the port back to 514",
			"syslogServers:\n  - server: a.example.net\n  # backup site\n  - server: logs.example.net # second\n    protocol: tls # t\n    caFile: /etc/ssl/ca.pem\n",
			[]string{"2", "udp", "", "y"},
			"syslogServers:\n  - server: a.example.net\n  # backup site\n  - server: logs.example.net # second\n    protocol: udp # t\n", 1,
			[]string{"   3. Enter port [514] [0 or q]: \n", "   -  Server               logs.example.net:514 UDP\n"}},
		{"the same protocol", two, []string{"1", ""}, two, 0, []string{"  Nothing needs changing.\n"}},
		{"refused, then given", two, []string{"1", "relp", "tls", "UDP", "udp", "", "y"},
			"# site\nsyslogServers:\n  - server: 192.0.2.50 # first\n    protocol: udp\n  - server: logs.example.net # second\n    port: 1514\nsshPort: 2222\n", 1,
			[]string{"  (x) Not udp, tcp or tls\n", "  (x) TLS needs the server's name, as its certificate has it\n"}},
	} {
		h, cfg := site(t, tt.yml)
		p := edit(h, cfg, nil, append(append([]string{"1", item("syslogServers"), "3"}, tt.lines...), "q")...)
		if !errors.Is(p.err, nav.ErrQuit) || p.unread != 0 {
			t.Errorf("%s: Run = %v, %d unread", tt.name, p.err, p.unread)
		}
		if got := file(t, h); got != tt.file {
			t.Errorf("%s: the file is\n%s\nwant\n%s\n%s", tt.name, got, tt.file, p.out)
		}
		if n := strings.Count(p.out, done); n != tt.saves {
			t.Errorf("%s: %d saves, want %d:\n%s", tt.name, n, tt.saves, p.out)
		}
		has(t, tt.name, p.out, tt.want...)
	}

	// Under -n the change is planned and not written.
	h, cfg := site(t, two)
	cfg.ResolveDryRun(true, true)
	p := edit(h, cfg, func(o *configscreen.Options) { o.DryRun = true }, "1", item("syslogServers"), "3", "1", "udp", "", "q")
	if got := file(t, h); got != two || strings.Contains(p.out, "[y/N") {
		t.Errorf("-n: file\n%s\n%s", got, p.out)
	}
	has(t, "-n", p.out, "      +    protocol: udp\n")

	// No Change protocol with no server.
	h, cfg = site(t, "username: george\n")
	if p := edit(h, cfg, nil, "1", item("syslogServers"), "q"); strings.Contains(p.out, "Change protocol") {
		t.Errorf("Change protocol with no server:\n%s", p.out)
	}
}

// sgr matches an SGR sequence.
var sgr = regexp.MustCompile("\x1b\\[[0-9;]*m")

// TestEditClears: on a terminal "Edit a setting" (1) opens on a cleared
// screen and 0 from it clears again, each drawing then on row 3
// (theme.TopRows); sshPort's question, left with 0, comes under it, no
// clear (nav.Prompter.Sub).
func TestEditClears(t *testing.T) {
	h, cfg := site(t, "username: george\n")
	env := term.Resolve(term.Options{}, term.Facts{StdoutTTY: true, StdinTTY: true, Width: 80, Height: 24, Environ: []string{"TERM=xterm-256color", "LANG=C"}})
	p := edit(h, cfg, func(o *configscreen.Options) {
		o.Prompter.Ctx = component.NewCtx(env)
		o.Prompter.Out = env.Writer(term.Stream(o.Prompter.Out))
	}, "1", "2", "0", "0", "0")
	var clear strings.Builder
	_ = env.Clear(&clear)
	parts := strings.Split(sgr.ReplaceAllString(strings.ReplaceAll(p.out, clear.String(), "<clear>"), ""), "<clear>")
	if p.err != nil || len(parts) != 3 {
		t.Fatalf("Run() = %v, %d clears; want nil, 2:\n%s", p.err, len(parts)-1, p.out)
	}
	top := strings.Repeat("\n", theme.TopRows)
	for i, title := range []string{"Edit a setting", "Configuration"} {
		if got := parts[i+1]; !strings.HasPrefix(got, top) || !strings.HasPrefix(strings.TrimLeft(got, "\n"), "# "+title) {
			t.Errorf("after clear %d: %q; want %d blank lines, then %s", i+1, got[:min(len(got), 60)], theme.TopRows, title)
		}
	}
	if !strings.Contains(parts[1], "sshPort") || strings.Count(parts[1], "Option [") != 2 {
		t.Errorf("Edit a setting: want its question under it, then it again, no clear:\n%s", parts[1])
	}
}

// TestEditForgetsReleaseMark: a save of checkReleases, either value,
// drops hardn's mark that the release question wrote its false
// (version.Asker.WroteFalse), so that false is not asked about again. A
// save of another key, or one declined or under plan only, keeps it.
func TestEditForgetsReleaseMark(t *testing.T) {
	ctx := context.Background()
	for _, tt := range []struct {
		name  string
		yml   string
		lines []string
		dry   bool
		kept  bool
	}{
		{"to true", "false", []string{item("checkReleases"), "y"}, false, false},
		{"to true, then false", "false", []string{item("checkReleases"), "y", item("checkReleases"), "y"}, false, false},
		{"to false", "true", []string{item("checkReleases"), "y"}, false, false},
		{"another key", "false", []string{item("kernel"), "y"}, false, true},
		{"declined", "false", []string{item("checkReleases"), "n"}, false, true},
		{"plan only", "false", []string{item("checkReleases"), "y"}, true, true},
	} {
		h, cfg := site(t, "checkReleases: "+tt.yml+"\n")
		a := &version.Asker{System: h, Now: func() time.Time { return now }}
		if err := a.RecordIn(ctx, version.AskNo, etc); err != nil {
			t.Fatal(err)
		}
		p := edit(h, cfg, func(o *configscreen.Options) { o.DryRun = tt.dry }, append(append([]string{"1"}, tt.lines...), "q")...)
		if !errors.Is(p.err, nav.ErrQuit) || p.unread != 0 {
			t.Errorf("%s: Run = %v, %d unread\n%s", tt.name, p.err, p.unread, p.out)
		}
		if kept := a.WroteFalse(ctx) == etc; kept != tt.kept {
			t.Errorf("%s: mark kept %t, want %t", tt.name, kept, tt.kept)
		}
	}
}
