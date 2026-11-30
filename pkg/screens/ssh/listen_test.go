package ssh_test

import (
	"context"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/host/sshd"
	"github.com/abbott/hardn/pkg/screens/screenkit"
	sshscreen "github.com/abbott/hardn/pkg/screens/ssh"
)

// Item 8, Listen address (_internal/docs/engineering/engine/design-ssh-listen-address.md §3):
// the row and the item on the SSH screen, the field's refusals, the
// change applied with hardn.yml saved, back to all, and Proxmox VE. The
// session came in through 192.0.2.20, one of the host's addresses
// (hostAddrs).

// TestListenRow: the Listen Address row and item 8 say sshd's addresses,
// All where it listens on every one.
func TestListenRow(t *testing.T) {
	for _, tt := range []struct{ dropIn, row, item string }{
		{"", "- Listen Address All", "8) Listen address Now all"},
		{hardnHead + "ListenAddress 192.0.2.20\n", "- Listen Address 192.0.2.20", "8) Listen address Now 192.0.2.20"},
		{hardnHead + "ListenAddress 192.0.2.20\nListenAddress 2001:db8::20\n", "- Listen Address 192.0.2.20, 2001:db8::20", "8) Listen address Now 192.0.2.20, 2001:db8::20"},
		{hardnHead + "ListenAddress 0.0.0.0\n", "- Listen Address 0.0.0.0", "8) Listen address Now 0.0.0.0"},
	} {
		h := newHost(t, "debian13")
		if tt.dropIn != "" {
			h.sshFile(sshd.HardnDropIn, tt.dropIn, 0o644)
			h.boot()
		}
		p := play(h, false, "0")
		if p.err != nil || !shows(p.out, tt.row) || !shows(p.out, tt.item+" 0) Return") {
			t.Errorf("%q: Run = %v, want %q and %q:\n%s", tt.dropIn, p.err, tt.row, tt.item, p.out)
		}
	}
	h := newHost(t, "not-read")
	if p := play(h, false, "0"); shows(p.out, "Listen Address") || !shows(p.out, "8) Listen address Can't read") {
		t.Errorf("not read:\n%s", p.out)
	}
}

// TestListenForm: the field refuses what is no list of addresses, in
// words, and what the control refuses; the addresses sshd has are an
// empty plan; hardn.yml's list is the default where sshd's is another.
func TestListenForm(t *testing.T) {
	h := newHost(t, "debian13")
	n := len(h.Calls())
	p := play(h, true, "8", "", "web-01", "192.0.2.20:22", "192.0.2.20 192.0.2.20", "0.0.0.0, 192.0.2.20", "192.0.2.21", "192.0.2.20,198.51.100.7", "ALL", "0", "0")
	for _, want := range []string{
		"New listen address", "One or more addresses, or all",
		"Type an address, such as 192.0.2.10.",
		`"web-01" is not an IPv4 or IPv6 address.`,
		`"192.0.2.20:22" has a port, which is sshPort's.`,
		`"192.0.2.20" is listed twice.`,
		`"192.0.2.20" is one of 0.0.0.0's already.`,
		"You are logged in through 192.0.2.20, which is not in the list.",
		"198.51.100.7 is not an address of this host.",
		"sshd listens on all addresses already.",
	} {
		if !shows(p.out, want) {
			t.Errorf("the play lacks %q", want)
		}
	}
	if p.err != nil || p.unread != 0 || shows(p.out, planned) || len(writes(h, n)) > 0 {
		t.Errorf("Run = %v, %d unread, wrote %v:\n%s", p.err, p.unread, writes(h, n), p.out)
	}
	for _, tt := range []struct {
		yml, def string
	}{{"sshListenAddress: [192.0.2.20, \"2001:db8::20\"]\n", "Default: 192.0.2.20, 2001:db8::20"}, {"sshListenAddress: [0.0.0.0, \"::\"]\n", ""}, {"", ""}} {
		h := newHost(t, "debian13")
		p := playUsers(t, h, true, ymlBase+tt.yml, "8", "", "0", "0")
		switch {
		case tt.def != "" && (!shows(p.out, tt.def) || !shows(p.out, planned) || !shows(p.out, "+ListenAddress 2001:db8::20")):
			t.Errorf("hardn.yml %q: want %q, planned:\n%s", tt.yml, tt.def, p.out)
		case tt.def == "" && (shows(p.out, "Default:") || !shows(p.out, "Type an address")):
			t.Errorf("hardn.yml %q: a default:\n%s", tt.yml, p.out)
		}
	}
}

// TestListenApplied: the mock's play. One address typed: the review's
// row, the plan's lines, the notice, the save of hardn.yml, the question,
// the hostname typed, the apply; the screen again says the address. Then
// back to all, which the same item widens to.
func TestListenApplied(t *testing.T) {
	ctx := context.Background()
	h := newHost(t, "debian13")
	p := playUsers(t, h, false, ymlBase, "8", "192.0.2.20", hostName, "0")
	if p.err != nil || p.unread != 0 || len(p.runs) != 1 || p.runs[0].Err != nil {
		t.Fatalf("Run = %v, %d unread, runs %+v:\n%s", p.err, p.unread, p.runs, p.out)
	}
	for _, want := range []string{
		"Listen address ####", "SSH Configuration", "Listen Address 192.0.2.20",
		"Lockout risk", "Listen on 192.0.2.20 alone", "+ListenAddress 192.0.2.20",
		"If this address comes up late at boot, sshd may not start.",
		"Reload sshd (ssh.service)", "sshd listens on 192.0.2.20 alone",
		"Save the configuration", "+sshListenAddress:", "+  - 192.0.2.20",
		"Change the listen address?", typeIt, applied,
	} {
		if !shows(p.out, want) {
			t.Errorf("the play lacks %q", want)
		}
	}
	if t.Failed() {
		t.Logf("\n%s", p.out)
	}
	if data, _ := h.ReadFile(ctx, sshd.HardnDropIn); string(data) != hardnHead+"ListenAddress 192.0.2.20\n" {
		t.Errorf("00-hardn.conf:\n%s", data)
	}
	if data, _ := h.ReadFile(ctx, yml); string(data) != ymlBase+"sshListenAddress:\n  - 192.0.2.20\n" {
		t.Errorf("hardn.yml:\n%s", data)
	}
	if i := strings.LastIndex(p.out, "# SSH #"); i < 0 || !shows(p.out[i:], "8) Listen address Now 192.0.2.20") {
		t.Errorf("the screen again:\n%s", p.out)
	}

	// Back to all, on a host sshd has on the one address, no change waiting.
	h = newHost(t, "debian13")
	h.sshFile(sshd.HardnDropIn, hardnHead+"ListenAddress 192.0.2.20\n", 0o644)
	h.boot()
	cfg := loadYML(t, h, ymlBase+"sshListenAddress:\n  - 192.0.2.20\n")
	p = playWith(h, false, func(o *sshscreen.Options) { o.Config = cfg }, "8", "all", hostName, "0")
	if p.err != nil || p.unread != 0 || len(p.runs) != 1 || p.runs[0].Err != nil || !shows(p.out, "Listen on all addresses") || !shows(p.out, applied) {
		t.Fatalf("back to all: Run = %v, %d unread, runs %+v:\n%s", p.err, p.unread, p.runs, p.out)
	}
	if data, _ := h.ReadFile(ctx, sshd.HardnDropIn); string(data) != hardnHead+"ListenAddress 0.0.0.0\nListenAddress ::\n" {
		t.Errorf("back to all, 00-hardn.conf:\n%s", data)
	}
	if i := strings.LastIndex(p.out, "# SSH #"); i < 0 || !shows(p.out[i:], "- Listen Address All") {
		t.Errorf("back to all, the screen again:\n%s", p.out)
	}
	checkHost(t, "debian13", h)
}

// TestListenSavesAlone: sshd listens on all, hardn.yml still has a v0.3.x
// file's 0.0.0.0, which Run All would narrow to. All typed: only hardn.yml
// is saved, with no hostname to type, and sshd's files are left.
func TestListenSavesAlone(t *testing.T) {
	h := newHost(t, "debian13")
	n := len(h.Calls())
	p := playUsers(t, h, false, ymlBase+"sshListenAddress: 0.0.0.0\n", "8", "all", "y", "0")
	if p.err != nil || p.unread != 0 || len(p.runs) != 1 || p.runs[0].Err != nil {
		t.Fatalf("Run = %v, %d unread, runs %+v:\n%s", p.err, p.unread, p.runs, p.out)
	}
	for _, want := range []string{"Default: 0.0.0.0", "Save the configuration", "-sshListenAddress: 0.0.0.0", "+sshListenAddress: [0.0.0.0, '::']", "Change the listen address?", applied} {
		if !shows(p.out, want) {
			t.Errorf("the play lacks %q:\n%s", want, p.out)
		}
	}
	if shows(p.out, "sshd listens on all addresses already.") || shows(p.out, typeIt) || shows(p.out, "Lockout risk") {
		t.Errorf("refused, or asked as a lockout-risk change:\n%s", p.out)
	}
	if data, _ := h.ReadFile(context.Background(), yml); string(data) != ymlBase+"sshListenAddress: [0.0.0.0, '::']\n" {
		t.Errorf("hardn.yml:\n%s", data)
	}
	for _, w := range writes(h, n) {
		if strings.Contains(w, "/etc/ssh") {
			t.Errorf("wrote %s", w)
		}
	}
}

// TestListenRefusedFirst: before the field, on Proxmox VE and where a
// line in another file sets ListenAddress. A change waiting for hardn
// confirm is refused at the field, as the port's is.
func TestListenRefusedFirst(t *testing.T) {
	h := ready(t, "confirm-window")
	if p := playUsers(t, h, false, ymlBase, "8", "192.0.2.20", "0", "0"); p.err != nil || p.unread != 0 || !shows(p.out, screenkit.WordsPending) || shows(p.out, typeIt) {
		t.Errorf("confirm-window: Run = %v, %d unread:\n%s", p.err, p.unread, p.out)
	}
	for _, tt := range []struct{ host, main, want string }{
		{"pve9", "", "The listen address is not changed on Proxmox VE: the cluster's nodes reach each other over SSH."},
		{"debian13", debianMain + "ListenAddress 0.0.0.0\n", "/etc/ssh/sshd_config:6 sets ListenAddress too: remove that line first."},
	} {
		h := ready(t, tt.host)
		if tt.main != "" {
			h.sshFile(sshd.MainConfig, tt.main, 0o644)
			h.boot()
		}
		n := len(h.Calls())
		p := play(h, false, "8", "0")
		if p.err != nil || p.unread != 0 || !shows(p.out, tt.want) || shows(p.out, "New listen address") || len(writes(h, n)) > 0 {
			t.Errorf("%s: Run = %v, %d unread, wrote %v, want %q:\n%s", tt.host, p.err, p.unread, writes(h, n), tt.want, p.out)
		}
	}
}
