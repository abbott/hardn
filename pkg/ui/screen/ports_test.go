package screen

import (
	"slices"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"github.com/abbott/hardn/pkg/ui/component"
)

// sectionTitles are a sub-menu's sections' titles, in order.
func sectionTitles(vm SubMenu) []string {
	var out []string
	for _, s := range vm.Sections {
		out = append(out, s.Header.Title)
	}
	return out
}

// TestFirewallPortsRows: each port's row by how it stands against the rules,
// what listens on it beside it; a rule's port with nothing listening the one
// warning; without ss the one row that says so; with no port a muted line.
func TestFirewallPortsRows(t *testing.T) {
	got := FirewallPorts{Ports: []FirewallPort{
		{Port: "22", Proto: "tcp", Holders: []string{"sshd"}, Reach: PortOpen},
		{Port: "9090", Proto: "tcp", Holders: []string{"prometheus"}, Reach: PortSome},
		{Port: "53", Proto: "udp", Holders: []string{"dnsmasq", "systemd-resolved"}, Reach: PortBlocked},
		{Port: "5432", Proto: "tcp", Holders: []string{"postgres"}, Reach: PortLocal},
		{Port: "8080", Proto: "tcp", Reach: PortUnused},
		{Port: "80", Proto: "tcp", Reach: PortUnfiltered},
	}}.Rows()
	want := []component.KeyValue{
		{Key: "22/tcp", Value: "Open", Extra: "sshd", StackLong: true},
		{Key: "9090/tcp", Value: "Some sources", Extra: "prometheus", StackLong: true},
		{Key: "53/udp", Value: "Blocked", Extra: "dnsmasq, systemd-resolved", StackLong: true},
		{Key: "5432/tcp", Value: "Local only", Extra: "postgres", StackLong: true},
		{Key: "8080/tcp", Value: "Open", Note: "nothing listening", State: component.ValueWarn},
		{Key: "80/tcp", Value: "Not filtered", StackLong: true},
	}
	if !slices.Equal(got, want) {
		t.Errorf("rows %+v", got)
	}
	// More services than a line holds go on below: none is cut.
	many := FirewallPorts{Ports: []FirewallPort{{Port: "53", Proto: "udp", Reach: PortUnfiltered, Holders: []string{"dnsmasq", "systemd-resolved", "libvirt-guests-dns", "named", "unbound"}}}}.Rows()
	out := ansi.Strip(component.BulletList{Items: many}.Render(plainAt(40, false)))
	if want := "   -  53/udp\n      Not filtered dnsmasq, systemd-resolved, libvirt-guests-dns\n      named, unbound"; out != want {
		t.Errorf("many services:\n%s\nwant\n%s", out, want)
	}
	noSS := []component.KeyValue{{Key: "Listening ports", Value: "ss not installed", State: component.ValueUnknown}}
	if got := (FirewallPorts{NoSS: true, Ports: []FirewallPort{{Port: "22", Proto: "tcp"}}}).Rows(); !slices.Equal(got, noSS) {
		t.Errorf("no ss: %+v", got)
	}
	if got := (Listeners{NoSS: true}).Rows(); !slices.Equal(got, noSS) {
		t.Errorf("no ss, listeners: %+v", got)
	}
	none := []component.KeyValue{{Key: "Nothing is listening", State: component.ValueNone}}
	if !slices.Equal(FirewallPorts{}.Rows(), none) || !slices.Equal(Listeners{NotRoot: true}.Rows(), none) {
		t.Errorf("no port: %+v, %+v", FirewallPorts{}.Rows(), Listeners{NotRoot: true}.Rows())
	}
}

// TestListenersRows: a row per socket, its address and its process; as a user,
// the last line says why no process shows.
func TestListenersRows(t *testing.T) {
	list := []Listener{{Port: "22", Proto: "tcp", Address: "[::]", Process: "sshd"}, {Port: "5432", Proto: "tcp", Address: "127.0.0.1"}}
	want := []component.KeyValue{{Key: "22/tcp", Value: "[::]", Extra: "sshd"}, {Key: "5432/tcp", Value: "127.0.0.1"}}
	if got := (Listeners{List: list}).Rows(); !slices.Equal(got, want) {
		t.Errorf("rows %+v", got)
	}
	want = append(want, component.KeyValue{Key: "Run hardn as root to see every process.", State: component.ValueNone})
	if got := (Listeners{List: list, NotRoot: true}).Rows(); !slices.Equal(got, want) {
		t.Errorf("as a user: %+v", got)
	}
}

// TestServiceRows: a row per service, its ports and where they listen, in the
// words approved 2026-12-22; its ports on as many rows as they need, so that
// none is cut; a port ss names no program for, as the port's own row; and a
// name too long for its column over its value, that row alone.
func TestServiceRows(t *testing.T) {
	got := Listeners{Services: []ListeningService{
		{Name: "ssh", Ports: []string{"22/tcp"}, All: true},
		{Name: "systemd-resolved", Ports: []string{"53/tcp", "53/udp"}, Local: true},
		{Name: "dnsmasq", Ports: []string{"53/udp"}, Addresses: []string{"192.0.2.20", "127.0.0.1"}},
		{Name: "redis-server", Ports: []string{"6379/tcp"}, All: true, NotAtBoot: true},
		{Name: "python3", Ports: []string{"8000/tcp"}, All: true, NoService: true},
		{Name: "docker", Ports: []string{"80/tcp", "443/tcp", "443/udp", "3000/tcp", "5000/tcp"}, All: true},
		{Name: "prometheus-node-exporter", Ports: []string{"9100/tcp"}, All: true},
		{Name: "named", Ports: []string{"53/tcp", "53/udp"}, Addresses: []string{"127.0.0.1", "192.0.2.20", "198.51.100.7", "[2001:db8::20]"}, NotAtBoot: true},
		{Ports: []string{"51820/udp"}, All: true},
		{Ports: []string{"8000/tcp"}, All: true, NoService: true}, // a program with no name
	}}.Rows()
	row := func(key, value, extra string) component.KeyValue {
		return component.KeyValue{Key: key, Value: value, Extra: extra, StackLong: true}
	}
	long := row("prometheus-node-exporter", "9100/tcp", "all addresses")
	long.Stack = true
	want := []component.KeyValue{row("ssh", "22/tcp", "all addresses"), row("systemd-resolved", "53/tcp, 53/udp", "local only"), row("dnsmasq", "53/udp", "192.0.2.20, 127.0.0.1"),
		row("redis-server", "6379/tcp", "all addresses, not at boot"), row("python3", "8000/tcp", "all addresses, no service"),
		row("docker", "80/tcp, 443/tcp", "all addresses"), row("docker", "443/udp, 3000/tcp", "all addresses"), row("docker", "5000/tcp", "all addresses"),
		long, row("named", "53/tcp, 53/udp", "127.0.0.1, not at boot"), row("named", "53/tcp", "192.0.2.20, not at boot"), row("named", "53/udp", "192.0.2.20, not at boot"),
		row("named", "53/tcp", "198.51.100.7, not at boot"), row("named", "53/udp", "198.51.100.7, not at boot"), row("named", "53/tcp", "[2001:db8::20], not at boot"), row("named", "53/udp", "[2001:db8::20], not at boot"),
		{Key: "51820/udp", Value: "all addresses", StackLong: true}, {Key: "8000/tcp", Value: "all addresses, no service", StackLong: true}}
	if !slices.Equal(got, want) {
		t.Errorf("rows %+v", got)
	}
	out := ansi.Strip(component.BulletList{Items: got}.Render(plainAt(40, false)))
	for _, l := range []string{"   -  redis-server         6379/tcp all addresses, not at boot", "   -  python3              8000/tcp all addresses, no service",
		"   -  prometheus-node-exporter\n      9100/tcp all addresses\n"} {
		if !strings.Contains(out, l) {
			t.Errorf("no %q in\n%s", l, out)
		}
	}
}

// TestPortsSections: the section shows only where it has rows, so every screen
// drawn today is unchanged: Ports after Rules on ufw's screen and after
// firewalld's on its own, Listening Ports after Host and IPs.
func TestPortsSections(t *testing.T) {
	rows := FirewallPorts{NoSS: true}.Rows()
	fw := fwTestLockout
	if got := sectionTitles(fw.SubMenu()); slices.Contains(got, "Ports") {
		t.Errorf("ufw, no ports: %v", got)
	}
	fw.Ports, fw.Profiles = rows, fwTestProfiles.Rows
	if got := sectionTitles(fw.SubMenu()); !slices.Equal(got, []string{"ufw", "SSH", "Rules", "Ports", "Application Profiles"}) {
		t.Errorf("ufw: %v", got)
	}
	el := Firewalld{Rows: fwTestUFW}
	if got := sectionTitles(el.SubMenu()); !slices.Equal(got, []string{"firewalld"}) {
		t.Errorf("firewalld, no ports: %v", got)
	}
	el.Ports = rows
	if got := sectionTitles(el.SubMenu()); !slices.Equal(got, []string{"firewalld", "Ports"}) {
		t.Errorf("firewalld: %v", got)
	}
	seven := []string{"OS and Kernel", "Host and IPs", "Users", "CPU and Load", "Disk", "Memory", "Last Login"}
	if got := sectionTitles(SystemDetails{}.SubMenu()); !slices.Equal(got, seven) {
		t.Errorf("System Details, no ports: %v", got)
	}
	if got := sectionTitles(SystemDetails{Ports: rows}.SubMenu()); !slices.Equal(got, slices.Insert(slices.Clone(seven), 2, "Listening Ports")) {
		t.Errorf("System Details: %v", got)
	}
	if got := sectionTitles(SystemDetails{Tools: sdDebian.Tools}.SubMenu()); !slices.Equal(got, append(slices.Clone(seven), "Tools")) {
		t.Errorf("System Details with tools: %v", got)
	}
}
