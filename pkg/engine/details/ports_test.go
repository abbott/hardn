package details_test

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/engine/details"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/service"
)

// The listening sockets of the gallery's web-01, as ss prints them to root
// (reload's TestParseListening has the forms the VMs printed).
const (
	ssTCP = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=612,fd=3))\n" +
		"LISTEN 0 128 [::]:22 [::]:* users:((\"sshd\",pid=612,fd=4))\n" +
		"LISTEN 0 244 127.0.0.1:5432 0.0.0.0:* users:((\"postgres\",pid=801,fd=6))\n" +
		"LISTEN 0 4096 *:9100 *:* users:((\"node_exporter\",pid=733,fd=3))\n"
	ssUDP = "UNCONN 0 0 192.0.2.20%eth0:68 0.0.0.0:* users:((\"systemd-network\",pid=593,fd=34))\n"
)

// TestPorts: the Listening Ports section's reading in each state: every socket
// with its program, in port order; as a user, the sockets with no program
// and Root No; no ss; an ss that fails, on either table; a line that is not
// read; a host with nothing listening.
func TestPorts(t *testing.T) {
	const asUser = "Name:\thardn\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n"
	noProcess := "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 128 [::]:22 [::]:*\n"
	for _, tc := range []struct {
		name     string
		tcp, udp hostfake.Response
		status   string
		want     []string
		check    func(details.Ports) bool
	}{
		{name: "root", tcp: hostfake.Response{Stdout: ssTCP}, udp: hostfake.Response{Stdout: ssUDP},
			want:  []string{"tcp 0.0.0.0:22 sshd", "tcp [::]:22 sshd", "udp 192.0.2.20%eth0:68 systemd-network", "tcp 127.0.0.1:5432 postgres", "tcp *:9100 node_exporter"},
			check: func(p details.Ports) bool { return p.Root == detect.Yes && !p.NoSS && !p.Partial && len(p.Unread) == 0 }},
		{name: "a user", tcp: hostfake.Response{Stdout: noProcess}, status: asUser,
			want:  []string{"tcp 0.0.0.0:22 ", "tcp [::]:22 "},
			check: func(p details.Ports) bool { return p.Root == detect.No && !p.Partial }},
		{name: "no ss", tcp: hostfake.Response{Err: fmt.Errorf("host: run ss: %w", host.ErrNotFound)},
			check: func(p details.Ports) bool { return p.NoSS && len(p.Unread) == 0 }},
		{name: "ss fails", tcp: hostfake.Response{Stderr: "ss: netlink error\n", ExitCode: 1},
			check: func(p details.Ports) bool {
				return !p.NoSS && len(p.Unread) == 1 && p.Unread[0].Source == details.SourceSS
			}},
		{name: "the UDP table fails", tcp: hostfake.Response{Stdout: ssTCP}, udp: hostfake.Response{Stderr: "ss: netlink error\n", ExitCode: 1},
			check: func(p details.Ports) bool { return len(p.Unread) == 1 }},
		{name: "a line not read", tcp: hostfake.Response{Stdout: "LISTEN 0 128 nowhere 0.0.0.0:*\n" + noProcess},
			want:  []string{"tcp 0.0.0.0:22 ", "tcp [::]:22 "},
			check: func(p details.Ports) bool { return p.Partial }},
		{name: "nothing listening", check: func(p details.Ports) bool { return !p.NoSS && !p.Partial && len(p.Unread) == 0 }},
	} {
		h := newHost(t)
		h.cmd["ss -Htlnp"], h.cmd["ss -Hulnp"] = tc.tcp, tc.udp
		if tc.status != "" {
			h.add(statusFile, tc.status)
		}
		p := details.Read(t.Context(), h, debianFacts()).Ports
		var got []string
		for _, s := range p.List {
			got = append(got, s.Proto+" "+s.String()+" "+s.Process)
		}
		if !slices.Equal(got, tc.want) || !tc.check(p) {
			t.Errorf("%s: %q, %+v", tc.name, got, p)
		}
	}
}

// TestPortServices: as root, the sockets by what holds each and where it
// listens: every address, loopback alone, or the addresses named, those of a
// service in two places on two rows; a port on both IP versions once; one ss
// names no program for by itself. As a user nothing is grouped, and nothing
// more is read.
func TestPortServices(t *testing.T) {
	tcp := ssTCP + "LISTEN 0 244 [::1]:5432 [::]:* users:((\"postgres\",pid=801,fd=7))\n" +
		"LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=700,fd=6),(\"nginx\",pid=701,fd=6))\n" +
		"LISTEN 0 511 [::]:443 [::]:* users:((\"nginx\",pid=700,fd=8),(\"nginx\",pid=701,fd=8))\n" +
		"LISTEN 0 511 127.0.0.1:8080 0.0.0.0:* users:((\"nginx\",pid=700,fd=9))\n"
	udp := ssUDP + "UNCONN 0 0 0.0.0.0:51820 0.0.0.0:*\nUNCONN 0 0 192.0.2.20:53 0.0.0.0:* users:((\"dnsmasq\",pid=710,fd=4))\n" +
		"UNCONN 0 0 127.0.0.1:53 0.0.0.0:* users:((\"dnsmasq\",pid=710,fd=5))\n"
	h := newHost(t)
	h.cmd["ss -Htlnp"], h.cmd["ss -Hulnp"] = hostfake.Response{Stdout: tcp}, hostfake.Response{Stdout: udp}
	for pid, p := range map[int][2]string{612: {"sshd", "ssh"}, 801: {"postgres", "postgresql@17-main"}, 733: {"node_exporter", "node_exporter"},
		593: {"systemd-network", "systemd-networkd"}, 700: {"nginx", "nginx"}, 701: {"nginx", "nginx"}, 710: {"dnsmasq", "dnsmasq"}} {
		dir := "/proc/" + strconv.Itoa(pid)
		h.add(dir+"/comm", p[0]+"\n")
		h.add(dir+"/cgroup", "0::/system.slice/"+p[1]+".service\n")
	}
	var got []string
	for _, l := range details.Read(t.Context(), h, systemdFacts()).Ports.Services {
		var ports []string
		for _, p := range l.Ports {
			ports = append(ports, p.String())
		}
		if l.Name != "" && l.Kind != service.Service {
			t.Errorf("%s is no service", l.Name)
		}
		got = append(got, fmt.Sprintf("%s %s all=%t local=%t %s", l.Name, strings.Join(ports, ","), l.All, l.Local, strings.Join(l.Addresses, ",")))
	}
	want := []string{"ssh 22/tcp all=true local=false ", "dnsmasq 53/udp all=false local=false 192.0.2.20,127.0.0.1", "systemd-networkd 68/udp all=false local=false 192.0.2.20",
		"nginx 80/tcp,443/tcp all=true local=false ", "postgresql@17-main 5432/tcp all=false local=true ", "nginx 8080/tcp all=false local=true ",
		"node_exporter 9100/tcp all=true local=false ", " 51820/udp all=true local=false "}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	h.add(statusFile, "Name:\thardn\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n")
	h.ResetCalls()
	if p := details.Read(t.Context(), h, systemdFacts()).Ports; p.Services != nil || len(p.List) == 0 {
		t.Errorf("as a user: %+v", p.Services)
	}
	for _, argv := range h.Runs() {
		if len(argv) > 1 && argv[1] == "show" && slices.Contains(argv, "ssh.service") {
			t.Errorf("as a user: %q ran", argv)
		}
	}
}
