package main

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/abbott/hardn/pkg/engine/controls/firewall"
	"github.com/abbott/hardn/pkg/engine/details"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/firewalld"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/reload"
	"github.com/abbott/hardn/pkg/host/service"
	"github.com/abbott/hardn/pkg/host/ufw"
	fwscreen "github.com/abbott/hardn/pkg/screens/firewall"
	sdscreen "github.com/abbott/hardn/pkg/screens/systemdetails"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/screen"
)

// The listening ports' mocks (docs/roadmap.md, "Listening ports";
// _internal/docs/engineering/engine/gallery-ports.md, adopted 2026-11-13; _internal/docs/engineering/engine/screen-ports.md).
// "uigallery ports" lists them: the Firewall screen with a Ports section,
// which sets each listening port against the rules, on a ufw host and a
// firewalld host; and System Details with a Listening Ports section. The two
// sections are hardn's own: a simulated host answers ss and firewall-cmd, the
// real readers read it (firewall.ReadPorts, details.ReadPorts) and the
// screens' mappings draw it (fwscreen.PortRows, sdscreen.PortRows). The other
// sections' rows are the mock's own words. play's Firewall and System
// Details screens have the sections too, on play's hosts.

// portsPrefix names the listing and its goldens.
const portsPrefix = "ports"

// portsLabel is the source label every mock's note opens with.
const portsLabel = "Proposed: no Figma frame."

// The rows' short forms.
func okRow(key, value string) component.KeyValue {
	return component.KeyValue{Key: key, Value: value, State: component.ValueOK}
}

func plainRow(key, value string) component.KeyValue {
	return component.KeyValue{Key: key, Value: value}
}

// portsStatus is the Firewall row.
func portsStatus(state component.StatusState, detail string) component.StatusList {
	return component.StatusList{Rows: []component.StatusRow{{Label: "Firewall", State: state, Detail: detail}}}
}

// The mocks' host's listening sockets, as ss -Htlnp and ss -Hulnp print them
// to root: sshd and nginx on every address, PostgreSQL on loopback alone,
// prometheus on one address, node_exporter dual-stack, and an mDNS responder.
const (
	portsTCP = "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=612,fd=3))\n" +
		"LISTEN 0 128 [::]:22 [::]:* users:((\"sshd\",pid=612,fd=4))\n" +
		"LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=700,fd=6),(\"nginx\",pid=701,fd=6))\n" +
		"LISTEN 0 511 [::]:80 [::]:* users:((\"nginx\",pid=700,fd=7))\n" +
		"LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"nginx\",pid=700,fd=8))\n" +
		"LISTEN 0 511 [::]:443 [::]:* users:((\"nginx\",pid=700,fd=9))\n" +
		"LISTEN 0 244 127.0.0.1:5432 0.0.0.0:* users:((\"postgres\",pid=801,fd=6))\n" +
		"LISTEN 0 244 [::1]:5432 [::]:* users:((\"postgres\",pid=801,fd=7))\n" +
		"LISTEN 0 4096 192.0.2.20:9090 0.0.0.0:* users:((\"prometheus\",pid=820,fd=7))\n" +
		"LISTEN 0 4096 *:9100 *:* users:((\"node_exporter\",pid=733,fd=3))\n" +
		"LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=545,fd=14))\n" +
		"LISTEN 0 511 0.0.0.0:6379 0.0.0.0:* users:((\"redis-server\",pid=840,fd=6))\n" +
		"LISTEN 0 5 0.0.0.0:8000 0.0.0.0:* users:((\"python3\",pid=2210,fd=3))\n"
	portsUDP = "UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=545,fd=13))\n" +
		"UNCONN 0 0 192.0.2.20:53 0.0.0.0:* users:((\"dnsmasq\",pid=710,fd=4))\n" +
		"UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* users:((\"avahi-daemon\",pid=590,fd=12))\n"
)

// portsProcess is a process of a mock's host: what /proc says of it, and for a
// service's, whether it is set to start at boot.
type portsProcess struct {
	pid                int
	comm, cgroup, file string // file is systemd's UnitFileState
}

// portsProcesses are the mocks' host's: Redis's service is not enabled, and
// python3 runs in alice's login.
var portsProcesses = []portsProcess{
	{612, "sshd", "system.slice/ssh.service", "enabled"}, {700, "nginx", "system.slice/nginx.service", "enabled"}, {701, "nginx", "system.slice/nginx.service", "enabled"},
	{801, "postgres", "system.slice/system-postgresql.slice/postgresql@17-main.service", "enabled-runtime"}, {820, "prometheus", "system.slice/prometheus.service", "enabled"},
	{733, "node_exporter", "system.slice/node_exporter.service", "enabled"}, {545, "systemd-resolve", "system.slice/systemd-resolved.service", "enabled"},
	{710, "dnsmasq", "system.slice/dnsmasq.service", "enabled"}, {590, "avahi-daemon", "system.slice/avahi-daemon.service", "enabled"},
	{840, "redis-server", "system.slice/redis-server.service", "disabled"}, {2210, "python3", "user.slice/user-1000.slice/session-4.scope", ""},
}

// portsInit is the mocks' hosts' init system.
var portsInit = detect.Init{Kind: detect.Systemd, Running: detect.Yes}

// withProcesses adds ps to h's /proc, and answers what service.Read asks
// systemctl of their units, and of cockpit.socket, which systemd holds.
func withProcesses(h *hostfake.System, ps []portsProcess) {
	files := map[string]string{"cockpit.socket": "enabled"}
	for _, p := range ps {
		dir := fmt.Sprintf("/proc/%d", p.pid)
		h.AddDir(dir, 0o555, 0, 0)
		h.AddFile(dir+"/comm", []byte(p.comm+"\n"), 0o444, 0, 0)
		h.AddFile(dir+"/cgroup", []byte("0::/"+p.cgroup+"\n"), 0o444, 0, 0)
		login := "4294967295" // as of a service's process
		if strings.HasPrefix(p.cgroup, "user.slice/") {
			login = "1000"
		}
		h.AddFile(dir+"/loginuid", []byte(login), 0o644, 0, 0)
		files[path.Base(p.cgroup)] = p.file
	}
	next := h.Handler
	h.Handler = func(argv []string, in []byte) hostfake.Response {
		if slices.Equal(argv, service.ListSocketsArgv) {
			return hostfake.Response{Stdout: "[::]:9090 Stream cockpit.socket cockpit.service\n"}
		}
		show := service.ShowArgv()
		if len(argv) <= len(show) || !slices.Equal(argv[:len(show)], show) {
			return next(argv, in)
		}
		var b strings.Builder
		for _, u := range argv[len(show):] {
			fmt.Fprintf(&b, "Id=%s\nRequiredBy=\nWantedBy=\nTriggeredBy=\nUnitFileState=%s\n\n", u, files[u])
		}
		return hostfake.Response{Stdout: b.String()}
	}
}

// portsZones is the firewalld host's firewall-cmd --list-all-zones: public,
// the default zone on eth0, lets in ssh, http, https and 8080; internal takes
// 192.0.2.0/24 alone and lets in those and 9090.
const portsZones = "internal (active)\n  target: default\n  interfaces: \n  sources: 192.0.2.0/24\n  services: http https ssh\n  ports: 8080/tcp 9090/tcp\n  rich rules: \n\n" +
	"public (default, active)\n  target: default\n  interfaces: eth0\n  sources: \n  services: http https ssh\n  ports: 8080/tcp\n  rich rules: \n"

// portsHost is the mocks' host: it answers ss's two tables, with each
// socket's program or, as ss prints them to a user with no process of her
// own, without; with noSS it has no ss. It answers firewall-cmd as the
// firewalld host does.
func portsHost(noSS, user bool) *hostfake.System {
	h := hostfake.New(host.Options{})
	table := func(out string) hostfake.Response {
		if !user {
			return hostfake.Response{Stdout: out}
		}
		var b strings.Builder
		for _, l := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
			line, _, _ := strings.Cut(l, " users:")
			b.WriteString(line + "\n")
		}
		return hostfake.Response{Stdout: b.String()}
	}
	services := map[string]string{"ssh": "22/tcp", "http": "80/tcp", "https": "443/tcp"}
	h.Handler = func(argv []string, _ []byte) hostfake.Response {
		cmd := strings.Join(argv, " ")
		switch {
		case argv[0] == "ss" && noSS:
			return hostfake.Response{Err: fmt.Errorf("host: %q: not in %s: %w", "ss", host.SearchPath, host.ErrNotFound)}
		case cmd == host.FormatArgv(reload.ListenTCPArgv):
			return table(portsTCP)
		case cmd == host.FormatArgv(reload.ListenUDPArgv):
			return table(portsUDP)
		case cmd == "firewall-cmd --list-all-zones":
			return hostfake.Response{Stdout: portsZones}
		}
		if svc, ok := strings.CutPrefix(cmd, "firewall-cmd --permanent --service="); ok {
			if ports, ok := services[strings.TrimSuffix(svc, " --get-ports")]; ok {
				return hostfake.Response{Stdout: ports + "\n"}
			}
		}
		return hostfake.Response{Err: fmt.Errorf("%s: %w", argv[0], hostfake.ErrUnscripted)}
	}
	withProcesses(h, portsProcesses)
	return h
}

// portsUFWState is ufw as its status says it on the mocks' host: denying by
// default and letting in 22, 80, 443 and 8080, which nothing listens on;
// inactive, installed and not running.
func portsUFWState(active bool) ufw.State {
	sim := ufwSim{incoming: "deny", active: active}
	for _, p := range []string{"22", "80", "443", "8080"} {
		sim.rules = append(sim.rules, simRule{action: "allow", port: p})
	}
	return ufw.State{Installed: true, IPv6: true, Status: ufw.ParseStatus([]byte(sim.status()))}
}

// portsRead are the Ports section's rows on h, read and drawn as the Firewall
// screen's Read does.
func portsRead(h *hostfake.System, r firewall.Reading) []component.KeyValue {
	p := firewall.ReadPorts(context.Background(), h, r)
	p.NameHolders(context.Background(), h, portsInit)
	return fwscreen.PortRows(p)
}

// portsUFWRows are the Ports section's rows on the ufw host, read and drawn
// as hardn does.
func portsUFWRows(active, noSS bool) []component.KeyValue {
	r := firewall.Reading{State: portsUFWState(active)}
	return portsRead(portsHost(noSS, false), r)
}

// portsFirewalldRows are the Ports section's rows on the firewalld host.
func portsFirewalldRows(noSS bool) []component.KeyValue {
	r := firewall.Reading{EL: true, Firewalld: firewalld.State{Installed: detect.Yes, Running: detect.Yes, Enabled: detect.Yes, Default: "public", Active: []string{"internal", "public"}}}
	return portsRead(portsHost(noSS, false), r)
}

// portsDetailsRows are System Details' Listening Ports rows on the same host:
// as root, or as alice, to whom ss names no program.
func portsDetailsRows(noSS, user bool) []component.KeyValue {
	root := detect.Yes
	if user {
		root = detect.No
	}
	return sdscreen.PortRows(details.ReadPorts(context.Background(), portsHost(noSS, user), portsInit, root))
}

// portsRockyRows are System Details' Listening Ports rows on a stock Rocky
// Linux 10 (as ss lists them, 2026-12-22): systemd holds Cockpit's port until
// someone connects.
func portsRockyRows() []component.KeyValue {
	h := hostfake.New(host.Options{})
	h.Handler = func(argv []string, _ []byte) hostfake.Response {
		switch strings.Join(argv, " ") {
		case host.FormatArgv(reload.ListenTCPArgv):
			return hostfake.Response{Stdout: "LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1103,fd=7))\nLISTEN 0 128 [::]:22 [::]:* users:((\"sshd\",pid=1103,fd=8))\n" +
				"LISTEN 0 4096 *:9090 *:* users:((\"systemd\",pid=1,fd=138))\n"}
		case host.FormatArgv(reload.ListenUDPArgv):
			return hostfake.Response{Stdout: "UNCONN 0 0 127.0.0.1:323 0.0.0.0:* users:((\"chronyd\",pid=881,fd=4))\nUNCONN 0 0 [::1]:323 [::]:* users:((\"chronyd\",pid=881,fd=5))\n"}
		}
		return hostfake.Response{Err: fmt.Errorf("%s: %w", argv[0], hostfake.ErrUnscripted)}
	}
	withProcesses(h, []portsProcess{{1, "systemd", "init.scope", ""}, {1103, "sshd", "system.slice/sshd.service", "enabled"}, {881, "chronyd", "system.slice/chronyd.service", "enabled"}})
	return sdscreen.PortRows(details.ReadPorts(context.Background(), h, portsInit, detect.Yes))
}

// portsSSHRows are the Firewall screen's SSH section, sshd on 22: value for
// each address.
func portsSSHRows(value string, state component.ValueState) []component.KeyValue {
	return []component.KeyValue{{Key: "[::]:22", Value: value, State: state}, {Key: "0.0.0.0:22", Value: value, State: state}}
}

// portsUFWRules are the ufw host's rules, as the Rules section writes them.
func portsUFWRules(note string) []component.KeyValue {
	var rows []component.KeyValue
	for _, k := range []string{"22/tcp", "80/tcp", "443/tcp", "8080/tcp", "22/tcp (v6)", "80/tcp (v6)", "443/tcp (v6)", "8080/tcp (v6)"} {
		rows = append(rows, component.KeyValue{Key: k, Value: "Allow", Note: note, State: component.ValueOK})
	}
	return rows
}

// portsUFW is the Firewall screen on the ufw host: ufw active, denying by
// default, with p's Ports section.
func portsUFW(ports []component.KeyValue) screen.Firewall {
	return screen.Firewall{
		Status: portsStatus(component.StatusConfigured, "deny incoming"),
		UFW:    []component.KeyValue{okRow("Installed", "Yes"), okRow(screen.FirewallStatusKey, "Active"), okRow(screen.FirewallPolicyKey, "Deny"), okRow(screen.FirewallBootKey, "Yes")},
		SSH:    portsSSHRows("Allowed", component.ValueOK),
		Rules:  portsUFWRules(""), Ports: ports,
		First: screen.FirewallDisableFirst, Installed: true,
	}
}

// portsUFWInactive is the same host with ufw stopped: nothing is filtered, and
// its saved rules are not in effect.
func portsUFWInactive() screen.Firewall {
	return screen.Firewall{
		Status: portsStatus(component.StatusNotConfigured, "inactive"),
		UFW: []component.KeyValue{okRow("Installed", "Yes"), {Key: screen.FirewallStatusKey, Value: "Inactive", State: component.ValueWarn},
			{Key: screen.FirewallBootKey, Value: "No", State: component.ValueWarn}},
		SSH:   portsSSHRows("Not filtered", component.ValuePlain),
		Rules: portsUFWRules("Saved"), Ports: portsUFWRows(false, false),
		First: screen.FirewallEnable, Risk: true, Installed: true,
	}
}

// The Docker host's sockets and nat table, as a Disco install leaves them
// (ubuntu26-vm, docker.io 29.1.3, 2026-12-10): Caddy published in host mode on
// 80, 443 and 443/udp, which docker-proxy holds and Docker forwards ahead of
// ufw; swarm's own 2377, 7946 and the kernel's 4789/udp, which ufw filters.
const (
	portsDockerTCP = "LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1035,fd=3))\n" +
		"LISTEN 0 4096 0.0.0.0:80 0.0.0.0:* users:((\"docker-proxy\",pid=2681,fd=7))\n" +
		"LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:((\"docker-proxy\",pid=2690,fd=7))\n" +
		"LISTEN 0 4096 *:2377 *:* users:((\"dockerd\",pid=2321,fd=36))\n" +
		"LISTEN 0 4096 *:7946 *:* users:((\"dockerd\",pid=2321,fd=44))\n"
	portsDockerUDP = "UNCONN 0 0 0.0.0.0:443 0.0.0.0:* users:((\"docker-proxy\",pid=2701,fd=7))\n" +
		"UNCONN 0 0 0.0.0.0:4789 0.0.0.0:*\n" +
		"UNCONN 0 0 *:7946 *:* users:((\"dockerd\",pid=2321,fd=47))\n"
	portsDockerNat = "-N DOCKER\n-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n" +
		"-A DOCKER ! -i docker_gwbridge -p tcp -m tcp --dport 80 -j DNAT --to-destination 172.18.0.3:80\n" +
		"-A DOCKER ! -i docker_gwbridge -p tcp -m tcp --dport 443 -j DNAT --to-destination 172.18.0.3:443\n" +
		"-A DOCKER ! -i docker_gwbridge -p udp -m udp --dport 443 -j DNAT --to-destination 172.18.0.3:443\n"
)

// portsDockerRows are the Ports section's rows on the Docker host, ufw active,
// denying by default and letting in 22 alone.
func portsDockerRows() []component.KeyValue {
	sim := ufwSim{incoming: "deny", active: true, rules: []simRule{{action: "allow", port: "22"}}}
	r := firewall.Reading{State: ufw.State{Installed: true, IPv6: true, Status: ufw.ParseStatus([]byte(sim.status()))}}
	h := hostfake.New(host.Options{})
	h.Handler = func(argv []string, _ []byte) hostfake.Response {
		switch cmd := strings.Join(argv, " "); cmd {
		case host.FormatArgv(reload.ListenTCPArgv):
			return hostfake.Response{Stdout: portsDockerTCP}
		case host.FormatArgv(reload.ListenUDPArgv):
			return hostfake.Response{Stdout: portsDockerUDP}
		case "iptables -w 5 -t nat -S":
			return hostfake.Response{Stdout: portsDockerNat}
		case "iptables -w 5 -S":
			return hostfake.Response{Stdout: "-N DOCKER-USER\n"}
		}
		return hostfake.Response{Err: fmt.Errorf("%s: %w", argv[0], hostfake.ErrUnscripted)}
	}
	docker := portsProcess{comm: "docker-proxy", cgroup: "system.slice/docker.service", file: "enabled"}
	ps := []portsProcess{{1035, "sshd", "system.slice/ssh.service", "enabled"}, {2321, "dockerd", docker.cgroup, docker.file}}
	for _, pid := range []int{2681, 2690, 2701} {
		docker.pid = pid
		ps = append(ps, docker)
	}
	withProcesses(h, ps)
	return portsRead(h, r)
}

// portsUFWDocker is the Firewall screen on the Docker host: its one rule, 22.
func portsUFWDocker() screen.Firewall {
	v := portsUFW(portsDockerRows())
	v.Rules = []component.KeyValue{{Key: "22/tcp", Value: "Allow", State: component.ValueOK}, {Key: "22/tcp (v6)", Value: "Allow", State: component.ValueOK}}
	return v
}

// portsUFWNoSS is the ufw host without ss: the SSH section says so already,
// item 1 installs iproute2, and the Ports section is the one row.
func portsUFWNoSS() screen.Firewall {
	v := portsUFW(portsUFWRows(true, true))
	v.SSH = append(portsSSHRows("Allowed", component.ValueOK), component.KeyValue{Key: "Bound sockets", Value: "ss not installed", State: component.ValueUnknown})
	v.First, v.DisableBeside = screen.FirewallInstallSS, true
	return v
}

// portsFirewalld is the Firewall screen on the firewalld host: firewalld
// running, the default zone public, with the Ports section.
func portsFirewalld(ports []component.KeyValue) screen.Firewalld {
	return screen.Firewalld{
		Status: portsStatus(component.StatusConfigured, "firewalld running"),
		Rows: []component.KeyValue{okRow(screen.FirewalldInstalledKey, "Yes"), okRow(screen.FirewalldRunningKey, "Yes"), okRow(screen.FirewallBootKey, "Yes"),
			plainRow(screen.FirewalldDefaultKey, "public"), plainRow(screen.FirewalldActiveKey, "internal, public")},
		Ports: ports, First: screen.FirewalldDisable,
	}
}

// portsDetails is System Details on the ufw host, with the Listening Ports
// section; the other sections a few rows each.
func portsDetails(ports []component.KeyValue) screen.SystemDetails {
	return screen.SystemDetails{
		OS:     []component.KeyValue{plainRow("OS", "Debian 13 (Trixie)"), plainRow("Kernel", "6.12.113+deb13-cloud-amd64"), plainRow("Uptime", "3 days, 5 hours, 12 minutes")},
		Host:   []component.KeyValue{plainRow("Hostname", "web-01"), plainRow("eth0", "192.0.2.20/24")},
		Ports:  ports,
		Users:  []component.KeyValue{plainRow("alice", "sudo")},
		CPU:    []component.KeyValue{plainRow("CPUs", "2"), plainRow("Load", "0.08, 0.03, 0.01")},
		Disk:   []component.KeyValue{plainRow("/", "4.1 of 19.6 GiB (21%)")},
		Memory: []component.KeyValue{plainRow("RAM", "412 of 1968 MiB (21%)")},
		Logins: []component.KeyValue{plainRow("alice", "2 hours ago from 192.0.2.10")},
	}
}

// portsMock is one mock: its name, what it shows, and its screen.
type portsMock struct {
	name, note string
	view       func() screen.SubMenu
}

// portsMocks are the mocks, in the listing's order.
func portsMocks() []portsMock {
	const host = hostFQDN + " listens on 22, 80, 443, 6379 and 8000 on every address, 53 and 5432 on loopback, dnsmasq on 53/udp on its own address, 5353/udp, 9090 and 9100. "
	return []portsMock{
		{name: "ufw", view: func() screen.SubMenu { return portsUFW(portsUFWRows(true, false)).SubMenu() },
			note: host + "ufw is active, denying by default, and lets in 22, 80, 443 and 8080. The Ports section, after Rules: open, blocked, local only, 8080, let in with nothing listening, and 5353/udp, which ufw's own rules let in for mDNS alone."},
		{name: "ufw-inactive", view: func() screen.SubMenu { return portsUFWInactive().SubMenu() },
			note: host + "ufw is installed and not running, so nothing is filtered: every port but the loopback one says so, and a saved rule's port with nothing listening has no row."},
		{name: "ufw-no-ss", view: func() screen.SubMenu { return portsUFWNoSS().SubMenu() },
			note: "The ufw host without ss (iproute2): the Ports section is one row that says so. Item 1 installs iproute2, as it does today."},
		{name: "ufw-docker", view: func() screen.SubMenu { return portsUFWDocker().SubMenu() },
			note: "A Disco host: Caddy in Docker on 80, 443 and 443/udp, and a one-node swarm. ufw denies by default and lets in 22 alone. Docker forwards its published ports ahead of ufw, so they say Not filtered, a warning, with docker; swarm's own ports, which ufw filters, say Blocked."},
		{name: "firewalld", view: func() screen.SubMenu { return portsFirewalld(portsFirewalldRows(false)).SubMenu() },
			note: host + "firewalld is running, its zone public letting in the same ports, and its zone internal 9090 from 192.0.2.0/24 alone. The same Ports section, after firewalld's, with a port let in from some sources."},
		{name: "firewalld-no-ss", view: func() screen.SubMenu { return portsFirewalld(portsFirewalldRows(true)).SubMenu() },
			note: "The firewalld host without ss (iproute): the Ports section is one row that says so."},
		{name: "details", view: func() screen.SubMenu { return portsDetails(portsDetailsRows(false, false)).SubMenu() },
			note: "System Details as root on the same host: the Listening Ports section, after Host and IPs. A row per service, in the order of its first port: its ports and where they listen; Redis isn't set to start at boot, and python3 runs in a login, under no service. Read only, nothing about the firewall."},
		{name: "details-socket", view: func() screen.SubMenu {
			v := portsDetails(portsRockyRows())
			v.OS[0], v.OS[1] = plainRow("OS", "Rocky Linux 10.2"), plainRow("Kernel", "6.12.0-211.el10.x86_64")
			return v.SubMenu()
		},
			note: "System Details on a stock Rocky Linux 10: Cockpit's port is held by systemd, for a service it starts when someone connects, so the row names the socket."},
		{name: "details-not-root", view: func() screen.SubMenu { return portsDetails(portsDetailsRows(false, true)).SubMenu() },
			note: "hardn system-details as alice: ss names only her own processes, so no row has one, and the last line says why."},
		{name: "details-no-ss", view: func() screen.SubMenu { return portsDetails(portsDetailsRows(true, false)).SubMenu() },
			note: "System Details without ss: the section is one row that says so."},
	}
}

// portsListMocks are the listing's mocks: each mock's screen.
func portsListMocks() []listMock {
	var out []listMock
	for _, m := range portsMocks() {
		out = append(out, listMock{name: m.name, note: m.note, draw: func(_ context.Context, c component.Ctx) (string, error) {
			return m.view().Render(c), nil
		}})
	}
	return out
}

// portsUsage is the listing's usage line.
const portsUsage = "usage: go run ./internal/tools/uigallery ports [flags] [mock | all]..."

// portsListing is the listening ports' listing.
var portsListing = listing{prefix: portsPrefix, usage: portsUsage, label: portsLabel, mocks: portsListMocks}
