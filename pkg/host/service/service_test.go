package service_test

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/reload"
	"github.com/abbott/hardn/pkg/host/service"
)

// The forms here are the ones Debian 13, Ubuntu 22.04 and 26.04, Rocky 10.2
// and Alpine 3.23 and 3.24 printed, 2026-12-22
// (_internal/docs/engineering/engine/gallery-services.md §3).

var (
	systemd = detect.Init{Kind: detect.Systemd, Running: detect.Yes}
	openRC  = detect.Init{Kind: detect.OpenRC, Running: detect.Yes}
)

// box is a host with processes, whose commands answers holds by their line.
type box struct {
	*hostfake.System
	answers map[string]string
}

func newBox() box {
	b := box{hostfake.New(host.Options{}), map[string]string{}}
	b.Handler = func(argv []string, _ []byte) hostfake.Response {
		if out, ok := b.answers[strings.Join(argv, " ")]; ok {
			return hostfake.Response{Stdout: out}
		}
		return hostfake.Response{Stderr: "not answered\n", ExitCode: 1}
	}
	return b
}

func (b box) process(pid int, comm, cgroup string) { b.started(pid, comm, cgroup, noLogin) }

// started is process with loginuid: noLogin, or the user a login was for.
func (b box) started(pid int, comm, cgroup, loginuid string) {
	dir := "/proc/" + strconv.Itoa(pid)
	b.AddDir(dir, 0o555, 0, 0)
	b.AddFile(dir+"/comm", []byte(comm+"\n"), 0o444, 0, 0)
	b.AddFile(dir+"/cgroup", []byte(cgroup), 0o444, 0, 0)
	b.AddFile(dir+"/loginuid", []byte(loginuid), 0o644, 0, 0)
}

// units answers systemctl show for units, each with its state's lines.
func (b box) units(states map[string]string, units ...string) {
	var blocks []string
	for _, u := range units {
		blocks = append(blocks, "Id="+u+"\n"+states[u])
	}
	b.answers[strings.Join(service.ShowArgv(units...), " ")] = strings.Join(blocks, "\n")
}

func state(file, triggeredBy, wantedBy string) string {
	return "RequiredBy=\nBoundBy=\nUpheldBy=\nWantedBy=" + wantedBy + "\nTriggeredBy=" + triggeredBy + "\nUnitFileState=" + file + "\n"
}

// program is one entry of ss's Process column.
type program struct {
	Name string
	PID  int
}

// sock is the socket ss's line for ps on at gives.
func sock(at, proto string, ps ...program) reload.Socket {
	state, col := map[string]string{"tcp": "LISTEN", "udp": "UNCONN"}[proto], []string{}
	for _, p := range ps {
		col = append(col, `("`+p.Name+`",pid=`+strconv.Itoa(p.PID)+`,fd=3)`)
	}
	socks, bad := reload.ParseListening([]byte(state+" 0 128 "+at+" *:* users:("+strings.Join(col, ",")+")\n"), proto)
	if len(socks) != 1 || len(bad) != 0 {
		panic(at)
	}
	return socks[0]
}

const (
	sshSlice = "0::/system.slice/"
	noLogin  = "4294967295" // as every service's process had, 2026-12-22
)

// TestSystemd: a process is its unit's, by the cgroup of the systemd the host
// runs. A program someone who logged in started is under no service; and one no
// service of the host is established for keeps its own name, with no words.
func TestSystemd(t *testing.T) {
	holder := func(name string) service.Holder { return service.Holder{Name: name, Kind: service.Service} }
	const session = "0::/user.slice/user-1000.slice/session-416.scope\n"
	for _, tt := range []struct {
		name, comm, cgroup, login string
		want                      service.Holder
	}{
		{"a service", "sshd", sshSlice + "ssh.service\n", noLogin, holder("ssh")},
		{"a name cut at 15 letters", "systemd-resolve", sshSlice + "systemd-resolved.service\n", noLogin, holder("systemd-resolved")},
		{"an instance, in its slice", "postgres", "0::/system.slice/system-postgresql.slice/postgresql@17-main.service\n", noLogin, holder("postgresql@17-main")},
		{"cgroup v1", "sshd", "12:pids:/system.slice/ssh.service\n1:name=systemd:/system.slice/ssh.service\n0::/\n", noLogin, holder("ssh")},
		{"a cgroup below the service's", "java", sshSlice + "app.service/workers\n", noLogin, holder("app")},
		{"a container a service runs, its own systemd inside", "sshd", "0::/machine.slice/systemd-nspawn@web.service/payload/system.slice/ssh.service\n", noLogin, holder("systemd-nspawn@web")},
		{"no login recorded, as with no audit in the kernel", "nginx", sshSlice + "nginx.service\n", "", holder("nginx")},

		{"started in a login", "python3", session, "1000", service.Holder{Name: "python3", Kind: service.Login}},
		{"started in a login, with no name", "", session, "1000", service.Holder{Kind: service.Login}},
		{"started in a login, named as another entry of the column", `a",pid=1,fd=3)`, session, "1000", service.Holder{Name: `a",pid=1,fd=3)`, Kind: service.Login}},

		{"su in a service, in a session no login made", "app", "0::/user.slice/user-65534.slice/session-c1.scope\n", noLogin, service.Holder{Name: "app"}},
		{"a cron job", "python3", sshSlice + "cron.service\n", "0", service.Holder{Name: "python3"}},
		{"a login with no session, left in sshd's service", "python3", sshSlice + "ssh.service\n", "1000", service.Holder{Name: "python3"}},
		{"the same with no PAM, so no login recorded", "python3", sshSlice + "sshd.service\n", noLogin, service.Holder{Name: "python3"}},
		{"a user's own service", "syncthing", "0::/user.slice/user-1000.slice/user@1000.service/app.slice/syncthing.service\n", "1000", service.Holder{Name: "syncthing"}},
		{"a container's process", "node", sshSlice + "docker-0123456789ab.scope\n", noLogin, service.Holder{Name: "node"}},
		{"podman's container, its own systemd inside", "sshd", "0::/machine.slice/libpod-abc.scope/container/system.slice/sshd.service\n", noLogin, service.Holder{Name: "sshd"}},
		{"LXC's container, its own systemd inside", "sshd", "0::/lxc.payload.web/system.slice/sshd.service\n", noLogin, service.Holder{Name: "sshd"}},
		{"no cgroup", "node", "", noLogin, service.Holder{Name: "node"}},
		{"a unit name systemctl would take for a flag", "evil", sshSlice + "--version.service\n", noLogin, service.Holder{Name: "evil"}},
	} {
		b := newBox()
		b.started(700, tt.comm, tt.cgroup, tt.login)
		b.process(1, "systemd", "0::/init.scope\n")
		b.units(map[string]string{"sshd.service": state("disabled", "", "")}, "sshd.service")
		got := service.Read(t.Context(), b, systemd, []reload.Socket{sock("0.0.0.0:80", "tcp", program{Name: tt.comm, PID: 700})})
		if len(got) != 1 || !slices.Equal(got[0], []service.Holder{tt.want}) {
			t.Errorf("%s: %+v, want %+v", tt.name, got, tt.want)
		}
	}
}

// TestNotTheProcess: a process id is used only where /proc has the name ss's
// column gives it. One that ended since, or whose id now is another's, leaves
// the name ss printed.
func TestNotTheProcess(t *testing.T) {
	b := newBox()
	b.process(656, "sshd", sshSlice+"ssh.service\n")
	got := service.Read(t.Context(), b, systemd, []reload.Socket{sock("0.0.0.0:8000", "tcp", program{Name: "nginx", PID: 656}), sock("0.0.0.0:8001", "tcp", program{Name: "gone", PID: 657}),
		sock("0.0.0.0:22", "tcp", program{Name: "sshd", PID: 656}, program{Name: "gone", PID: 657})})
	want := [][]service.Holder{{{Name: "nginx"}}, {{Name: "gone"}}, {{Name: "ssh", Kind: service.Service}}}
	if !slices.EqualFunc(got, want, slices.Equal[[]service.Holder]) {
		t.Errorf("%+v, want %+v", got, want)
	}
}

// TestAtBoot: "not at boot" is said only of a service that is established not
// to start then: neither enabled nor wanted, and started by nothing that is.
func TestAtBoot(t *testing.T) {
	for _, tt := range []struct {
		name, state, trigger string
		late                 bool
	}{
		{"enabled", state("enabled", "", "multi-user.target"), "", false},
		{"disabled", state("disabled", "", ""), "", true},
		{"linked", state("linked", "", ""), "", true},
		{"static", state("static", "", ""), "", false},
		{"disabled, another unit wants it", state("disabled", "", "cloud-init-network.service"), "", false},
		{"disabled, another unit binds to it", "BoundBy=app.target\n" + strings.Replace(state("disabled", "", ""), "BoundBy=\n", "", 1), "", false},
		{"disabled, another unit upholds it", "UpheldBy=app.target\n" + strings.Replace(state("disabled", "", ""), "UpheldBy=\n", "", 1), "", false},
		{"disabled, its socket enabled", state("disabled", "app.socket", ""), state("enabled", "", "sockets.target"), false},
		{"disabled, its socket too", state("disabled", "app.socket", ""), state("disabled", "", ""), true},
		{"disabled, its socket not read", state("disabled", "app.socket", ""), "", false},
		{"not read", "", "", false},
	} {
		b := newBox()
		b.process(700, "app", sshSlice+"app.service\n")
		if tt.state != "" {
			b.units(map[string]string{"app.service": tt.state}, "app.service")
		}
		if tt.trigger != "" {
			b.units(map[string]string{"app.socket": tt.trigger}, "app.socket")
		}
		got := service.Read(t.Context(), b, systemd, []reload.Socket{sock("0.0.0.0:80", "tcp", program{Name: "app", PID: 700})})
		if want := (service.Holder{Name: "app", Kind: service.Service, NotAtBoot: tt.late}); !slices.Equal(got[0], []service.Holder{want}) {
			t.Errorf("%s: %+v, want %+v", tt.name, got[0], want)
		}
	}
}

// TestSocketUnits: a socket systemd holds is its socket unit's, whether the
// service it starts runs yet (Ubuntu 26.04's sshd) or not (Rocky's Cockpit),
// and by its own address, port and protocol.
func TestSocketUnits(t *testing.T) {
	b := newBox()
	b.process(1, "systemd", "0::/init.scope\n")
	b.process(900, "sshd", sshSlice+"ssh.service\n")
	b.process(901, "tftpd", sshSlice+"tftpd.service\n")
	b.answers[strings.Join(service.ListSocketsArgv, " ")] = "0.0.0.0:22 Stream ssh.socket ssh.service\n[::]:9090 Stream cockpit.socket cockpit.service\n" +
		"kobject-uevent 1 Netlink systemd-udevd-kernel.socket systemd-udevd.service\nvsock::22 Stream sshd-vsock.socket -\n/run/dbus/system_bus_socket Stream dbus.socket dbus.service\n"
	b.units(map[string]string{"ssh.socket": state("enabled", "", "sockets.target"), "ssh.service": state("disabled", "ssh.socket", ""),
		"cockpit.socket": state("disabled", "", ""), "tftpd.service": state("enabled", "", "")}, "ssh.service", "ssh.socket", "cockpit.socket", "tftpd.service")
	pid1, sshd := program{Name: "systemd", PID: 1}, program{Name: "sshd", PID: 900}
	got := service.Read(t.Context(), b, systemd, []reload.Socket{
		sock("0.0.0.0:22", "tcp", sshd, pid1), sock("*:9090", "tcp", pid1), sock("*:9090", "udp", pid1), sock("127.0.0.1:9090", "tcp", pid1),
		sock("0.0.0.0:69", "udp", program{Name: "tftpd", PID: 901}),
	})
	unit := func(name string, late bool) []service.Holder {
		return []service.Holder{{Name: name, Kind: service.Service, NotAtBoot: late}}
	}
	want := [][]service.Holder{unit("ssh.socket", false), unit("cockpit.socket", true), {{Name: "systemd"}}, {{Name: "systemd"}}, unit("tftpd", false)}
	if !slices.EqualFunc(got, want, slices.Equal[[]service.Holder]) {
		t.Errorf("%+v, want %+v", got, want)
	}
}

// rcStatus is rc-status -a's form on Alpine 3.24, with one service started by
// hand.
const rcStatus = "Runlevel: sysinit\nRunlevel: default\n networking                                                        [  started  ]\n" +
	" sshd                                                              [  started  ]\nRunlevel: shutdown\n killprocs                                                         [  stopped  ]\n" +
	"Dynamic Runlevel: hotplugged\nDynamic Runlevel: needed/wanted\n localmount                                                        [  started  ]\n" +
	"Dynamic Runlevel: manual\n redis                                                             [  started  ]\n"

// TestOpenRC: a process is a service's by OpenRC's record of it, its process
// id, or its program in the service's cgroup. A program started from an SSH
// login has sshd's cgroup and is not sshd; no words are said of it, as OpenRC
// does not say that it is no service's.
func TestOpenRC(t *testing.T) {
	b := newBox()
	b.answers["rc-status -a"] = rcStatus
	for svc, record := range map[string]string{
		"sshd":  "exec=/usr/sbin/sshd\nargv_0=/usr/sbin/sshd\npidfile=/run/sshd.pid\n",
		"redis": "exec=/usr/bin/redis-server\nargv_0=/usr/bin/redis-server\npidfile=/run/redis.pid\n",
		"app":   "exec=/usr/bin/a-program-with-a-long-name\nargv_0=app\n",
	} {
		b.AddDir(service.DaemonsDir+"/"+svc, 0o755, 0, 0)
		b.AddFile(service.DaemonsDir+"/"+svc+"/001", []byte(record), 0o644, 0, 0)
	}
	b.AddFile("/run/sshd.pid", []byte("150040\n"), 0o644, 0, 0)
	b.AddFile("/run/redis.pid", []byte("300\n"), 0o644, 0, 0)
	b.process(150040, "sshd", "0::/openrc.sshd\n")
	b.process(300, "redis-server", "") // Alpine 3.23's VM has no cgroup
	b.process(301, "a-program-with-", "0::/openrc.app\n")
	b.process(302, "python3", "0::/openrc.sshd\n")
	b.process(304, "redis-server", "") // a worker, which holds the socket with the one of the pid file
	b.process(303, "dhcpcd", "0::/openrc.networking\n")
	at := func(port, comm string, pid int) reload.Socket {
		return sock("0.0.0.0:"+port, "tcp", program{Name: comm, PID: pid})
	}
	got := service.Read(t.Context(), b, openRC, []reload.Socket{at("22", "sshd", 150040), at("6379", "redis-server", 300), at("80", "a-program-with-", 301), at("8000", "python3", 302), at("68", "dhcpcd", 303)})
	want := [][]service.Holder{{{Name: "sshd", Kind: service.Service}}, {{Name: "redis", Kind: service.Service, NotAtBoot: true}}, {{Name: "app", Kind: service.Service}}, {{Name: "python3"}}, {{Name: "dhcpcd"}}}
	if !slices.EqualFunc(got, want, slices.Equal[[]service.Holder]) {
		t.Errorf("%+v, want %+v", got, want)
	}
	got = service.Read(t.Context(), b, openRC, []reload.Socket{sock("0.0.0.0:6379", "tcp", program{Name: "redis-server", PID: 304}, program{Name: "redis-server", PID: 300})})
	if want := []service.Holder{{Name: "redis", Kind: service.Service, NotAtBoot: true}}; !slices.Equal(got[0], want) {
		t.Errorf("a worker: %+v, want %+v", got[0], want)
	}
	b.process(300, "python3", "0::/openrc.sshd\n") // Redis ended, and left its record and pid file
	if got := service.Read(t.Context(), b, openRC, []reload.Socket{at("8000", "python3", 300)}); !slices.Equal(got[0], []service.Holder{{Name: "python3"}}) {
		t.Errorf("a pid file left behind: %+v", got[0])
	}
}

// TestNames: without what starts at boot, which is not asked for: each command
// Read runs for it is left out.
func TestNames(t *testing.T) {
	b := newBox()
	b.process(700, "nginx", sshSlice+"nginx.service\n")
	b.AddDir(service.DaemonsDir+"/nginx", 0o755, 0, 0)
	b.AddFile(service.DaemonsDir+"/nginx/001", []byte("exec=/usr/sbin/nginx\npidfile=/run/nginx.pid\n"), 0o644, 0, 0)
	b.AddFile("/run/nginx.pid", []byte("700\n"), 0o644, 0, 0)
	socks := []reload.Socket{sock("0.0.0.0:80", "tcp", program{Name: "nginx", PID: 700})}
	for _, in := range []detect.Init{systemd, openRC} {
		b.ResetCalls()
		if got := service.Names(t.Context(), b, in, socks); !slices.Equal(got[0], []service.Holder{{Name: "nginx", Kind: service.Service}}) || len(b.Runs()) != 0 {
			t.Errorf("%v: %+v, ran %q", in.Kind, got, b.Runs())
		}
		if service.Read(t.Context(), b, in, socks); len(b.Runs()) != 1 {
			t.Errorf("%v: Read ran %q", in.Kind, b.Runs())
		}
	}
}

// TestNoInit: where no init system is established to run the host, each
// program keeps its name, and nothing is read or run; and a socket ss names no
// program for has no holder.
func TestNoInit(t *testing.T) {
	b := newBox()
	b.process(700, "nginx", sshSlice+"nginx.service\n")
	p := program{Name: "nginx", PID: 700}
	socks := []reload.Socket{sock("0.0.0.0:80", "tcp", p, program{Name: "nginx", PID: 701}), {Bound: reload.Bound{Addr: netip.IPv4Unspecified(), Port: 51820}, Proto: "udp"}}
	for _, in := range []detect.Init{{}, {Kind: detect.OpenRC, Running: detect.No}} {
		got := service.Read(context.Background(), b, in, socks)
		if len(got) != 2 || !slices.Equal(got[0], []service.Holder{{Name: "nginx"}}) || got[1] != nil {
			t.Errorf("%+v: %+v", in, got)
		}
	}
	if n := len(b.Runs()); n != 0 {
		t.Errorf("%d commands ran", n)
	}
}
