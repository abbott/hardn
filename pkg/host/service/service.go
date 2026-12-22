// Package service says which service holds each listening socket ss shows,
// and whether that service is set to start at boot
// (_internal/docs/engineering/engine/gallery-services.md): systemd's units
// from each process's cgroup, and OpenRC's services from its record of the
// daemons it started. It only reads.
package service

import (
	"context"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/reload"
)

// Kind is what a Holder's name is.
type Kind uint8

const (
	// Program: the name is the program's, "" for one that has none, and no
	// service is established for it: a container's process, a user's own
	// systemd service, a cron job, or a host whose records do not say.
	Program Kind = iota
	// Service: the name is a service's, as systemctl and rc-service take it,
	// without ".service"; or a systemd socket's, "cockpit.socket", where
	// systemd holds the socket for a service.
	Service
	// Login: the name is the program's, and someone who logged in started it,
	// under no service.
	Login
)

// Holder is what holds a listening socket. Name is the host's word: the
// caller makes it safe to show.
type Holder struct {
	Name string
	Kind Kind
	// NotAtBoot: the service is established not to start at boot, neither
	// by itself nor by a unit that starts it. Of a Service alone; false
	// where it is not established.
	NotAtBoot bool
}

const (
	initPID = 1  // systemd, which holds a socket for a socket unit
	commLen = 15 // the longest a program's name is in /proc and ss
	// noLogin is /proc/<pid>/loginuid's value for a process no login started.
	noLogin = "4294967295"
)

// Read is what holds each of socks, in socks' order: a socket's holders in
// ss's order, each once; none where ss names no program, as for one of the
// kernel's. in is the host's init system; where it is not established, or did
// not boot the host, every holder is a Program.
func Read(ctx context.Context, sys host.System, in detect.Init, socks []reload.Socket) [][]Holder {
	return read(ctx, sys, in, socks, true)
}

// Names is Read without NotAtBoot, which it does not ask for: false for each.
func Names(ctx context.Context, sys host.System, in detect.Init, socks []reload.Socket) [][]Holder {
	return read(ctx, sys, in, socks, false)
}

func read(ctx context.Context, sys host.System, in detect.Init, socks []reload.Socket, boot bool) [][]Holder {
	r := reader{ctx: ctx, sys: sys, boot: boot, procs: map[int]proc{}}
	if in.Running == detect.Yes {
		switch in.Kind {
		case detect.Systemd:
			return r.systemd(socks)
		case detect.OpenRC:
			return r.openRC(socks)
		}
	}
	return r.each(socks, func(_ reload.Socket, _ int, v proc) Holder { return Holder{Name: v.comm} })
}

// each is hold's answer for each process of each socket that is the one ss
// named (reader.proc), repeats left out. Where none is, as where each ended
// since, the socket's holder is the program ss names first.
func (r reader) each(socks []reload.Socket, hold func(reload.Socket, int, proc) Holder) [][]Holder {
	out := make([][]Holder, len(socks))
	for i, s := range socks {
		for _, pid := range s.PIDs {
			v, ok := r.proc(s, pid)
			if !ok {
				continue
			}
			if h := hold(s, pid, v); !slices.Contains(out[i], h) {
				out[i] = append(out[i], h)
			}
		}
		if len(out[i]) == 0 && s.Process != "" {
			out[i] = []Holder{{Name: s.Process}}
		}
	}
	return out
}

type reader struct {
	ctx   context.Context
	sys   host.System
	boot  bool
	procs map[int]proc
}

// proc is what /proc says of a process.
type proc struct {
	read   bool
	comm   string
	cgroup []string // /proc/<pid>/cgroup's lines
	// login: someone who logged in started it, or something they started did
	// (loginuid, which pam_loginuid sets for a login and for a cron job, and
	// only root can change once set). A service's own processes have none.
	login bool
}

// proc reads process pid, once. ok is false where it is not the one s's column
// names: it ended since, or the id is part of another program's name.
func (r reader) proc(s reload.Socket, pid int) (proc, bool) {
	v, seen := r.procs[pid]
	if !seen {
		dir := "/proc/" + strconv.Itoa(pid)
		if comm, err := r.sys.ReadFile(r.ctx, dir+"/comm"); err == nil {
			v.read, v.comm = true, strings.TrimSuffix(string(comm), "\n")
		}
		if cg, err := r.sys.ReadFile(r.ctx, dir+"/cgroup"); err == nil {
			v.cgroup = strings.Split(strings.TrimSpace(string(cg)), "\n")
		}
		if id, err := r.sys.ReadFile(r.ctx, dir+"/loginuid"); err == nil {
			_, bad := strconv.ParseUint(strings.TrimSpace(string(id)), 10, 32)
			v.login = bad == nil && strings.TrimSpace(string(id)) != noLogin
		}
		r.procs[pid] = v
	}
	return v, v.read && strings.Contains(s.Column, `("`+v.comm+`",pid=`+strconv.Itoa(pid)+`,fd=`)
}

// unitName is a systemd service's or socket's name, as systemd allows one:
// one read from the host is checked before it is given to systemctl.
var unitName = regexp.MustCompile(`^[A-Za-z0-9:_.\\@][A-Za-z0-9:_.\\@-]*\.(service|socket)$`)

// systemd is Read on a host systemd booted.
func (r reader) systemd(socks []reload.Socket) [][]Holder {
	var units []string
	add := func(u string) {
		if !slices.Contains(units, u) {
			units = append(units, u)
		}
	}
	var bySystemd []unitSocket
	if slices.ContainsFunc(socks, heldByInit) {
		bySystemd = r.listSockets()
	}
	for _, s := range socks {
		for _, pid := range s.PIDs {
			v, ok := r.proc(s, pid)
			if !ok {
				continue
			}
			if pid == initPID {
				if u, ok := socketOf(bySystemd, s); ok {
					add(u.unit)
				}
			} else if kind, unit := unitOf(v); kind == Service {
				add(unit)
			}
		}
	}
	late := r.notAtBoot(units)
	out := r.each(socks, func(s reload.Socket, pid int, v proc) Holder {
		if pid == initPID {
			if u, ok := socketOf(bySystemd, s); ok {
				return Holder{Name: u.unit, Kind: Service, NotAtBoot: late[u.unit]}
			}
			return Holder{Name: v.comm}
		}
		kind, unit := unitOf(v)
		if kind != Service {
			return Holder{Name: v.comm, Kind: kind}
		}
		return Holder{Name: strings.TrimSuffix(unit, ".service"), Kind: Service, NotAtBoot: late[unit]}
	})
	// A socket unit and the service it starts hold the socket together: the
	// socket unit is what opened it.
	for i, s := range socks {
		if u, ok := socketOf(bySystemd, s); ok && heldByInit(s) {
			out[i] = slices.DeleteFunc(out[i], func(h Holder) bool { return h.Kind == Service && h.Name+".service" == u.starts })
		}
	}
	return out
}

func heldByInit(s reload.Socket) bool { return slices.Contains(s.PIDs, initPID) }

// unitOf is the unit process v runs in, by its cgroup's path: the first part
// below the slices, a service's, or for one started in a login a session's
// scope. Everything else is a Program: a container's scope or payload, whose
// own systemd's units are not the host's; a user's own service manager, whose
// services systemctl does not know; a login's program in a service's cgroup,
// as a cron job in cron's, or in sshd's where no session is made; and a session
// that no login made, as su's in a service.
func unitOf(v proc) (Kind, string) {
	var p string
	for _, l := range v.cgroup { // "0::<path>", or with cgroup v1 "<n>:name=systemd:<path>"
		if f := strings.SplitN(l, ":", 3); len(f) == 3 && (f[1] == "name=systemd" || f[1] == "" && p == "") {
			p = f[2]
		}
	}
	for _, part := range strings.Split(p, "/") {
		part = strings.TrimPrefix(part, "_") // systemd escapes a name that clashes with a cgroup file's
		switch {
		case part == "" || strings.HasSuffix(part, ".slice"):
			continue
		case strings.HasPrefix(part, "session-") && strings.HasSuffix(part, ".scope") && v.login:
			return Login, ""
		case strings.HasPrefix(part, "user@") || v.login || !strings.HasSuffix(part, ".service") || !unitName.MatchString(part):
			return Program, ""
		case (part == "ssh.service" || part == "sshd.service") && !strings.HasPrefix(v.comm, "sshd"):
			return Program, "" // left by a login sshd made without PAM, which nothing records
		}
		return Service, part
	}
	return Program, ""
}

// unitSocket is a socket systemd holds for a unit.
type unitSocket struct {
	reload.Bound
	proto        string
	unit, starts string // "ssh.socket", "ssh.service"
}

// ListSocketsArgv is how the sockets systemd holds are listed.
var ListSocketsArgv = []string{"systemctl", "list-sockets", "--no-legend", "--no-pager", "--full", "--show-types"}

// listSockets are the TCP and UDP sockets systemd holds: each line is the
// address, its type, the socket unit and the service it starts (systemd 249,
// 257 and 259, 2026-12-22). A line that is not one is skipped.
func (r reader) listSockets() []unitSocket {
	res, err := r.sys.Run(r.ctx, ListSocketsArgv[0], ListSocketsArgv[1:]...)
	if err != nil {
		return nil
	}
	protos := map[string]string{"Stream": "tcp", "Datagram": "udp"}
	var out []unitSocket
	for _, l := range strings.Split(string(res.Stdout), "\n") {
		f := strings.Fields(l)
		if len(f) != 4 || protos[f[1]] == "" || !strings.HasSuffix(f[2], ".socket") || !unitName.MatchString(f[2]) {
			continue
		}
		if b, ok := reload.ParseAddress(f[0]); ok {
			out = append(out, unitSocket{b, protos[f[1]], f[2], f[3]})
		}
	}
	return out
}

// socketOf is the unit socket that is s: the same port and protocol, on the
// same address, ss's "*" being systemd's "[::]".
func socketOf(us []unitSocket, s reload.Socket) (unitSocket, bool) {
	i := slices.IndexFunc(us, func(u unitSocket) bool {
		return u.Port == s.Port && u.proto == s.Proto && u.Addr.Unmap() == s.Addr.Unmap()
	})
	if i < 0 {
		return unitSocket{}, false
	}
	return us[i], true
}

// unitState is what systemd says of when a unit starts.
type unitState struct {
	file     string   // UnitFileState: enabled, disabled, static, ...
	wanted   bool     // another unit starts it: wants, requires, binds to or upholds it
	triggers []string // the sockets, timers and paths that start it
}

// ShowArgv is how the units' states are read.
func ShowArgv(units ...string) []string {
	return append([]string{"systemctl", "show", "--property=Id,UnitFileState,TriggeredBy,WantedBy,RequiredBy,BoundBy,UpheldBy", "--"}, units...)
}

func (r reader) states(units []string) map[string]unitState {
	out := map[string]unitState{}
	if len(units) == 0 {
		return out
	}
	argv := ShowArgv(units...)
	res, err := r.sys.Run(r.ctx, argv[0], argv[1:]...)
	if err != nil {
		return out
	}
	for _, block := range strings.Split(string(res.Stdout), "\n\n") {
		var id string
		var s unitState
		for _, l := range strings.Split(block, "\n") {
			switch k, v, _ := strings.Cut(l, "="); k {
			case "Id":
				id = v
			case "UnitFileState":
				s.file = v
			case "TriggeredBy":
				s.triggers = strings.Fields(v)
			case "WantedBy", "RequiredBy", "BoundBy", "UpheldBy":
				s.wanted = s.wanted || v != ""
			}
		}
		if id != "" {
			out[id] = s
		}
	}
	return out
}

// notAtBoot are the units established not to start at boot: not enabled,
// wanted by no other unit, and started by no socket, timer or path that may
// itself start at boot.
func (r reader) notAtBoot(units []string) map[string]bool {
	if !r.boot {
		return nil
	}
	states := r.states(units)
	off := func(s unitState) bool { return detect.UnitState{Enabled: s.file}.IsEnabled() == detect.No && !s.wanted }
	var ask []string
	for _, u := range units {
		if s := states[u]; off(s) {
			for _, t := range s.triggers {
				if _, known := states[t]; !known && !slices.Contains(ask, t) {
					ask = append(ask, t)
				}
			}
		}
	}
	for u, s := range r.states(ask) {
		states[u] = s
	}
	late := map[string]bool{}
	for _, u := range units {
		s := states[u]
		late[u] = off(s) && !slices.ContainsFunc(s.triggers, func(t string) bool { return !off(states[t]) })
	}
	return late
}

// DaemonsDir is where OpenRC records the daemons it started: a directory a
// service, a file a daemon, holding its program (exec=) and pid file
// (pidfile=).
const DaemonsDir = detect.OpenRCRunDir + "/daemons"

// daemon is one of OpenRC's records.
type daemon struct {
	service, comm string
	pid           int // 0 where it names no pid file, or one that is not read
}

// openRC is Read on a host OpenRC booted. A process is a service's where it
// has the name of the program OpenRC's record gives, and is the process of its
// pid file, runs in the service's cgroup, or holds the socket with the one that
// is: a server's workers. The cgroup alone does not say: a program started
// from an SSH login has sshd's (Alpine 3.24, 2026-12-22). Nor does the pid file
// alone: one a daemon left behind may name any later process.
func (r reader) openRC(socks []reload.Socket) [][]Holder {
	daemons := r.daemons()
	manual := sync.OnceValue(r.manual)
	is := func(d daemon, pid int, v proc) bool {
		return d.comm != "" && d.comm == v.comm && (d.pid == pid || slices.Contains(v.cgroup, "0::/openrc."+d.service))
	}
	return r.each(socks, func(s reload.Socket, pid int, v proc) Holder {
		i := slices.IndexFunc(daemons, func(d daemon) bool {
			return is(d, pid, v) || slices.ContainsFunc(s.PIDs, func(other int) bool {
				o, ok := r.proc(s, other)
				return ok && o.comm == v.comm && is(d, other, o)
			})
		})
		if i < 0 {
			return Holder{Name: v.comm}
		}
		return Holder{Name: daemons[i].service, Kind: Service, NotAtBoot: r.boot && slices.Contains(manual(), daemons[i].service)}
	})
}

func (r reader) daemons() []daemon {
	var out []daemon
	services, err := r.sys.ReadDir(r.ctx, DaemonsDir)
	if err != nil {
		return nil
	}
	for _, s := range services {
		files, err := r.sys.ReadDir(r.ctx, path.Join(DaemonsDir, s.Name()))
		if err != nil {
			continue
		}
		for _, f := range files {
			data, err := r.sys.ReadFile(r.ctx, path.Join(DaemonsDir, s.Name(), f.Name()))
			if err != nil {
				continue
			}
			d := daemon{service: s.Name()}
			for _, l := range strings.Split(string(data), "\n") {
				switch k, v, _ := strings.Cut(l, "="); {
				case k == "exec" && v != "":
					d.comm = path.Base(v)
					d.comm = d.comm[:min(len(d.comm), commLen)]
				case k == "pidfile" && path.IsAbs(v):
					if pid, err := r.sys.ReadFile(r.ctx, v); err == nil {
						d.pid, _ = strconv.Atoi(strings.TrimSpace(string(pid)))
					}
				}
			}
			out = append(out, d)
		}
	}
	return out
}

// StatusArgv is how OpenRC lists its services by runlevel.
var StatusArgv = []string{"rc-status", "-a"}

// manual are the services OpenRC lists as started by hand: in no runlevel,
// and needed by no other.
func (r reader) manual() []string {
	res, err := r.sys.Run(r.ctx, StatusArgv[0], StatusArgv[1:]...)
	if err != nil {
		return nil
	}
	var out []string
	in := false
	for _, l := range strings.Split(string(res.Stdout), "\n") {
		if name, ok := strings.CutPrefix(l, "Dynamic Runlevel: "); ok || strings.HasPrefix(l, "Runlevel: ") {
			in = strings.TrimSpace(name) == "manual"
		} else if f := strings.Fields(l); in && len(f) > 0 {
			out = append(out, f[0])
		}
	}
	return out
}
