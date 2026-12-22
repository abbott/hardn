// Package details is the System Details report's reader (refactor plan slice
// 1, next/s1-readers): P-17's seven sections of the host, read through
// host.System and returned as data, with nothing rendered. Read takes detect's
// facts, so the platform is not detected again, and gives:
//
//   - OS and Kernel: the distribution and the uptime, read as the header probe
//     reads them (pkg/engine/header), and /proc/sys/kernel/osrelease;
//   - Host and IPs: the hostname, likewise, and every global address in both
//     families, `ip -o addr show scope global`;
//   - Listening Ports, after P-17's sections were set (ports.go): every
//     listening socket, `ss -Htlnp` then `ss -Hulnp`;
//   - Users: uid 1000 and up, but nobody and nfsnobody, each with what lets
//     them administer, as the users check reads it (users.Elevation);
//   - CPU and Load: /proc/cpuinfo and /proc/loadavg;
//   - Disk: /proc/self/mounts' line for /, then `df -kP /`, or on ZFS the
//     dataset mounted there and its pool (`zpool list`, `zfs get`);
//   - Memory: /proc/meminfo's MemTotal and MemAvailable;
//   - Last Login: root and each listed user, in one `lslogins` call, wtmp
//     read by hardn where it can be, with its blank guarded (logins.go);
//   - Tools, after Last Login: whether fail2ban, AIDE and auditd are
//     installed and doing their work, as pkg/host/tools reads them: the
//     package manager, the service manager, and as root alone
//     `fail2ban-client status`, AIDE's database and `auditctl -l`.
//
// Each section keeps what it read when another fails, and a fact keeps its
// section's others: what could not be read is in the section's Unread, by
// source and why, and a zero fact is not established. Nothing is guessed. It
// returns facts and states, not rows or words: unit (c)'s screen and
// pkg/output's document map them. It reads files and runs read-only commands
// alone, each bounded (bounds), and writes nothing.
// _internal/docs/engineering/engine/readers-system-details.md has each source and the real form of
// each line.
package details

import (
	"context"
	"time"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/timesync"
	"github.com/abbott/hardn/pkg/host/tools"
)

// Report is what Read read of the host, in P-17's order.
type Report struct {
	OS   OSKernel
	Host HostIPs
	// Ports are the listening sockets, drawn after Host and IPs.
	Ports  Ports
	Users  Users
	CPU    CPU
	Disk   Disk
	Memory Memory
	Logins Logins
	// Time is the host's time service and clock, as the NTP Settings screen
	// reads them (gallery-timesync.md, decision 10 (a)): drawn with OS and
	// Kernel, its servers left to that screen.
	Time timesync.Reading
	// Tools are fail2ban, AIDE and auditd, drawn last. Each fact not
	// established keeps its reason in the tool's own Err fields, as Time's
	// do: the section has no Unread.
	Tools tools.Reading
}

// Unread says what of a section could not be read: its source, a file or a
// command (SourceIP and the others), and why. Its Err is the host's, so
// errors.Is finds fs.ErrPermission, host.ErrNotFound and
// context.DeadlineExceeded, the last where a command hit its bound.
type Unread struct {
	Source string
	Err    error
}

// The commands, as a section's Unread names them.
const (
	SourceIP       = "ip addr"
	SourceDF       = "df"
	SourceZpool    = "zpool list"
	SourceZFS      = "zfs get"
	SourceLslogins = "lslogins"
)

// bounds are how long Read waits for a command, whatever the command does.
// lslogins' is its own: as root it takes the password lock for each account,
// up to 15 s where another tool holds it (lslogins.c v2.41:831, lckpwdf; read
// from glibc, not run), and it reads the whole of wtmp, about 0.9 s on the VMs'
// 34 to 36 MB (vm-runs/s1/08-lslogins.log). 20 s is one such wait and a wtmp
// about five times theirs; it bounds hardn's own read of wtmp and the calls
// together (readLogins). Past grace, a command that has not ended is left
// behind (host.RunBounded).
type bounds struct {
	command, lslogins, grace time.Duration
}

var defaultBounds = bounds{command: 5 * time.Second, lslogins: 20 * time.Second, grace: time.Second}

// Read reads the host. f is detect's facts for it. A done ctx leaves every fact
// not yet read with ctx's error. It writes nothing, and adds no line of its own
// to a run log: each command is the host's to log, so a draw takes a host with
// no run log, as `hardn status` does (cmd/hardn/status.go:29).
func Read(ctx context.Context, sys host.System, f detect.Facts) Report {
	return read(ctx, sys, f, defaultBounds)
}

func read(ctx context.Context, sys host.System, f detect.Facts, b bounds) Report {
	sys = boundedSystem{System: sys, bounds: b}
	users := readUsers(ctx, sys, f)
	return Report{
		OS:     readOS(ctx, sys, f),
		Host:   readHost(ctx, sys),
		Ports:  ReadPorts(ctx, sys, f.Init, users.Root),
		Users:  users,
		CPU:    readCPU(ctx, sys),
		Disk:   readDisk(ctx, sys),
		Memory: readMemory(ctx, sys),
		Logins: readLogins(ctx, sys, users.List, b),
		Time:   timesync.Read(ctx, sys, f),
		Tools:  tools.Read(ctx, sys, f, users.Root),
	}
}

// Bounded is sys with every command under Read's bounds, for what a draw runs
// before Read: hardn system-details' detect.Detect (unit (d)). Read bounds its
// own, so it takes sys itself.
func Bounded(sys host.System) host.System { return boundedSystem{System: sys, bounds: defaultBounds} }

// boundedSystem is sys with every command Read runs bounded, those of the
// packages it reads through too (the elevation tools' checks).
type boundedSystem struct {
	host.System
	bounds bounds
}

// Run runs the command under its bound (host.RunBounded).
func (s boundedSystem) Run(ctx context.Context, name string, args ...string) (host.Result, error) {
	limit := s.bounds.command
	if name == "lslogins" {
		limit = s.bounds.lslogins
	}
	return host.RunBounded(ctx, s.System, limit, s.bounds.grace, name, args...)
}
