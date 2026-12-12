package accounts_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/accounts"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

// System Details' call, wtmp in: hardn reads wtmp from its end, and one
// lslogins call with wtmp left out answers the rest (accounts/wtmp.go).

// layout is glibc's struct utmp on one arch, as the tests build it: the
// numbers are bits/utmp.h's, kept apart from the reader's so each checks the
// other.
type layout struct {
	arch            string
	size, sec, usec int
	wide            bool
	loader, musl    string
}

var layouts = []layout{
	{"amd64", 384, 340, 344, false, "/lib64/ld-linux-x86-64.so.2", "/lib/ld-musl-x86_64.so.1"},
	{"arm64", 400, 344, 352, true, "/lib/ld-linux-aarch64.so.1", "/lib/ld-musl-aarch64.so.1"},
}

// rec is one wtmp record's fields that lslogins reads.
type rec struct {
	typ              int16
	line, user, host string
	sec, usec        int64
}

const (
	userProcess = 7
	deadProcess = 8
)

var (
	t1 = time.Date(2026, 10, 20, 11, 42, 5, 0, time.UTC)
	t2 = time.Date(2026, 11, 16, 22, 31, 5, 0, time.UTC)
	t3 = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
)

func login(user, line, from string, at time.Time) rec {
	return rec{typ: userProcess, line: line, user: user, host: from, sec: at.Unix(), usec: 123456}
}

// record is r in l's layout.
func (l layout) record(r rec) []byte {
	b := make([]byte, l.size)
	binary.LittleEndian.PutUint16(b[0:], uint16(r.typ))
	binary.LittleEndian.PutUint32(b[4:], 4242) // ut_pid
	copy(b[8:40], r.line)
	copy(b[44:76], r.user)
	copy(b[76:332], r.host)
	if l.wide {
		binary.LittleEndian.PutUint64(b[l.sec:], uint64(r.sec))
		binary.LittleEndian.PutUint64(b[l.usec:], uint64(r.usec))
	} else {
		binary.LittleEndian.PutUint32(b[l.sec:], uint32(r.sec))
		binary.LittleEndian.PutUint32(b[l.usec:], uint32(r.usec))
	}
	return b
}

// wtmp is rs in l's layout, the first the oldest.
func (l layout) wtmp(rs ...rec) []byte {
	var b []byte
	for _, r := range rs {
		b = append(b, l.record(r)...)
	}
	return b
}

// fill is n logins of names not asked, to put a record far from the end.
func fill(n int) []rec {
	rs := make([]rec, n)
	for i := range rs {
		rs[i] = login("svc", "pts/9", "192.0.2.99", t1)
	}
	return rs
}

// wtmpArgs is the call with wtmp left out, before the names; fullArgs the
// call as it was, lslogins reading wtmp.
var (
	fullArgs = []string{"--time-format=iso", "--noheadings", "--raw", "--output=USER,LAST-LOGIN,LAST-TTY,LAST-HOSTNAME", "-l"}
	wtmpArgs = []string{"--time-format=iso", "--noheadings", "--raw", "--output=USER,LAST-LOGIN,LAST-TTY,LAST-HOSTNAME", "--wtmp-file=/dev/null", "-l"}
)

// detailsOpts are System Details' options: wtmp in, the read and the calls
// bounded.
var detailsOpts = accounts.LastLoginOptions{Run: 5 * time.Second, Guard: time.Second}

// wtmpHost is a glibc host of l's arch holding wtmp (none where nil), its
// lslogins answering lastlog's out to the call with wtmp left out for names,
// and full to the call as it was.
func wtmpHost(t *testing.T, l layout, names, out, full string, wtmp []byte) *hostfake.System {
	t.Helper()
	accounts.SetArch(t, l.arch)
	h := hostfake.New(host.Options{})
	h.AddFile(l.loader, nil, 0o755, 0, 0)
	if wtmp != nil {
		h.AddFile(accounts.WtmpFile, wtmp, 0o664, 0, 43)
	}
	h.Respond(hostfake.Response{Stdout: out}, "lslogins", append(slices.Clone(wtmpArgs), names)...)
	h.Respond(hostfake.Response{Stdout: full}, "lslogins", append(slices.Clone(fullArgs), names)...)
	return h
}

// lslogins are the lslogins calls h ran, each its argv joined.
func lslogins(h *hostfake.System) []string {
	var out []string
	for _, r := range h.Runs() {
		if r[0] == "lslogins" {
			out = append(out, strings.Join(r, " "))
		}
	}
	return out
}

func fastCall(names string) []string {
	return []string{"lslogins " + strings.Join(wtmpArgs, " ") + " " + names}
}

func slowCalls(names string) []string {
	return append(fastCall(names), "lslogins "+strings.Join(fullArgs, " ")+" "+names)
}

// line is what ReadLastLogins says of one name, as lslogins' line.
func line(l accounts.LastLogin) string { return l.User + " " + l.When + " " + l.TTY + " " + l.From }

func lines(ls accounts.LastLogins) string {
	var out []string
	for _, l := range ls.List {
		out = append(out, line(l))
	}
	return strings.Join(out, "\n")
}

// TestWtmpRead: each name takes the newest record in wtmp with its ut_user,
// whatever its type, printed as lslogins prints it; a name not in wtmp takes
// lastlog's answer, from the one call with wtmp left out. Both layouts.
func TestWtmpRead(t *testing.T) {
	long32 := strings.Repeat("u", 32)
	tty32 := strings.Repeat("t", 32)
	for _, l := range layouts {
		for _, tc := range []struct {
			name, names, lastlog string
			wtmp                 []rec
			want                 string
		}{
			{"the newest of several", "alice", "alice   \n",
				[]rec{login("alice", "pts/0", "192.0.2.10", t1), login("bob", "pts/1", "192.0.2.11", t3), login("alice", "pts/2", "192.0.2.12", t2), {typ: deadProcess, line: "pts/2", sec: t3.Unix()}},
				"alice 2026-11-16T22:31:05+00:00 pts/2 192.0.2.12"},
			{"a dead process with the name counts, as any type does", "alice", "alice   \n",
				[]rec{login("alice", "pts/0", "192.0.2.10", t1), {typ: deadProcess, line: "pts/0", user: "alice", sec: t2.Unix()}},
				"alice 2026-11-16T22:31:05+00:00 pts/0 "},
			{"a boot record's name", "reboot", "reboot   \n",
				[]rec{{typ: 2, line: "~", user: "reboot", host: "6.12.0", sec: t2.Unix()}},
				"reboot 2026-11-16T22:31:05+00:00 ~ 6.12.0"},
			{"far from the end", "alice", "alice   \n",
				append([]rec{login("alice", "tty1", "", t1)}, fill(3000)...),
				"alice 2026-10-20T11:42:05+00:00 tty1 "},
			{"not in wtmp: lastlog's answer", "root,alice", "root 2026-09-01T07:00:00+00:00 tty1 \nalice   \n",
				[]rec{login("alice", "pts/0", "192.0.2.10", t1)},
				"root 2026-09-01T07:00:00+00:00 tty1 \nalice 2026-10-20T11:42:05+00:00 pts/0 192.0.2.10"},
			{"wtmp over lastlog", "alice", "alice 2026-12-01T08:00:00+00:00 pts/7 192.0.2.77\n",
				[]rec{login("alice", "pts/0", "192.0.2.10", t1)},
				"alice 2026-10-20T11:42:05+00:00 pts/0 192.0.2.10"},
			{"a name lslogins has no line for stays so", "alice,carol", "alice   \n",
				[]rec{login("carol", "pts/0", "192.0.2.10", t1)},
				"alice   \ncarol   "},
			{"alice is not alice2", "alice,alice2", "alice   \nalice2   \n",
				[]rec{login("alice", "pts/0", "192.0.2.10", t1), login("alice2", "pts/1", "192.0.2.11", t2), login("alic", "pts/2", "192.0.2.12", t3)},
				"alice 2026-10-20T11:42:05+00:00 pts/0 192.0.2.10\nalice2 2026-11-16T22:31:05+00:00 pts/1 192.0.2.11"},
			{"32 bytes, no NUL", long32, long32 + "   \n",
				[]rec{login(long32, tty32, "192.0.2.10", t1)},
				long32 + " 2026-10-20T11:42:05+00:00 " + tty32 + " 192.0.2.10"},
			{"a longer name matches its first 32", long32 + "x", long32 + "x   \n",
				[]rec{login(long32, "pts/0", "192.0.2.10", t1)},
				long32 + "x 2026-10-20T11:42:05+00:00 pts/0 192.0.2.10"},
			{"escaped", "alice", "alice   \n",
				[]rec{login("alice", "pts/0\t", "web 01\\\x1b\x7f\xc3\xa9~", t1)},
				`alice 2026-10-20T11:42:05+00:00 pts/0\x09 web\x2001\x5c\x1b\x7f\xc3\xa9~`},
			{"no tty, no host, time 0", "alice", "alice 2026-12-01T08:00:00+00:00 pts/7 192.0.2.77\n",
				[]rec{{typ: userProcess, user: "alice"}},
				"alice 1970-01-01T00:00:00+00:00  "},
		} {
			t.Run(l.arch+"/"+tc.name, func(t *testing.T) {
				h := wtmpHost(t, l, tc.names, tc.lastlog, "", l.wtmp(tc.wtmp...))
				got := accounts.ReadLastLogins(context.Background(), h, strings.Split(tc.names, ","), detailsOpts)
				if got.State != accounts.LoginsRead || got.Err != nil || lines(got) != tc.want {
					t.Errorf("%v %v\n%s\nwant\n%s", got.State, got.Err, lines(got), tc.want)
				}
				if calls := lslogins(h); !slices.Equal(calls, fastCall(tc.names)) {
					t.Errorf("lslogins ran %q", calls)
				}
			})
		}
	}
}

// TestWtmpState: a wtmp hit is a login, parsed as lslogins' line is.
func TestWtmpState(t *testing.T) {
	l := layouts[0]
	h := wtmpHost(t, l, "alice", "alice   \n", "", l.wtmp(login("alice", "pts/0", "192.0.2.10", t1)))
	got := accounts.ReadLastLogins(context.Background(), h, []string{"alice"}, detailsOpts).Of("alice")
	want := accounts.LastLogin{User: "alice", State: accounts.LoginAt, When: "2026-10-20T11:42:05+00:00", TTY: "pts/0", From: "192.0.2.10", At: t1}
	if got.User != want.User || got.State != want.State || got.When != want.When || got.TTY != want.TTY || got.From != want.From || !got.At.Equal(want.At) {
		t.Errorf("%+v, want %+v", got, want)
	}
}

// tzif is a TZif file of one zone at off seconds east, version 1, with a leap
// second where leap; with second, version 2, its leap second in the second
// block alone.
func tzif(off int32, leap, second bool) []byte {
	var b bytes.Buffer
	block := func(version byte, leaps uint32, wide bool) {
		b.WriteString("TZif")
		b.WriteByte(version)
		b.Write(make([]byte, 15))
		for _, n := range []uint32{0, 0, leaps, 0, 1, 4} {
			_ = binary.Write(&b, binary.BigEndian, n)
		}
		_ = binary.Write(&b, binary.BigEndian, off)
		b.Write([]byte{0, 0})
		b.WriteString("XYZ\x00")
		for range leaps {
			if wide {
				_ = binary.Write(&b, binary.BigEndian, int64(78796800))
			} else {
				_ = binary.Write(&b, binary.BigEndian, int32(78796800))
			}
			_ = binary.Write(&b, binary.BigEndian, int32(1))
		}
	}
	if !second {
		block(0, map[bool]uint32{true: 1}[leap], false)
		return b.Bytes()
	}
	block('2', 0, false)
	block('2', 1, true)
	b.WriteString("\nXYZ-5:30\n")
	return b.Bytes()
}

// TestWtmpZone: the time in the zone lslogins prints it in, /etc/localtime,
// its offset as format_iso_time writes it; one with leap seconds, or one that
// cannot be read, leaves wtmp to lslogins.
func TestWtmpZone(t *testing.T) {
	for _, tc := range []struct {
		name string
		zone []byte
		want string // "" for the call as it was
	}{
		{"east, half an hour", tzif(5*3600+1800, false, false), "alice 2026-10-20T17:12:05+05:30 pts/0 192.0.2.10"},
		{"west", tzif(-3*3600-1800, false, false), "alice 2026-10-20T08:12:05-03:30 pts/0 192.0.2.10"},
		{"west by less than an hour: its sign lost, as lslogins loses it", tzif(-1800, false, false), "alice 2026-10-20T11:12:05+00:30 pts/0 192.0.2.10"},
		{"leap seconds", tzif(0, true, false), ""},
		{"leap seconds in the second block", tzif(0, false, true), ""},
		{"not TZif", []byte("UTC\n"), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := layouts[1]
			h := wtmpHost(t, l, "alice", "alice   \n", "alice 2026-10-20T11:42:05+00:00 pts/0 lslogins\n", l.wtmp(login("alice", "pts/0", "192.0.2.10", t1)))
			h.AddFile("/usr/share/zoneinfo/Test", tc.zone, 0o644, 0, 0)
			h.AddSymlink("/etc/localtime", "../usr/share/zoneinfo/Test")
			got := accounts.ReadLastLogins(context.Background(), h, []string{"alice"}, detailsOpts)
			want, calls := tc.want, fastCall("alice")
			if want == "" {
				want, calls = "alice 2026-10-20T11:42:05+00:00 pts/0 lslogins", slowCalls("alice")
			}
			if lines(got) != want || !slices.Equal(lslogins(h), calls) {
				t.Errorf("%s, ran %q", lines(got), lslogins(h))
			}
		})
	}
}

// refusingRead is a host whose ReadAtNoFollow of wtmp fails with err.
type refusingRead struct {
	*hostfake.System
	err error
}

func (r refusingRead) ReadAtNoFollow(ctx context.Context, p string, read func(io.ReaderAt, fs.FileInfo) error) error {
	if p == accounts.WtmpFile {
		return &fs.PathError{Op: "open", Path: p, Err: r.err}
	}
	return r.System.ReadAtNoFollow(ctx, p, read)
}

// TestWtmpNoTrust: where hardn cannot be sure of wtmp, the call reads it as
// before, and its answer is the one: wtmp not whole records, a record read
// whose type glibc does not name or whose microseconds pass a second, a time
// glibc's readings differ on, wtmp that cannot be read, a link; an arch hardn does not
// ship, no glibc, musl. A wtmp not there holds no record.
func TestWtmpNoTrust(t *testing.T) {
	const full = "alice 2026-10-20T11:42:05+00:00 pts/0 lslogins\n"
	good := login("alice", "pts/0", "192.0.2.10", t1)
	for _, l := range layouts {
		for _, tc := range []struct {
			name string
			wtmp []byte
			set  func(*hostfake.System) host.System
		}{
			{"not whole records", append(l.wtmp(good), 0), nil},
			{"a type past ACCOUNTING", l.wtmp(good, rec{typ: 10, user: "bob"}), nil},
			{"a negative type", l.wtmp(good, rec{typ: -1}), nil},
			{"microseconds past a second", l.wtmp(good, rec{typ: userProcess, user: "bob", usec: 1e6}), nil},
			{"a time past 2^31-1", l.wtmp(rec{typ: userProcess, user: "alice", line: "pts/0", sec: 1 << 31}), nil},
			{"cannot be read", l.wtmp(good), func(h *hostfake.System) host.System { return refusingRead{h, fs.ErrPermission} }},
			{"a link", nil, func(h *hostfake.System) host.System {
				h.AddFile("/var/log/wtmp.real", l.wtmp(good), 0o664, 0, 0)
				h.AddSymlink(accounts.WtmpFile, "wtmp.real")
				return h
			}},
			{"another arch", l.wtmp(good), func(h *hostfake.System) host.System { accounts.SetArch(t, "riscv64"); return h }},
			{"no glibc", l.wtmp(good), func(h *hostfake.System) host.System { _ = h.Remove(context.Background(), l.loader); return h }},
			{"musl", l.wtmp(good), func(h *hostfake.System) host.System { h.AddFile(l.musl, nil, 0o755, 0, 0); return h }},
		} {
			t.Run(l.arch+"/"+tc.name, func(t *testing.T) {
				h := wtmpHost(t, l, "alice", "alice   \n", full, tc.wtmp)
				var sys host.System = h
				if tc.set != nil {
					sys = tc.set(h)
				}
				got := accounts.ReadLastLogins(context.Background(), sys, []string{"alice"}, detailsOpts)
				if got.State != accounts.LoginsRead || lines(got) != strings.TrimSuffix(full, "\n") {
					t.Errorf("%v %v %s", got.State, got.Err, lines(got))
				}
				calls := lslogins(h)
				if len(calls) == 0 || calls[len(calls)-1] != slowCalls("alice")[1] {
					t.Errorf("lslogins ran %q", calls)
				}
			})
		}
		t.Run(l.arch+"/not there", func(t *testing.T) {
			h := wtmpHost(t, l, "alice", "alice 2026-12-01T08:00:00+00:00 pts/7 192.0.2.77\n", full, nil)
			got := accounts.ReadLastLogins(context.Background(), h, []string{"alice"}, detailsOpts)
			if lines(got) != "alice 2026-12-01T08:00:00+00:00 pts/7 192.0.2.77" || !slices.Equal(lslogins(h), fastCall("alice")) {
				t.Errorf("%s, ran %q", lines(got), lslogins(h))
			}
		})
	}
}

// counting is a host that counts the bytes read from wtmp.
type counting struct {
	*hostfake.System
	n int64
}

type countingReader struct {
	r io.ReaderAt
	n *int64
}

func (c countingReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := c.r.ReadAt(p, off)
	*c.n += int64(n)
	return n, err
}

func (c *counting) ReadAtNoFollow(ctx context.Context, p string, read func(io.ReaderAt, fs.FileInfo) error) error {
	return c.System.ReadAtNoFollow(ctx, p, func(r io.ReaderAt, fi fs.FileInfo) error {
		return read(countingReader{r, &c.n}, fi)
	})
}

// TestWtmpStopsEarly: names whose records are near the end are found in the
// last chunk, not the whole file; a name with none reads it all.
func TestWtmpStopsEarly(t *testing.T) {
	for _, l := range layouts {
		data := l.wtmp(append(fill(20000), login("root", "tty1", "", t1), login("alice", "pts/0", "192.0.2.10", t2))...)
		h := &counting{System: wtmpHost(t, l, "root,alice", "root   \nalice   \n", "", data)}
		got := accounts.ReadLastLogins(context.Background(), h, []string{"root", "alice"}, detailsOpts)
		if lines(got) != "root 2026-10-20T11:42:05+00:00 tty1 \nalice 2026-11-16T22:31:05+00:00 pts/0 192.0.2.10" {
			t.Errorf("%s: %s", l.arch, lines(got))
		}
		if h.n > 1<<20 || h.n*4 > int64(len(data)) {
			t.Errorf("%s: read %d bytes of %d", l.arch, h.n, len(data))
		}
		h = &counting{System: wtmpHost(t, l, "bob", "bob   \n", "", data)}
		accounts.ReadLastLogins(context.Background(), h, []string{"bob"}, detailsOpts)
		if h.n != int64(len(data)) {
			t.Errorf("%s: no record, read %d bytes of %d", l.arch, h.n, len(data))
		}
	}
}

// slowRead is a host whose read of wtmp waits for its ctx to be done.
type slowRead struct{ *hostfake.System }

func (s slowRead) ReadAtNoFollow(ctx context.Context, p string, read func(io.ReaderAt, fs.FileInfo) error) error {
	<-ctx.Done()
	return s.System.ReadAtNoFollow(ctx, p, read)
}

// TestWtmpStates: no lslogins is LoginsNoTool where wtmp has the name; a
// failed call or a line that does not parse is LoginsUnread; the read and the
// call share Run, and past it the section is unread with the deadline; the
// blank guard reads wtmp too.
func TestWtmpStates(t *testing.T) {
	ctx := context.Background()
	l := layouts[0]
	data := l.wtmp(login("alice", "pts/0", "192.0.2.10", t1))
	for _, tc := range []struct {
		name  string
		res   hostfake.Response
		state accounts.LoginsState
		is    error
	}{
		{"no lslogins", hostfake.Response{Err: host.ErrNotFound}, accounts.LoginsNoTool, host.ErrNotFound},
		{"exit 1", hostfake.Response{ExitCode: 1}, accounts.LoginsUnread, nil},
		{"a line that does not parse", hostfake.Response{Stdout: "alice Nov16 pts/0 192.0.2.10\n"}, accounts.LoginsUnread, detect.ErrUnrecognised},
	} {
		accounts.SetArch(t, l.arch)
		h := hostfake.New(host.Options{})
		h.AddFile(l.loader, nil, 0o755, 0, 0)
		h.AddFile(accounts.WtmpFile, data, 0o664, 0, 0)
		h.Respond(tc.res, "lslogins", append(slices.Clone(wtmpArgs), "alice")...)
		got := accounts.ReadLastLogins(ctx, h, []string{"alice"}, detailsOpts)
		if got.State != tc.state || got.List != nil || got.Err == nil || (tc.is != nil && !errors.Is(got.Err, tc.is)) {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}

	o := detailsOpts
	o.Run = 50 * time.Millisecond
	start := time.Now()
	got := accounts.ReadLastLogins(ctx, slowRead{wtmpHost(t, l, "alice", "alice   \n", "", data)}, []string{"alice"}, o)
	if got.State != accounts.LoginsUnread || !errors.Is(got.Err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Errorf("past Run: %+v after %v", got, time.Since(start))
	}

	for _, tc := range []struct {
		name   string
		refuse bool
		want   accounts.LoginState
	}{{"wtmp holds records", false, accounts.LoginNone}, {"wtmp refuses the guard", true, accounts.LoginUnknown}} {
		h := wtmpHost(t, l, "root,alice", "root   \nalice   \n", "", data)
		var sys host.System = h
		if tc.refuse {
			sys = refusing{System: h, refuse: []string{accounts.WtmpFile}}
		}
		got := accounts.ReadLastLogins(ctx, sys, []string{"root", "alice"}, detailsOpts)
		if got.Of("root").State != tc.want || got.Of("alice").State != accounts.LoginAt {
			t.Errorf("guard, %s: %+v", tc.name, got)
		}
	}
}
