package accounts

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"runtime"
	"slices"
	"time"

	"github.com/abbott/hardn/pkg/host"
)

// hardn's own read of wtmp, for System Details' Last Login: lslogins reads all
// of wtmp a record at a time through glibc's getutxent, about 1 s for 35 MB and
// 4.6 s for 174 MB (measured on hosts, 2026-12-11), where hardn reads it from
// the end and stops once each name has its record. The answer is the line
// lslogins would print, byte for byte; where anything does not fit, lslogins
// reads wtmp as before.
//
// What lslogins takes from wtmp (login-utils/lslogins.c, v2.40 and v2.41 alike):
// get_last_wtmp walks the records from the last to the first and takes the
// first whose ut_user equals the name by strncmp over the field's 32 bytes,
// whatever its ut_type. LAST-LOGIN is ut_tv.tv_sec, zero included, through
// strtime_iso(ISO_TIMESTAMP_T) (lib/timeutils.c); LAST-TTY and LAST-HOSTNAME
// are ut_line and ut_host to their first NUL, at most the field (mem2strcpy).
// A name with no such record takes lastlog2, then lastlog, as with no wtmp.
// parse_utmpx reads each record at its size from the file's start, and a
// partial one at the end is EOF (glibc login/utmp_file.c, read_last_entry). A
// wtmp that is not there is no record in v2.41; v2.40's parse_utmpx exits on
// it, and hardn reads it as v2.41 does.

// localtimeFile is the zone glibc's localtime uses with no TZ, which is how
// lslogins runs (host.Real's commandEnv): it follows a link, and is UTC where
// the file is not there.
const localtimeFile = "/etc/localtime"

// wtmpChunk is about how much of wtmp is read at a time: whole records.
const wtmpChunk = 1 << 20

// struct utmp's fields that lslogins reads, the same on every layout below:
// ut_type a short at 0, ut_line [32] at 8, ut_user [32] at 44, ut_host [256]
// at 76 (glibc bits/utmp.h).
const (
	utType, utLine, utUser, utHost = 0, 8, 44, 76
	lineSize, userSize, hostSize   = 32, 32, 256
	// utTypeMax is ACCOUNTING, the last ut_type glibc names.
	utTypeMax = 9
)

// utmpLayout is glibc's struct utmp on one arch, little-endian
// (glibc 2.39 and 2.41, bits/utmp.h; sizes in utmp-size.h).
type utmpLayout struct {
	size      int64 // the record
	sec, usec int   // ut_tv.tv_sec and tv_usec
	wide      bool  // ut_tv a struct timeval, 8 bytes each; else 4
	// loader is glibc's dynamic loader there, and musl musl's: lslogins
	// built on musl does not read wtmp in this layout.
	loader, musl string
}

// utmpLayouts are the arches hardn ships. amd64: __WORDSIZE_TIME64_COMPAT32 is
// 1 (sysdeps/x86/bits/wordsize.h), so ut_session and ut_tv's two fields are 32
// bits: 384 bytes (sysdeps/x86/utmp-size.h). tv_sec is __uint32_t since glibc
// 2.40, int32_t before, so only below 2^31 do both read it alike. arm64: 0
// (sysdeps/aarch64/bits/wordsize.h), so a long ut_session and a struct
// timeval: 400 bytes (sysdeps/generic/utmp-size.h).
var utmpLayouts = map[string]utmpLayout{
	"amd64": {size: 384, sec: 340, usec: 344, loader: "/lib64/ld-linux-x86-64.so.2", musl: "/lib/ld-musl-x86_64.so.1"},
	"arm64": {size: 400, sec: 344, usec: 352, wide: true, loader: "/lib/ld-linux-aarch64.so.1", musl: "/lib/ld-musl-aarch64.so.1"},
}

// goarch is the arch whose layout wtmp is read in; the tests set it.
var goarch = runtime.GOARCH

// wtmpLayout is the layout of this host's wtmp, ok false where hardn cannot be
// sure of it: an arch it does not ship, or a host without glibc's loader or
// with musl's.
func wtmpLayout(ctx context.Context, sys host.System) (utmpLayout, bool) {
	l, ok := utmpLayouts[goarch]
	if !ok {
		return l, false
	}
	if fi, err := sys.Stat(ctx, l.loader); err != nil || !fi.Mode().IsRegular() {
		return l, false
	}
	if _, err := sys.Lstat(ctx, l.musl); !errors.Is(err, fs.ErrNotExist) {
		return l, false
	}
	return l, true
}

// fits reports whether rec reads as a record glibc wrote: ut_type in its range,
// tv_usec under a second. Anything else says the layout is not this one.
func (l utmpLayout) fits(rec []byte) bool {
	t := int16(binary.LittleEndian.Uint16(rec[utType:]))
	var usec int64
	if l.wide {
		usec = int64(binary.LittleEndian.Uint64(rec[l.usec:]))
	} else {
		usec = int64(int32(binary.LittleEndian.Uint32(rec[l.usec:])))
	}
	return t >= 0 && t <= utTypeMax && usec >= 0 && usec < 1e6
}

// seconds is rec's tv_sec, ok false past what both glibc's readings agree on
// (from 0 to 2^31-1).
func (l utmpLayout) seconds(rec []byte) (int64, bool) {
	var s int64
	if l.wide {
		s = int64(binary.LittleEndian.Uint64(rec[l.sec:]))
	} else {
		s = int64(binary.LittleEndian.Uint32(rec[l.sec:]))
	}
	return s, s >= 0 && s <= math.MaxInt32
}

// wtmpLogins is lslogins' answer from wtmp for each of names that has a record
// there, by name, read from p's end. ok is false where lslogins must read wtmp
// itself: p is there and cannot be read, is not whole records, holds one that
// does not fit, or the zone cannot be read as glibc reads it. A p that is not
// there holds no record, as for lslogins. err is ctx's alone.
func wtmpLogins(ctx context.Context, sys host.System, p string, l utmpLayout, names []string) (map[string]LastLogin, bool, error) {
	recs, ok, err := scanWtmp(ctx, sys, p, l, names)
	if err != nil || !ok || len(recs) == 0 {
		return nil, ok, err
	}
	loc, ok := loginZone(ctx, sys)
	if !ok {
		return nil, false, nil
	}
	out := map[string]LastLogin{}
	for name, rec := range recs {
		sec, ok := l.seconds(rec)
		if !ok {
			return nil, false, nil
		}
		line := name + " " + isoTime(time.Unix(sec, 0).In(loc)) + " " +
			rawField(rec[utLine:utLine+lineSize]) + " " + rawField(rec[utHost:utHost+hostSize])
		ll, err := parseLastLogin(line)
		if err != nil {
			return nil, false, nil
		}
		out[name] = ll
	}
	return out, true, nil
}

// scanWtmp is the newest record in p for each of names, read back from p's
// end in whole records a chunk at a time, from one open file at the size it
// had when opened, until each name has one or the start is reached.
func scanWtmp(ctx context.Context, sys host.System, p string, l utmpLayout, names []string) (map[string][]byte, bool, error) {
	var left []string // the names with no record yet
	for _, n := range names {
		if !slices.Contains(left, n) {
			left = append(left, n)
		}
	}
	recs := map[string][]byte{}
	ok := true
	err := sys.ReadAtNoFollow(ctx, p, func(r io.ReaderAt, fi fs.FileInfo) error {
		size := fi.Size()
		if size%l.size != 0 {
			ok = false
			return nil
		}
		chunk := max(1, wtmpChunk/l.size) * l.size
		buf := make([]byte, min(chunk, size))
		for end := size; end > 0; {
			if err := ctx.Err(); err != nil {
				return err
			}
			off := max(0, end-chunk)
			b := buf[:end-off]
			if n, _ := r.ReadAt(b, off); n < len(b) {
				ok = false // it shrank, or the read failed
				return nil
			}
			for i := int64(len(b)) - l.size; i >= 0; i -= l.size {
				rec := b[i : i+l.size]
				if !l.fits(rec) {
					ok = false
					return nil
				}
				left = slices.DeleteFunc(left, func(n string) bool {
					if userIs(rec[utUser:utUser+userSize], n) {
						recs[n] = bytes.Clone(rec)
						return true
					}
					return false
				})
				if len(left) == 0 {
					return nil
				}
			}
			end = off
		}
		return nil
	})
	switch {
	case ctx.Err() != nil:
		return nil, false, fmt.Errorf("accounts: %s: %w", p, ctx.Err())
	case errors.Is(err, fs.ErrNotExist):
		return nil, true, nil
	case err != nil, !ok:
		return nil, false, nil
	}
	return recs, true, nil
}

// userIs is lslogins' match, strncmp(name, ut_user, 32): equal up to a NUL in
// both or to the field's end, so alice is not alice2, and a name of 32 bytes
// or more matches its first 32.
func userIs(field []byte, name string) bool {
	for i := range field {
		var c byte
		if i < len(name) {
			c = name[i]
		}
		if c != field[i] {
			return false
		}
		if c == 0 {
			return true
		}
	}
	return true
}

// rawField is a fixed-width field as lslogins' raw form prints it: to its first
// NUL (mem2strcpy), then libsmartcols' fputs_nonblank in the C locale hardn
// runs lslogins in (include/carefulputc.h): a blank, a backslash, a control
// and what does not print as \xHH.
func rawField(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	var s []byte
	for _, c := range b {
		if c <= ' ' || c == '\\' || c >= 0x7f {
			s = fmt.Appendf(s, `\x%02x`, c)
		} else {
			s = append(s, c)
		}
	}
	return string(s)
}

// isoTime is t as lslogins' --time-format=iso prints it, format_iso_time in
// lib/timeutils.c: the offset's minutes truncated, its hours from those, so an
// offset between -1 h and 0 prints with "+", as there.
func isoTime(t time.Time) string {
	_, off := t.Zone()
	tmin := off / 60
	zmin := tmin % 60
	if zmin < 0 {
		zmin = -zmin
	}
	return fmt.Sprintf("%4d-%02d-%02dT%02d:%02d:%02d%+03d:%02d",
		t.Year(), int(t.Month()), t.Day(), t.Hour(), t.Minute(), t.Second(), tmin/60, zmin)
}

// loginZone is the zone lslogins prints a time in, as glibc's localtime
// reads it with no TZ: /etc/localtime, UTC where it is not there. ok is false
// where hardn may not read it as glibc does: it cannot be read, does not
// parse, or counts leap seconds, which glibc applies and Go does not.
func loginZone(ctx context.Context, sys host.System) (*time.Location, bool) {
	data, err := sys.ReadFile(ctx, localtimeFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return time.UTC, true
	case err != nil, leapSeconds(data):
		return nil, false
	}
	loc, err := time.LoadLocationFromTZData("localtime", data)
	return loc, err == nil
}

// leapSeconds reports whether the TZif data counts leap seconds (tzh_leapcnt,
// RFC 8536 §3.1), in its first block or, for version 2 on, its second. Data
// too short to say is no, and LoadLocationFromTZData refuses it.
func leapSeconds(data []byte) bool {
	const header = 44
	count := func(h []byte, at int) int { return int(binary.BigEndian.Uint32(h[at:])) }
	if len(data) < header || string(data[:4]) != "TZif" {
		return false
	}
	if count(data, 28) != 0 {
		return true
	}
	if data[4] < '2' {
		return false
	}
	// The first block's data, which holds no leap second, then the second header.
	next := header + count(data, 32)*5 + count(data, 36)*6 + count(data, 40) + count(data, 24) + count(data, 20)
	return len(data) >= next+header && count(data[next:], 28) != 0
}
