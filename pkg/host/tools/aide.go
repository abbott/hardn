package tools

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/alpine"
	"github.com/abbott/hardn/pkg/host/detect"
)

// AIDE's configuration and the database it falls back to, by family
// (Debian 13, Ubuntu 22.04 and 26.04, Rocky 9, AlmaLinux 10; 2026-12-14).
// Alpine has neither: AIDE is not in its stable repositories, and edge's
// package ships the program alone.
const (
	aptConfig   = "/etc/aide/aide.conf"
	dnfConfig   = "/etc/aide.conf"
	aptDatabase = "/var/lib/aide/aide.db"
	dnfDatabase = "/var/lib/aide/aide.db.gz"
)

// database is whether AIDE's database is there: the file the family's
// configuration names, or the family's default where it names none, is a
// regular file (Yes), is not there (No), or cannot be told (Unknown). A
// configuration that names a database hardn cannot resolve to a file is
// Unknown, not the default: the default would be a guess.
func database(ctx context.Context, sys host.System, fam family) (string, detect.Tri, error) {
	var conf, p string
	switch fam {
	case aptFamily:
		conf, p = aptConfig, aptDatabase
	case dnfFamily:
		conf, p = dnfConfig, dnfDatabase
	default:
		return "", detect.Unknown, fmt.Errorf("tools: AIDE's database: no configuration known on this distribution: %w", detect.ErrNoSignal)
	}
	data, ok, err := host.ReadFileIfThere(ctx, sys, conf)
	if err != nil {
		return "", detect.Unknown, fmt.Errorf("tools: AIDE's database: %w", err)
	}
	if ok {
		named, found, err := databaseIn(data)
		if err != nil {
			return "", detect.Unknown, fmt.Errorf("tools: AIDE's database: %s: %w", conf, err)
		}
		if found {
			p = named
		}
	}
	fi, err := sys.Stat(ctx, p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return p, detect.No, nil
	case err != nil:
		return p, detect.Unknown, fmt.Errorf("tools: AIDE's database: %w", err)
	case !fi.Mode().IsRegular():
		return p, detect.Unknown, fmt.Errorf("tools: AIDE's database: %s is not a regular file: %w", p, detect.ErrUnrecognised)
	}
	return p, detect.Yes, nil
}

// databaseIn is the database a configuration names: its first database_in
// line, else its first database line (the name before AIDE 0.17, removed
// in 0.19), spaces allowed around "=", with @@{VAR} expanded from the
// @@define lines above it, as AIDE reads them. Only a file: URL to an
// absolute path is resolved. Included files are not read. found is false
// where no line names one. A line that does name one but cannot be
// resolved (another URL, an undefined @@{VAR}, a line inside an @@if
// block) is an error.
func databaseIn(conf []byte) (p string, found bool, err error) {
	defines := map[string]string{}
	conditional := false
	var old string
	var oldErr error
	oldFound := false
	for _, raw := range strings.Split(string(conf), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' {
			continue
		}
		if strings.HasPrefix(line, "@@") {
			f := strings.Fields(line)
			switch f[0] {
			case "@@define":
				if len(f) < 2 {
					break
				}
				// A value that cannot be expanded leaves the name undefined,
				// so that a line using it is not resolved.
				if v, err := expand(strings.Join(f[2:], " "), defines); err == nil {
					defines[f[1]] = v
				} else {
					delete(defines, f[1])
				}
			case "@@undef":
				if len(f) >= 2 {
					delete(defines, f[1])
				}
			case "@@if", "@@ifdef", "@@ifndef", "@@ifhost", "@@ifnhost", "@@else", "@@endif":
				conditional = true
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "database_in":
			p, err := resolve(strings.TrimSpace(value), defines, conditional)
			return p, true, err
		case "database":
			if !oldFound {
				old, oldErr = resolve(strings.TrimSpace(value), defines, conditional)
				oldFound = true
			}
		}
	}
	return old, oldFound, oldErr
}

// resolve is a database URL's file, @@{VAR} expanded.
func resolve(url string, defines map[string]string, conditional bool) (string, error) {
	if conditional {
		return "", fmt.Errorf("%q after an @@if: %w", url, detect.ErrUnrecognised)
	}
	v, err := expand(url, defines)
	if err != nil {
		return "", err
	}
	p, ok := strings.CutPrefix(v, "file:")
	if !ok || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return "", fmt.Errorf("database %q: not a file: URL to a path: %w", v, detect.ErrUnrecognised)
	}
	return path.Clean(p), nil
}

// expand replaces each @@{VAR} in s with its @@define value.
func expand(s string, defines map[string]string) (string, error) {
	var b strings.Builder
	for {
		i := strings.Index(s, "@@{")
		if i < 0 {
			b.WriteString(s)
			return b.String(), nil
		}
		j := strings.IndexByte(s[i+3:], '}')
		if j < 0 {
			return "", fmt.Errorf("%q: @@{ not closed: %w", s, detect.ErrUnrecognised)
		}
		name := s[i+3 : i+3+j]
		v, ok := defines[name]
		if !ok {
			return "", fmt.Errorf("@@{%s} not defined: %w", name, detect.ErrUnrecognised)
		}
		b.WriteString(s[:i])
		b.WriteString(v)
		s = s[i+3+j+1:]
	}
}

// What schedules AIDE's check.
const (
	// debianTimer is Debian's and Ubuntu's own timer (Debian 12 on, Ubuntu
	// 24.04 on).
	debianTimer = "dailyaidecheck.timer"
	// systemdMark is in Debian's own daily cron job, which exits at once
	// where systemd runs the host, the timer being the schedule there.
	// Ubuntu 22.04's /etc/cron.daily/aide has no such line: it is the
	// schedule.
	systemdMark = detect.SystemdRunDir
	// defaultAide holds CRON_DAILY_RUN, which Debian's own check reads:
	// set to anything but yes, the check does nothing.
	defaultAide = "/etc/default/aide"
	crontab     = "/etc/crontab"
	cronDir     = "/etc/cron.d"
)

var (
	// timers are the timers that run AIDE's check: Debian's own, the RHEL
	// family's (aide-check.timer, disabled as installed) and the one CIS
	// benchmarks have an admin write.
	timers = []string{debianTimer, "aide-check.timer", "aidecheck.timer"}
	// cronDaily are Debian's own daily jobs: /etc/cron.daily/aide until
	// 0.18.6, renamed dailyaidecheck since.
	cronDaily = []string{"/etc/cron.daily/aide", "/etc/cron.daily/dailyaidecheck"}
	// rootCrontabs are root's crontab, as cron keeps it in each family:
	// Debian's cron, cronie, and busybox crond on Alpine.
	rootCrontabs = []string{"/var/spool/cron/crontabs/root", "/var/spool/cron/root", alpine.RootCrontab}
	// aideWord is aide named as a word: /usr/sbin/aide, aide.wrapper,
	// /usr/share/aide/bin/dailyaidecheck; not _aide, the Debian user.
	aideWord = regexp.MustCompile(`\baide\b`)
	// envLine is a crontab's variable setting, which runs nothing.
	envLine = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*[ \t]*=`)
)

// schedule reads, source by source, whether something runs AIDE's check;
// unknown is the first source that could not be read.
type schedule struct {
	ctx     context.Context
	sys     host.System
	fam     family
	systemd detect.Tri // whether systemd runs the host
	unknown error

	// Whether Debian's own schedule is turned off in defaultAide, read
	// once.
	offRead bool
	off     bool
	offErr  error
}

// scheduled is whether something runs AIDE's check: Yes where one source
// says so; No where every source was read and none does; Unknown, with the
// first source not read, otherwise. The sources, in order, each read only
// where none before said Yes:
//
//   - timers: one of timers is enabled (systemd hosts alone);
//   - Debian's daily cron job: one of cronDaily is a regular file with an
//     execute bit, and does not leave the work to the timer (systemdMark)
//     where systemd runs the host;
//   - a line whose command names aide in /etc/crontab, a file in
//     /etc/cron.d whose name cron reads, root's crontab (read as root
//     alone: another user's read leaves the answer Unknown, never No), or,
//     on Alpine, a script in /etc/periodic.
//
// On the Debian family, Debian's own (its timer and its daily jobs) does
// not count where defaultAide sets CRON_DAILY_RUN to anything but yes.
func scheduled(ctx context.Context, sys host.System, fam family, in detect.Init, asRoot bool) (detect.Tri, error) {
	s := &schedule{ctx: ctx, sys: sys, fam: fam, systemd: systemdRuns(in)}
	if s.timer() || s.daily() || s.lines(asRoot) {
		return detect.Yes, nil
	}
	if s.unknown != nil {
		return detect.Unknown, fmt.Errorf("tools: whether AIDE is scheduled: %w", s.unknown)
	}
	return detect.No, nil
}

// systemdRuns is whether systemd booted the host: DetectInit's systemd,
// Yes; its OpenRC, found only where /run/systemd/system is not there, No;
// an init not established, Unknown.
func systemdRuns(in detect.Init) detect.Tri {
	switch {
	case in.Kind == detect.Systemd && in.Running == detect.Yes:
		return detect.Yes
	case in.Kind == detect.OpenRC:
		return detect.No
	}
	return detect.Unknown
}

// note keeps the first source not read.
func (s *schedule) note(err error) {
	if s.unknown == nil {
		s.unknown = err
	}
}

// own is whether a Yes from Debian's own schedule stands: off the Debian
// family always; on it, unless defaultAide turns the check off, or cannot
// be read.
func (s *schedule) own() bool {
	if s.fam != aptFamily {
		return true
	}
	if !s.offRead {
		s.offRead = true
		data, ok, err := host.ReadFileIfThere(s.ctx, s.sys, defaultAide)
		s.offErr = err
		if ok {
			v, set, err := cronDailyRun(data)
			s.offErr = err
			// Debian's check takes an empty value as yes
			// (CRON_DAILY_RUN="${CRON_DAILY_RUN:-yes}" after it sources
			// the file), and does nothing on anything else but yes.
			s.off = set && v != "" && v != "yes"
		}
	}
	if s.offErr != nil {
		s.note(s.offErr)
		return false
	}
	return !s.off
}

// cronDailyRun is the value defaultAide leaves CRON_DAILY_RUN at, as the
// shell that sources it does: the last line that sets it (CRON_DAILY_RUN=
// or export CRON_DAILY_RUN=), its value one shell word with its quotes
// taken off, and nothing after it but a ";" or a comment. set is false
// where no line sets it. A last setting whose value the shell would expand,
// or which is not followed, is an error: what the shell makes of it is not
// known.
func cronDailyRun(data []byte) (value string, set bool, err error) {
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if rest, ok := strings.CutPrefix(line, "export"); ok && rest != "" && (rest[0] == ' ' || rest[0] == '\t') {
			line = strings.TrimSpace(rest)
		}
		v, ok := strings.CutPrefix(line, "CRON_DAILY_RUN=")
		if !ok {
			continue
		}
		value, err = shellWord(v)
		set = err == nil
		if err != nil {
			err = fmt.Errorf("%s: CRON_DAILY_RUN=%s: %w", defaultAide, v, err)
		}
	}
	return value, set, err
}

// shellWord is the word an assignment's value s makes in sh, quotes taken
// off, where s is one word that expands nothing, followed by nothing or by
// a ";" or a comment. Anything else is ErrUnrecognised.
func shellWord(s string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case ' ', '\t', ';':
			rest := strings.TrimLeft(s[i:], " \t")
			if c == ';' {
				rest = strings.TrimLeft(rest[1:], " \t")
			}
			if rest != "" && rest[0] != '#' {
				return "", fmt.Errorf("more after the value: %w", detect.ErrUnrecognised)
			}
			return b.String(), nil
		case '\'', '"':
			j := strings.IndexByte(s[i+1:], c)
			if j < 0 {
				return "", fmt.Errorf("a quote not closed: %w", detect.ErrUnrecognised)
			}
			quoted := s[i+1 : i+1+j]
			if c == '"' && strings.ContainsAny(quoted, "$`\\") {
				return "", fmt.Errorf("an expansion: %w", detect.ErrUnrecognised)
			}
			b.WriteString(quoted)
			i += j + 1
		case '$', '`', '\\', '&', '|', '<', '>', '(', ')':
			return "", fmt.Errorf("an expansion or an operator: %w", detect.ErrUnrecognised)
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), nil
}

// timer is whether one of timers is enabled. systemctl's "not-found" and
// "disabled" are No; a state that does not say (static, indirect,
// enabled-runtime) is a source not read.
func (s *schedule) timer() bool {
	switch s.systemd {
	case detect.No:
		return false
	case detect.Unknown:
		s.note(fmt.Errorf("the timers: whether systemd runs the host: %w", detect.ErrNoSignal))
		return false
	}
	for _, unit := range timers {
		state, err := detect.SystemctlIsEnabled(s.ctx, s.sys, unit)
		switch {
		case err != nil:
			s.note(err)
		case state == "enabled":
			if unit != debianTimer || s.own() {
				return true
			}
		case (detect.UnitState{Enabled: state}).IsEnabled() != detect.No:
			s.note(fmt.Errorf("systemctl is-enabled %s: %s: %w", unit, state, detect.ErrUnrecognised))
		}
	}
	return false
}

// daily is whether Debian's own daily cron job runs the check.
func (s *schedule) daily() bool {
	for _, p := range cronDaily {
		if !s.executable(p) {
			continue
		}
		if s.systemd != detect.No {
			data, ok, err := host.ReadFileIfThere(s.ctx, s.sys, p)
			switch {
			case err != nil:
				s.note(err)
				continue
			case !ok:
				continue
			case bytes.Contains(data, []byte(systemdMark)) && s.systemd == detect.Yes:
				continue
			case bytes.Contains(data, []byte(systemdMark)):
				s.note(fmt.Errorf("%s: whether systemd runs the host: %w", p, detect.ErrNoSignal))
				continue
			}
		}
		if s.own() {
			return true
		}
	}
	return false
}

// executable is whether p is a regular file with an execute bit, a link
// followed, as run-parts runs it. Not there is false; a stat that fails
// otherwise is a source not read.
func (s *schedule) executable(p string) bool {
	fi, err := s.sys.Stat(s.ctx, p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false
	case err != nil:
		s.note(err)
		return false
	}
	return fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
}

// lines is whether a crontab, or on Alpine a periodic script, names aide.
func (s *schedule) lines(asRoot bool) bool {
	if s.names(crontab, systemTab) {
		return true
	}
	switch entries, err := s.sys.ReadDir(s.ctx, cronDir); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		s.note(err)
	default:
		for _, e := range entries {
			if !e.IsDir() && s.cronReads(e.Name()) && s.names(path.Join(cronDir, e.Name()), systemTab) {
				return true
			}
		}
	}
	if !asRoot {
		s.note(fmt.Errorf("root's crontab: not read as another user: %w", fs.ErrPermission))
	} else {
		for _, p := range rootCrontabs {
			if s.names(p, userTab) {
				return true
			}
		}
	}
	if s.fam != apkFamily {
		return false
	}
	for _, d := range alpine.PeriodicDirs {
		dir := path.Join(alpine.PeriodicDir, d)
		entries, err := s.sys.ReadDir(s.ctx, dir)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			s.note(err)
			continue
		}
		for _, e := range entries {
			if p := path.Join(dir, e.Name()); !e.IsDir() && s.executable(p) && s.names(p, script) {
				return true
			}
		}
	}
	return false
}

// cronReads is whether cron reads a file in cronDir by its name, so that a
// package's or an editor's leftover (aide.dpkg-old, aide.rpmsave, aide~)
// is not taken for a schedule. Debian's cron, the Debian family's, reads
// names of letters, digits, "_" and "-" alone, as run-parts does (cron(8);
// its -l, off by default, would also take LSB names). cronie, the RHEL
// family's and taken elsewhere, skips names starting with "." or "#",
// ending with "~", and rpm's leftovers (not_a_crontab in its database.c).
func (s *schedule) cronReads(name string) bool {
	if s.fam == aptFamily {
		return runPartsName.MatchString(name)
	}
	switch {
	case name == "", name[0] == '.', name[0] == '#', strings.HasSuffix(name, "~"):
		return false
	}
	for _, suffix := range []string{".rpmsave", ".rpmorig", ".rpmnew"} {
		if strings.HasSuffix(name, suffix) {
			return false
		}
	}
	return true
}

// runPartsName is a name Debian's cron reads in cronDir.
var runPartsName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// tab is how a file's lines are read for the word aide.
type tab uint8

const (
	// script: a periodic script, each line as a whole.
	script tab = iota
	// userTab: root's crontab, the command after the schedule.
	userTab
	// systemTab: /etc/crontab and cronDir, the command after the schedule
	// and the user it runs as.
	systemTab
)

// names is whether p has a line naming aide: not empty, not a comment,
// and in a crontab not a variable setting, with aide in its command. Not
// there is false; a read that fails otherwise is a source not read.
func (s *schedule) names(p string, kind tab) bool {
	data, ok, err := host.ReadFileIfThere(s.ctx, s.sys, p)
	if err != nil {
		s.note(err)
		return false
	}
	if !ok {
		return false
	}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || (kind != script && envLine.MatchString(line)) {
			continue
		}
		if kind != script {
			line = command(line, kind == systemTab)
		}
		if aideWord.MatchString(line) {
			return true
		}
	}
	return false
}

// command is a crontab line's command: what follows its schedule (five
// fields, or one @ keyword such as @daily) and, in a system crontab, the
// user. A line too short to hold one has none.
func command(line string, user bool) string {
	n := 5
	if strings.HasPrefix(line, "@") {
		n = 1
	}
	if user {
		n++
	}
	rest := line
	for range n {
		rest = strings.TrimLeft(rest, " \t")
		i := strings.IndexAny(rest, " \t")
		if i < 0 {
			return ""
		}
		rest = rest[i:]
	}
	return strings.TrimSpace(rest)
}
