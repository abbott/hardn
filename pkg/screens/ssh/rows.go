package ssh

import (
	"context"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/abbott/hardn/pkg/engine"
	sshctl "github.com/abbott/hardn/pkg/engine/controls/ssh"
	"github.com/abbott/hardn/pkg/engine/controls/sshchange"
	"github.com/abbott/hardn/pkg/engine/header"
	"github.com/abbott/hardn/pkg/engine/logview"
	"github.com/abbott/hardn/pkg/engine/risk"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/sshd"
	"github.com/abbott/hardn/pkg/output"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/screen"
)

// The rows' words, the control's reading mapped to what pkg/ui draws:
// decided (gallery-ssh.md §6).
const (
	cantRead     = "Can't read"
	locked       = "Locked"
	lockedNote   = "root's account, no PAM"
	disallowed   = "Disallowed"
	allowed      = "Allowed"
	commandsOnly = "Commands only"
	keyOnly      = "Key only"
	off          = "Off"
	on           = "On"
	onKbd        = "On, keyboard-interactive"
	anyone       = screen.SSHUsersAnyone
	letsMore     = "Lets more in"
	notKnown     = "Not known"
	byKey        = ", by key"
	byPassword   = ", by password"

	noteDefault = "sshd's default"
	noteBy      = "by "
	noteMethods = "by AuthenticationMethods"
	noteSocket  = "ssh.socket"
	// Root SSH Login's note where the allowed users leave root out
	// (design-allowed-users.md, R5).
	noteRootOut = "not in Allowed Users"
	// Allowed Users' notes where more than one file, or a Match block,
	// sets a list.
	noteFiles      = "by %d files"
	noteMatch      = "Match block in "
	noteMatchToo   = ", and a Match block"
	wordGroup      = "group "
	wordsBut       = " but "
	wordsNot       = "; not "
	wordsListSplit = "; "
)

// statusRows are the one SSH row, the main menu's: the three checks',
// through the main menu's own mapping and its assessment, which draws SSH
// Login, SSH Auth and SSH Port as one row (output.StatusViewOf; the
// maintainer, 2026-11-15), as the gallery drew them (an Unknown row's
// "Counted as not configured"), with no engine and no header probe: the
// zero header gives these rows no factor of its own. The screen has the
// row the main menu has, so that it reads the same in both; its section's
// Root SSH Login and Password Login rows say each part. The CVE's
// established factor is no line under the row, as on the main menu
// (output.AlertOf): the screen's alert says it (the maintainer,
// 2026-11-09).
func statusRows(ctx context.Context, sys host.System, f detect.Facts) (component.StatusList, checked) {
	var reports []engine.Report
	for _, c := range []engine.Control{sshctl.Login{}, sshctl.Auth{}, sshctl.Port{}} {
		r := engine.Report{Control: c.ID(), Title: c.Title()}
		r.Status, r.Err = c.Check(ctx, sys, f) // each applies everywhere
		if r.Err != nil {
			r.Status.State = engine.Unknown
		}
		reports = append(reports, r)
	}
	_, level := output.AlertOf(risk.Assess(reports, header.Header{}))
	view := output.StatusViewOf(reports, level).Status
	view.Rows = slices.DeleteFunc(view.Rows, func(row component.StatusRow) bool { return row.Label != output.SSHRow })
	return view, checked{login: reports[0].Status, port: reports[2].Status}
}

// checked are SSH Login's and SSH Port's statuses as the status row's
// checks gave them, a check that failed Unknown: the section's Root SSH
// Login and SSH Port rows are marked by them, so that the row that makes
// the status row Partial or Not Configured shows it.
type checked struct{ login, port engine.Status }

// mainView is h as the screen draws it.
func mainView(h reading) screen.SSH {
	v := screen.SSH{Status: h.status, Rows: sectionRows(h), Ports: portWords(h), OldFiles: len(h.Found.Artifacts) > 0, NotRead: h.notRead(), Keys: h.keys,
		Users: cantRead, Listen: cantRead}
	if !v.NotRead {
		v.Listen = screen.SSHListenNow(listenValue(h.ListenNow()))
		v.Users = screen.SSHUsersNow(usersValue(h.Effective), len(h.Effective.AllowUsers.Values) > 0)
	}
	switch {
	case h.PVE:
		v.Root = screen.SSHPVERoot
	case !v.NotRead && h.RootValue() == "no":
		v.Root = screen.SSHAllowRootKeyOnly
	}
	v.PasswordsOff = !v.NotRead && !h.PasswordsOn()
	v.Unfixed = h.Fix.Fixed == detect.No
	return v
}

// portWords are the ports sshd listens on, "22" or "22 and 2020"; "" where
// they are not read.
func portWords(h reading) string { return strings.Join(ports(h), " and ") }

// ports are the ports sshd listens on, in order.
func ports(h reading) []string {
	var ps []string
	for _, p := range h.Effective.Listeners.Ports() {
		ps = append(ps, strconv.Itoa(int(p)))
	}
	return ps
}

// byNote is the file that decides keyword k as a row's note: "" for
// hardn's own, sshd's default where no file sets it.
func byNote(h reading, k string) string {
	switch f := h.DecidedBy(k); f {
	case path.Base(sshd.HardnDropIn):
		return ""
	case "":
		return noteDefault
	default:
		return noteBy + f
	}
}

// passwordMethods are the password methods sshd offers: password where
// PasswordAuthentication is yes, keyboard-interactive where it is yes and
// sshd uses PAM.
func passwordMethods(h reading) map[string]bool {
	e := h.Effective
	return map[string]bool{"password": e.PasswordAuthentication.Value == "yes",
		"keyboard-interactive": e.KbdInteractiveAuthentication.Value == "yes" && e.UsePAM.Value == "yes"}
}

// sectionRows are the SSH Configuration section: what sshd runs with, from
// sshd -T and the files, never hardn.yml; Can't read for its three values
// where sshd -T is not read.
func sectionRows(h reading) []component.KeyValue {
	if h.notRead() {
		return []component.KeyValue{{Key: screen.SSHRootKey, Value: cantRead, State: component.ValueUnknown},
			{Key: screen.SSHPasswordKey, Value: cantRead, State: component.ValueUnknown},
			{Key: screen.SSHPortKey, Value: cantRead, State: component.ValueUnknown}}
	}
	rows := []component.KeyValue{rootRow(h), passwordRow(h), portRow(h), listenRow(h), usersRow(h), limitRow(h)}
	ms := slices.Concat(h.MatchMore("permitrootlogin", h.RootValue()), h.MatchMore("passwordauthentication", h.Effective.PasswordAuthentication.Value))
	if h.Effective.UsePAM.Value == "yes" {
		ms = append(ms, h.MatchMore("kbdinteractiveauthentication", h.Effective.KbdInteractiveAuthentication.Value)...)
	}
	if len(ms) > 0 {
		rows = append(rows, component.KeyValue{Key: screen.SSHMatchKey, Value: letsMore, State: component.ValueWarn, Note: path.Base(ms[0].File)})
	}
	if len(h.Found.Artifacts) > 0 {
		rows = append(rows, component.KeyValue{Key: screen.SSHOldKey, Value: oldNames(h), State: component.ValueWarn})
	}
	return append(rows, youRow(h))
}

// usersValue is who sshd lets in, each list that is set said
// (design-allowed-users.md, R7), from sshd -T's four lists: "Anyone";
// "george, alice"; "Group ssh-users"; "george; group ssh-users"; "Anyone but
// bob" for DenyUsers alone; "Anyone but group nossh" for DenyGroups alone;
// with an allow list and a deny list, "george; not bob".
func usersValue(e sshd.Effective) string {
	safe := func(vs []string) string {
		out := make([]string, len(vs))
		for i, v := range vs {
			out[i] = logview.Safe(v)
		}
		return strings.Join(out, ", ")
	}
	var allow, deny []string
	if us := e.AllowUsers.Values; len(us) > 0 {
		allow = append(allow, safe(us))
	}
	if gs := e.AllowGroups.Values; len(gs) > 0 {
		allow = append(allow, wordGroup+safe(gs))
	}
	if us := e.DenyUsers.Values; len(us) > 0 {
		deny = append(deny, safe(us))
	}
	if gs := e.DenyGroups.Values; len(gs) > 0 {
		deny = append(deny, wordGroup+safe(gs))
	}
	var v string
	switch {
	case len(allow) == 0 && len(deny) == 0:
		return anyone
	case len(allow) == 0:
		return anyone + wordsBut + strings.Join(deny, ", ")
	case len(deny) == 0:
		v = strings.Join(allow, wordsListSplit)
	default:
		v = strings.Join(allow, wordsListSplit) + wordsNot + strings.Join(deny, ", ")
	}
	r, n := utf8.DecodeRuneInString(v)
	if len(e.AllowUsers.Values) == 0 { // "Group ssh-users": a name keeps its case
		return string(unicode.ToUpper(r)) + v[n:]
	}
	return v
}

// usersRow is Allowed Users: usersValue, with the file that sets the
// lists where it is not hardn's own, how many where several do, and a
// Match block that sets one, which sshd -T's global lists do not show,
// marked.
func usersRow(h reading) component.KeyValue {
	row := component.KeyValue{Key: screen.SSHUsersKey, Value: usersValue(h.Effective)}
	var files []string
	match := ""
	for _, l := range h.Access().Elsewhere {
		f := logview.Safe(path.Base(l.File))
		switch {
		case l.Match != nil && match == "":
			match = f
		case l.Match == nil && !slices.Contains(files, f) && f != path.Base(sshd.HardnDropIn):
			files = append(files, f)
		}
	}
	switch len(files) {
	case 0:
	case 1:
		row.Note = noteBy + files[0]
	default:
		row.Note = fmt.Sprintf(noteFiles, len(files))
	}
	switch {
	case match != "" && row.Note == "":
		row.Note, row.State = noteMatch+match, component.ValueWarn
	case match != "":
		row.Note, row.State = row.Note+noteMatchToo, component.ValueWarn
	}
	return row
}

// rootOut reports whether the allowed users leave root out: a list is
// set, and no entry names root from the session's address.
func rootOut(h reading) bool {
	us := h.Effective.AllowUsers.Values
	if len(us) == 0 {
		return false
	}
	addr := "0.0.0.0"
	if c := strings.Fields(h.Session.Conn); len(c) == 4 {
		addr = c[0]
	}
	ok, _, _ := sshd.Listed(us, "root", addr)
	return !ok
}

// limitRow is Brute-Force Limit: sshd's PerSourcePenalties as sshd -T
// prints it, with the file that decides it; Not available on an sshd that
// has none (before OpenSSH 9.8); Can't read where sshd -T's line does not
// establish it. Off with no line read saying so names no file.
func limitRow(h reading) component.KeyValue {
	note := func(file string) string {
		switch file {
		case "", path.Base(sshd.HardnDropIn):
			return ""
		}
		return noteBy + logview.Safe(file)
	}
	switch by := h.PenaltiesBy(); h.Effective.Penalties {
	case sshd.PenaltiesOn:
		if by == "" {
			return screen.SSHLimitRow(screen.SSHLimitOn, noteDefault)
		}
		return screen.SSHLimitRow(screen.SSHLimitOn, note(by))
	case sshd.PenaltiesOff:
		return screen.SSHLimitRow(screen.SSHLimitOff, note(by))
	case sshd.PenaltiesNone:
		return screen.SSHLimitRow(screen.SSHLimitUnavailable, "")
	}
	return component.KeyValue{Key: screen.SSHLimitKey, Value: cantRead, State: component.ValueUnknown}
}

// rootRow is Root SSH Login: Locked where no account logs in as root, else
// PermitRootLogin's value; marked (ValueWarn) where SSH Login's check is
// Partial for root's own login (sshctl.RootPartial), a Match block's being
// the Match row's, and an Unknown check marking nothing. Where root's
// login is not off and the allowed users leave root out, its note says so
// in the file's place (noteRootOut).
func rootRow(h reading) component.KeyValue {
	row := component.KeyValue{Key: screen.SSHRootKey, Value: keyOnly, Note: byNote(h, "permitrootlogin")}
	switch v := h.RootValue(); {
	case v != "no" && h.RootLocked:
		row.Value, row.Note = locked, lockedNote
	case v == "no":
		row.Value = disallowed
	case v == "yes":
		row.Value, row.State = allowed, component.ValueBad
	case v == "forced-commands-only":
		row.Value = commandsOnly
	}
	if row.State == component.ValuePlain && sshctl.RootPartial(h.checked.login) {
		row.State = component.ValueWarn
	}
	if row.Value != disallowed && row.Value != locked && rootOut(h) {
		row.Note = noteRootOut
	}
	return row
}

// passwordRow is Password Login, read through AuthenticationMethods: Off,
// by it where sshd offers a password method no list is met by alone; On, or
// On, keyboard-interactive where that is the only way.
func passwordRow(h reading) component.KeyValue {
	pm := passwordMethods(h)
	switch {
	case !h.PasswordsOn() && sshd.MethodsMet(nil, pm): // offered, but no list is met by them alone
		// "in <file>" does not fit the row at 80 columns: the file is the
		// Old Settings row's, or 00-hardn.conf.
		return component.KeyValue{Key: screen.SSHPasswordKey, Value: off, Note: noteMethods}
	case !h.PasswordsOn():
		return component.KeyValue{Key: screen.SSHPasswordKey, Value: off, Note: byNote(h, "passwordauthentication")}
	case sshd.MethodsMet(h.Methods(), map[string]bool{"password": pm["password"]}) || !pm["keyboard-interactive"]:
		return component.KeyValue{Key: screen.SSHPasswordKey, Value: on, State: component.ValueWarn, Note: byNote(h, "passwordauthentication")}
	}
	return component.KeyValue{Key: screen.SSHPasswordKey, Value: onKbd, State: component.ValueWarn, Note: byNote(h, "kbdinteractiveauthentication")}
}

// portRow is SSH Port: the ports sshd listens on, ssh.socket's noted;
// marked (ValueWarn) where SSH Port's check is Not Configured or Partial
// (22 still listened on, off Proxmox VE), an Unknown check marking nothing.
func portRow(h reading) component.KeyValue {
	row := component.KeyValue{Key: screen.SSHPortKey, Value: strings.Join(ports(h), ", ")}
	if row.Value == "" {
		row.Value, row.State = cantRead, component.ValueUnknown
	}
	if st := h.checked.port.State; row.State == component.ValuePlain && (st == engine.NotConfigured || st == engine.Partial) {
		row.State = component.ValueWarn
	}
	if h.Facts.SSH.Mode == detect.SSHSocket {
		row.Note = noteSocket
	}
	return row
}

// listenRow is Listen Address: the addresses sshd listens on now, All for
// 0.0.0.0 and :: (_internal/docs/engineering/engine/design-ssh-listen-address.md §3).
func listenRow(h reading) component.KeyValue {
	row := component.KeyValue{Key: screen.SSHListenKey, Value: listenValue(h.ListenNow())}
	if row.Value == cantRead {
		row.State = component.ValueUnknown
	}
	return row
}

// listenValue is addrs as the Listen Address row says them: All for
// 0.0.0.0 and ::, else each, "192.0.2.10, 2001:db8::10"; Can't read for
// none.
func listenValue(addrs []netip.Addr) string {
	switch {
	case len(addrs) == 0:
		return cantRead
	case sshchange.ListenAll(addrs):
		return screen.SSHListenAll
	}
	names := make([]string, len(addrs))
	for i, a := range addrs {
		names[i] = a.String()
	}
	return strings.Join(names, ", ")
}

// youRow is Logged in as: the session's line in sshd's log, Not known
// where there is none (a console, or no line).
func youRow(h reading) component.KeyValue {
	switch {
	case h.Login.User == "":
		return component.KeyValue{Key: screen.SSHYouKey, Value: notKnown, State: component.ValueUnknown}
	case h.ByKey():
		return component.KeyValue{Key: screen.SSHYouKey, Value: h.Login.User + byKey}
	}
	return component.KeyValue{Key: screen.SSHYouKey, Value: h.Login.User + byPassword, State: component.ValueWarn}
}

// oldNames are hardn's old files' names.
func oldNames(h reading) string {
	var names []string
	for _, a := range h.Found.Artifacts {
		names = append(names, path.Base(a.Path))
	}
	return strings.Join(names, ", ")
}
