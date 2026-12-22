package sshchange

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/ssh"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/reload"
	"github.com/abbott/hardn/pkg/host/sshd"
	"github.com/abbott/hardn/pkg/host/sshd/migrate"
)

// sshd's listen address, set from the menu and hardn.yml
// (_internal/docs/engineering/engine/design-ssh-listen-address.md, adopted 2026-11-30: "Adopt
// all, build"): hardn's bare ListenAddress lines in 00-hardn.conf, set by
// Listen, whose plan is steps.PlanSSH's, of lockout risk, then the save of
// hardn.yml's sshListenAddress. It is the one change that may drop a
// listener before it is confirmed (_internal/docs/engineering/safety/reload.md §2.5), so
// everything that refuses does so here, before anything is written, and
// steps.PlanSSH holds the same guards again.

// ListenID is Listen's ID, and its changes' prefix.
const ListenID = "ssh.listen"

// The words of the refusals (design §3's mocks, and §4, decision 1 (a)),
// each split into a Why and a Fix as refuse splits them.
const (
	wordsListenSession    = "You are logged in through %s, which is not in the list."
	wordsListenSessUnread = "hardn can't tell which address you are logged in through. Run hardn from a console."
	wordsListenNotOnHost  = "%s is not an address of this host."
	wordsListenNotOnHosts = "%s are not addresses of this host."
	wordsListenAddrs      = "hardn can't read this host's addresses (ip -o addr show). The listen address can't change until it can."
	wordsListenElsewhere  = "%s:%d sets ListenAddress too: remove that line first."
	wordsListenMatch      = "%s:%d sets ListenAddress in a Match block: remove that line first."
	wordsListenInclude    = "%s has %q, a file hardn doesn't read. The listen address can't change until that line is gone."
	wordsListenUnfound    = "sshd -T shows ListenAddress %s, which hardn can't find in sshd's files. The listen address can't change until it can."
	wordsListenOwnPort    = "%s:%d sets ListenAddress with a port of its own, so replacing it would change the ports sshd listens on: remove that line first."
	wordsListenInet       = "%s is an IPv6 address, and sshd is set to IPv4 alone (AddressFamily inet)."
	wordsListenInet6      = "%s is an IPv4 address, and sshd is set to IPv6 alone (AddressFamily inet6)."
	wordsListenPVE        = "The listen address is not changed on Proxmox VE: the cluster's nodes reach each other over SSH."
	wordsListenUnknown    = "hardn can't tell which addresses sshd listens on. The listen address can't change until it can."
)

// Errors of the refusals, testable with errors.Is, each the Err of a
// *steps.Refusal in the words above. The session's own address, an
// address not on the host and Proxmox VE are the planner's own sentinels
// (steps.ErrListenSession, steps.ErrListenNotOnHost,
// steps.ErrListenProxmox), which PlanSSH returns too.
var (
	// ErrListenSessionUnread: the session is remote, and the address it
	// came in through is not read. It wraps steps.ErrListenSession.
	ErrListenSessionUnread = errors.New("the address this session came in through is not read, so the listen address is not changed")
	// ErrListenAddrsUnread: the host's addresses are not read. It wraps
	// steps.ErrListenNotOnHost.
	ErrListenAddrsUnread = errors.New("the host's addresses are not read, so the listen address is not changed")
	// ErrListenElsewhere: ListenAddress is set in sshd_config, another
	// drop-in or a Match block: sshd adds those lines to hardn's.
	ErrListenElsewhere = errors.New("ListenAddress is set outside hardn's own lines")
	// ErrListenOwnPort: a ListenAddress line of 00-hardn.conf has a port
	// of its own, and replacing it would change the ports sshd listens on.
	ErrListenOwnPort = errors.New("a ListenAddress line of 00-hardn.conf sets the port sshd listens on")
	// ErrListenFamily: an address asked is of a family AddressFamily
	// leaves out.
	ErrListenFamily = errors.New("the address is of a family sshd's AddressFamily leaves out")
	// ErrListenUnknown: the addresses sshd listens on now are not
	// established. It wraps reload.ErrListenersUnknown.
	ErrListenUnknown = errors.New("the addresses sshd listens on are not established, so the listen address is not changed")
)

// The refusals' codes, the registry's for the errors they wrap.
const (
	codeListenSession    = "SSH_LISTEN_SESSION_ADDRESS"
	codeListenSessUnread = "SSH_LISTEN_SESSION_UNREAD"
	codeListenNotOnHost  = "SSH_LISTEN_NOT_ON_HOST"
	codeListenAddrs      = "SSH_LISTEN_ADDRESSES_UNREAD"
	codeListenElsewhere  = "SSH_LISTEN_SET_ELSEWHERE"
	codeListenOwnPort    = "SSH_LISTEN_OWN_PORT"
	codeListenFamily     = "SSH_LISTEN_ADDRESS_FAMILY"
	codeListenPVE        = "SSH_PVE_LISTEN_KEPT"
	codeListenUnknown    = "SSH_LISTENERS_UNKNOWN"
)

// Listen makes sshd listen on To: hardn's ListenAddress lines in
// 00-hardn.conf, one bare address each, in place of the ones it has. Its
// check is SSH Port's (the listeners); its ID is ListenID. Its zero value
// plans nothing (engine.ErrNotMigrated).
type Listen struct {
	ssh.Port
	// To are the addresses asked: hardn.yml's sshListenAddress
	// (config.ListenAsked), or the SSH screen's. 0.0.0.0 and :: together
	// are every address, sshd's own default.
	To []netip.Addr
	// OnlyNarrows is Run All's (design §4, "Run All only narrows"): the
	// list is written only where sshd listens on an address outside it
	// (ListenChange.Drops) and on every address of it already (no
	// ListenChange.Adds), so that the write only takes addresses away.
	// Where it would add one, and on Proxmox VE, nothing is planned and
	// nothing refused: the row says "Left as it is". Unset, the SSH screen's: the
	// list is written wherever sshd's addresses are not the list, which
	// can widen too, back to all.
	OnlyNarrows bool
	// Save, when set, is the configuration whose sshListenAddress Plan
	// sets to To and saves to its file after the change's check
	// (steps.PlanSave), as Users' Save: the copy of hardn.yml the engine
	// plans with. Nil saves nothing: Run All's.
	Save *config.Config
}

// ID is ListenID.
func (Listen) ID() string { return ListenID }

// Title is the row's and the screen's name.
func (Listen) Title() string { return "Listen Address" }

// ListenChange is what a change of sshd's listen address would do, read
// from a Reading, with nothing planned.
type ListenChange struct {
	// To are the addresses asked, in order.
	To []netip.Addr
	// Now are the addresses sshd listens on now, each once, as sshd -T
	// lists them (ListenNow).
	Now []netip.Addr
	// Drops are the addresses of Now outside To, which sshd would stop
	// listening on: neither in To, nor an address of a family To has
	// whole (0.0.0.0, ::).
	Drops []netip.Addr
	// Adds are the addresses of To sshd does not listen on now, by the
	// same rule.
	Adds []netip.Addr
	// Left: Listen.OnlyNarrows, and nothing is changed though Now is not
	// To: the list has an address sshd does not listen on (Adds), which
	// Run All never adds, alone or beside one it would drop, or the host
	// is Proxmox VE. The row says "Left as it is: " and ListenWords(Now).
	Left bool
}

// Same reports whether the change leaves sshd's addresses as they are:
// they are To already, or Left.
func (u ListenChange) Same() bool {
	return u.Left || sameAddrs(u.Now, u.To)
}

// sameAddrs reports whether a and b hold the same addresses, in any order.
func sameAddrs(a, b []netip.Addr) bool {
	key := func(as []netip.Addr) []string {
		out := make([]string, len(as))
		for i, x := range as {
			out[i] = x.Unmap().String()
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(key(a), key(b))
}

// ListenWords is a list of listen addresses as a row says it:
// "192.0.2.10 alone", "192.0.2.10, 2001:db8::10", and "all addresses" for
// 0.0.0.0 and :: (steps.ListenWords). A row's words are "Listen on " and
// these, as the change's title is.
func ListenWords(addrs []netip.Addr) string { return steps.ListenWords(addrs) }

// ListenAll reports whether addrs are 0.0.0.0 and ::, every address
// (steps.ListenAll): the SSH screen's "All".
func ListenAll(addrs []netip.Addr) bool { return steps.ListenAll(addrs) }

// ListenNow are the addresses sshd listens on now, each once, in sshd
// -T's order: the addresses of its listenaddress lines. Nil where sshd -T
// is not read. They are established only where ListenRefusal is nil.
func (r Reading) ListenNow() []netip.Addr {
	var out []netip.Addr
	for _, l := range r.Effective.Listeners.SSHD {
		if a := l.Addr.Unmap(); !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// listenLines are the ListenAddress lines of sshd's files, in the order
// sshd reads them: own, 00-hardn.conf's outside a Match block, which a
// change replaces; elsewhere, every other, which sshd adds to them.
func (r Reading) listenLines() (own, elsewhere []sshd.Line) {
	for _, l := range sshd.ReadOrder(r.Found.Main, r.Found.DropIns) {
		switch {
		case l.Keyword != "listenaddress":
		case l.File == sshd.HardnDropIn && l.Match == nil:
			own = append(own, l)
		default:
			elsewhere = append(elsewhere, l)
		}
	}
	return own, elsewhere
}

// ListenRefusal is why no change of sshd's listen address can be planned
// here, whatever is asked, nil when one can: the common refusals (sshd
// not read, hardn's old files, an Include not first); the addresses sshd
// listens on not established; Proxmox VE, where it is never changed
// (decision 4 (a)); an Include line besides the stock one, whose files
// hardn does not read; a ListenAddress line in sshd_config, another
// drop-in or a Match block, named by file and line: sshd adds it to
// hardn's, and hardn changes its own file alone; and an address sshd -T
// shows that no line read gives. The SSH screen asks it before its field.
func (r Reading) ListenRefusal() error {
	if err := r.listenKnown(); err != nil {
		return err
	}
	if r.PVE {
		return refuse(codeListenPVE, steps.ErrListenProxmox, nil, wordsListenPVE)
	}
	return r.listenFiles()
}

// listenKnown is the first part of ListenRefusal: the common refusals,
// and the addresses sshd listens on not established.
func (r Reading) listenKnown() error {
	if err := r.common(false); err != nil {
		return err
	}
	if l := r.Effective.Listeners; !l.Known || len(l.SSHD) == 0 {
		return refuseWhole(codeListenUnknown, fmt.Errorf("%w: %w", ErrListenUnknown, reload.ErrListenersUnknown), wordsListenUnknown)
	}
	return nil
}

// listenFiles is the files' part of ListenRefusal: another Include, a
// ListenAddress line that is not hardn's own, and an address sshd -T shows
// with no line read to give it.
func (r Reading) listenFiles() error {
	if inc := sshd.OtherIncludes(r.Found.Main, r.Found.DropIns); len(inc) > 0 {
		return refuse(codeNotRead, ErrNotRead, nil, fmt.Sprintf(wordsListenInclude, path.Base(inc[0].File), inc[0].Text))
	}
	own, elsewhere := r.listenLines()
	if len(elsewhere) > 0 {
		l, words := elsewhere[0], wordsListenElsewhere
		if l.Match != nil {
			words = wordsListenMatch
		}
		return refuse(codeListenElsewhere, ErrListenElsewhere, nil, fmt.Sprintf(words, l.File, l.Line))
	}
	if len(own) == 0 {
		// No line anywhere: sshd listens on every address of the families
		// it has. A named address then comes from a file not read.
		for _, a := range r.ListenNow() {
			if !a.IsUnspecified() {
				return refuse(codeNotRead, ErrNotRead, nil, fmt.Sprintf(wordsListenUnfound, a))
			}
		}
	}
	return nil
}

// ownPort refuses where a ListenAddress line of 00-hardn.conf has a port
// of its own (a migrated v0.3.x "ListenAddress 0.0.0.0:2020") and the
// ports sshd listens on are not its Port lines': a bare line in its place
// would move sshd to those, a port change (design §7).
func (r Reading) ownPort() error {
	own, _ := r.listenLines()
	i := slices.IndexFunc(own, func(l sshd.Line) bool {
		if len(l.Args) != 1 {
			return true // a routing domain: not a line hardn writes
		}
		_, err := netip.ParseAddr(l.Args[0])
		return err != nil
	})
	if i < 0 {
		return nil
	}
	var now []string
	for _, p := range r.Effective.Listeners.Ports() {
		now = append(now, strconv.Itoa(int(p)))
	}
	if r.Effective.Port.Known && sameNames(now, r.Effective.Port.Values) {
		return nil
	}
	return refuse(codeListenOwnPort, ErrListenOwnPort, nil, fmt.Sprintf(wordsListenOwnPort, own[i].File, own[i].Line))
}

// family refuses an address of to that sshd's AddressFamily leaves out:
// an IPv6 address under inet, an IPv4 one under inet6. sshd's files give
// the first AddressFamily read, hardn's file or another, and hardn does
// not set it (design §6).
func (r Reading) family(to []netip.Addr) error {
	af := "any"
	if v := r.Effective.Keywords["addressfamily"]; len(v) > 0 {
		af = strings.ToLower(v[0])
	}
	for _, a := range to {
		switch {
		case af == "inet" && a.Is6():
			return refuse(codeListenFamily, ErrListenFamily, nil, fmt.Sprintf(wordsListenInet, a))
		case af == "inet6" && a.Is4():
			return refuse(codeListenFamily, ErrListenFamily, nil, fmt.Sprintf(wordsListenInet6, a))
		}
	}
	return nil
}

// onHost is steps.ListenOnHost in the decided words: an address asked
// that is not on the host, named, or the host's addresses not read.
func onHost(ctx context.Context, sys host.System, to []netip.Addr) error {
	err := steps.ListenOnHost(ctx, sys, to)
	var nh *steps.NotOnHost
	switch {
	case err == nil:
		return nil
	case !errors.As(err, &nh) || len(nh.Missing) == 0:
		return refuse(codeListenAddrs, fmt.Errorf("%w: %w", ErrListenAddrsUnread, err), nil, wordsListenAddrs)
	}
	names := make([]string, len(nh.Missing))
	for i, a := range nh.Missing {
		names[i] = a.String()
	}
	words := wordsListenNotOnHost
	if len(names) > 1 {
		words = wordsListenNotOnHosts
	}
	return refuseWhole(codeListenNotOnHost, err, fmt.Sprintf(words, strings.Join(names, ", ")))
}

// listenSession is steps.ListenSession in the decided words: the address
// the session came in through not in the list, named, or not read; nobody
// logged in (steps.NoLogin) before either.
func (r Reading) listenSession(to []netip.Addr) error {
	if err := steps.NoLogin(r.Session); err != nil {
		return err
	}
	err := steps.ListenSession(r.Session, to)
	var sa *steps.SessionAddr
	switch {
	case err == nil:
		return nil
	case !errors.As(err, &sa) || !sa.Addr.IsValid():
		return refuse(codeListenSessUnread, fmt.Errorf("%w: %w", ErrListenSessionUnread, err), nil, wordsListenSessUnread)
	}
	return refuseWhole(codeListenSession, err, fmt.Sprintf(wordsListenSession, sa.Addr))
}

// validListen refuses, with fs.ErrInvalid, a list that is no list of
// listen addresses, as config.Config's SetListen reads one: none, an
// address ParseListenAddress refuses, one twice, or one beside the
// 0.0.0.0 or :: that holds it.
func validListen(to []netip.Addr) error {
	if len(to) == 0 {
		return fmt.Errorf("sshchange: no listen address: %w", fs.ErrInvalid)
	}
	if err := new(config.Config).SetListen(to); err != nil {
		return fmt.Errorf("sshchange: %w: %w", err, fs.ErrInvalid)
	}
	return nil
}

// ListenNext is what c would do, and why it refuses, reading the host's
// addresses and writing nothing:
//
//   - a list that is none (validListen);
//   - the common refusals, and sshd's addresses not established;
//   - nothing where sshd listens on the list already (Same); and, with
//     OnlyNarrows, nothing where the list has an address sshd does not
//     listen on, or the host is Proxmox VE (Left);
//   - Proxmox VE, where the address is never changed;
//   - the files: another Include, a ListenAddress line that is not
//     hardn's own, named by file and line, an address sshd -T shows that
//     no line gives; and a line of hardn's own with a port, where
//     replacing it would change the ports sshd listens on;
//   - an address of a family sshd's AddressFamily leaves out;
//   - an address that is not one of the host's now, named;
//   - the session: over SSH, the address it came in through must be in
//     the list (0.0.0.0 holding every IPv4 address, :: every IPv6 one),
//     and one that is not read refuses. From a console, nothing.
func (r Reading) ListenNext(ctx context.Context, sys host.System, c Listen) (ListenChange, error) {
	u := ListenChange{To: slices.Clone(c.To)}
	if err := validListen(c.To); err != nil {
		return u, err
	}
	if err := r.listenKnown(); err != nil {
		return u, err
	}
	u.Now = r.ListenNow()
	for _, a := range u.Now {
		if !steps.ListenCovers(u.To, a) {
			u.Drops = append(u.Drops, a)
		}
	}
	for _, a := range u.To {
		if !steps.ListenCovers(u.Now, a) {
			u.Adds = append(u.Adds, a)
		}
	}
	switch {
	case u.Same():
		return u, nil
	case c.OnlyNarrows && (len(u.Drops) == 0 || len(u.Adds) > 0 || r.PVE):
		// An address added is a widening, also beside one dropped:
		// 0.0.0.0 in place of 192.0.2.10 and 2001:db8::10 opens every
		// IPv4 address of the host.
		u.Left = true
		return u, nil
	case r.PVE:
		return u, refuse(codeListenPVE, steps.ErrListenProxmox, nil, wordsListenPVE)
	}
	if err := r.listenFiles(); err != nil {
		return u, err
	}
	if err := r.ownPort(); err != nil {
		return u, err
	}
	if err := r.family(u.To); err != nil {
		return u, err
	}
	if err := onHost(ctx, sys, u.To); err != nil {
		return u, err
	}
	return u, r.listenSession(u.To)
}

// Plan reads the host (Read, with in.Session), refuses as ListenNext
// does, and plans the lines through steps.PlanSSH: one bare ListenAddress
// line for each address of To. Every change is of lockout risk: typed,
// and confirmed from a new connection through one of the addresses, or
// reverted. Nothing where, with OnlyNarrows, the list is left as it is.
// Where sshd listens on them already, nothing of sshd's: with Save, only
// the save, where hardn.yml's sshListenAddress names other addresses
// (saveOnly), so that Run All does not narrow sshd to those. The write carries the
// notice of what hardn can't check (steps.ListenNotice). Then, with Save,
// hardn.yml's sshListenAddress saved after the check (steps.PlanSave), as
// Users saves its key.
func (c Listen) Plan(ctx context.Context, sys host.System, in engine.Input) ([]engine.Change, error) {
	if len(c.To) == 0 {
		return nil, engine.ErrNotMigrated
	}
	r, err := Read(ctx, sys, in.Facts, in.Session, nil)
	if err != nil {
		return nil, err
	}
	u, err := r.ListenNext(ctx, sys, c)
	switch {
	case err != nil || u.Left:
		return nil, err
	case u.Same():
		return c.saveOnly(ctx, sys, u.To)
	}
	cs, err := r.planSSH(ctx, sys, in, c.ID(), steps.SSH{Listen: u.To})
	if err != nil || len(cs) == 0 {
		return nil, err
	}
	if c.Save == nil {
		return cs, nil
	}
	if err := c.Save.SetListen(u.To); err != nil {
		return nil, err
	}
	save, err := steps.PlanSave(ctx, sys, c.ID()+"/save", c.Save, []string{config.ListenAddressKey}, c.ID()+"/verify")
	if err != nil {
		return nil, err
	}
	for i := range save { // after sshd -T has shown the addresses, not before the reload
		save[i].Stage = engine.StageVerify
	}
	return append(cs, save...), nil
}

// saveOnly is Plan's where sshd listens on to already: with Save, and a
// sshListenAddress in it that names other addresses, the save of to alone
// (steps.PlanSave), a plain change with nothing of sshd's to wait for.
// Run All would narrow sshd to the addresses the line names; the SSH
// screen's item saves the ones typed. No line is nothing asked, and
// nothing is saved; nor is a line of the same addresses in another order.
// The engine plans again before it applies, with the Save this has set:
// the line then is to, and PlanSave gives the same save while the file
// has the old one.
func (c Listen) saveOnly(ctx context.Context, sys host.System, to []netip.Addr) ([]engine.Change, error) {
	asked, ok := c.Save.ListenAsked()
	if !ok || sameAddrs(asked, to) && !slices.Equal(asked, to) {
		return nil, nil
	}
	if err := c.Save.SetListen(to); err != nil {
		return nil, err
	}
	return steps.PlanSave(ctx, sys, c.ID()+"/save", c.Save, []string{config.ListenAddressKey})
}

// OneWrite is Run All's changes of 00-hardn.conf as one change: root
// login tightened, the allowed users and the listen address, those of
// them it holds (_internal/docs/engineering/engine/design-allowed-users.md, B4;
// design-ssh-listen-address.md §4: "the same write as root login and the
// allowed users, one change, one confirmation"). The engine refuses two
// controls that each write that file (engine.ErrConflict), and one write
// can hold every line (steps.SSH's Set and Listen). Its ID, title and
// check are those of the first it holds, in that order: SSH Login's,
// Allowed Users' (UsersID), Listen's (ListenID); its changes are that
// id's /files, /reload and /verify, of lockout risk. With Disallow and
// Users alone it plans what LoginUsers plans. Holding none, it plans
// nothing (engine.ErrNotMigrated).
type OneWrite struct {
	// Disallow is root login tightened, Run All's; nil for none.
	Disallow *Disallow
	// Users is the change of the allowed users, UsersInclude; nil for
	// none. Its Save is not used: Run All saves nothing.
	Users *Users
	// Listen is the listen address, Run All's with OnlyNarrows; nil for
	// none. Its Save is not used.
	Listen *Listen
}

// first is the control whose ID, title and check c takes.
func (c OneWrite) first() engine.Control {
	switch {
	case c.Disallow != nil:
		return *c.Disallow
	case c.Users != nil:
		return *c.Users
	case c.Listen != nil:
		return *c.Listen
	}
	return Listen{}
}

// ID is the first held control's.
func (c OneWrite) ID() string { return c.first().ID() }

// Title is the first held control's.
func (c OneWrite) Title() string { return c.first().Title() }

// Applies is the first held control's.
func (c OneWrite) Applies(f detect.Facts) (bool, string) { return c.first().Applies(f) }

// Check is the first held control's.
func (c OneWrite) Check(ctx context.Context, sys host.System, f detect.Facts) (engine.Status, error) {
	return c.first().Check(ctx, sys, f)
}

// Plan reads the host once and refuses as each change alone does: the
// list of users first (UsersNext), then root login (disallow) with the
// login-path proof run on the list as it will be, then the listen address
// (ListenNext). Each part with nothing to change is left out; with none
// left, nothing is planned. Else one write sets AllowUsers,
// PermitRootLogin and the ListenAddress lines, those that change, with
// one reload and one check of sshd -T. Its title names each part.
func (c OneWrite) Plan(ctx context.Context, sys host.System, in engine.Input) ([]engine.Change, error) {
	if c.Disallow == nil && c.Users == nil && c.Listen == nil {
		return nil, engine.ErrNotMigrated
	}
	var getenv func(string) string
	switch {
	case c.Disallow != nil:
		getenv = c.Disallow.Getenv
	case c.Users != nil:
		getenv = c.Users.Getenv
	}
	r, err := Read(ctx, sys, in.Facts, in.Session, getenv)
	if err != nil {
		return nil, err
	}
	var s steps.SSH
	var titles []string
	var findings []engine.Finding
	proof := r
	if c.Users != nil {
		u, err := r.UsersNext(ctx, sys, *c.Users)
		switch {
		case err != nil:
			return nil, err
		case u.Same():
		case len(u.Line) == 0:
			return nil, fmt.Errorf("sshchange: Run All never removes the allowed users list: %w", fs.ErrInvalid)
		default:
			s.Set = append(s.Set, migrate.Directive{Keyword: "AllowUsers", Args: u.Line})
			titles = append(titles, usersTitle(*c.Users, u))
			findings = u.Warnings
			proof = r.withAllow(u.Line)
		}
	}
	rootOnly := ""
	if c.Disallow != nil {
		if err := c.Disallow.valid(); err != nil {
			return nil, err
		}
		want, err := proof.disallow(ctx, sys, c.Disallow.Want)
		if err != nil {
			return nil, err
		}
		if want != "" {
			s.Set = append(s.Set, directive("PermitRootLogin", want))
			titles = append(titles, rootTitles[want])
			rootOnly = want
		}
	}
	if c.Listen != nil {
		l, err := r.ListenNext(ctx, sys, *c.Listen)
		if err != nil {
			return nil, err
		}
		if !l.Same() {
			s.Listen = l.To
			titles = append(titles, "listen on "+ListenWords(l.To))
		}
	}
	if len(titles) == 0 {
		return nil, nil
	}
	cs, err := r.planSSH(ctx, sys, in, c.ID(), s)
	if err != nil {
		return nil, err
	}
	for i := range cs {
		if cs[i].ID != c.ID()+"/files" {
			continue
		}
		cs[i].Findings = append(cs[i].Findings, findings...)
		if len(titles) == 1 && (rootOnly != "" || len(s.Listen) > 0) {
			continue // root login alone, or the address alone: the planner's own title
		}
		title := strings.Join(titles, ", ")
		cs[i].Title = engine.FitTitle(strings.ToUpper(title[:1])+title[1:], engine.FitTitle(oneWriteTitle(s), "Set the SSH settings"))
	}
	return cs, nil
}

// oneWriteTitle is the short title of a write of several parts, where
// their own words do not fit engine.TitleMax: what it sets, by name.
func oneWriteTitle(s steps.SSH) string {
	var parts []string
	for _, d := range s.Set {
		switch strings.ToLower(d.Keyword) {
		case "allowusers":
			parts = append(parts, "allowed users")
		case "permitrootlogin":
			parts = append(parts, "root login")
		}
	}
	if len(s.Listen) > 0 {
		parts = append(parts, "listen address")
	}
	return "Set " + strings.Join(parts, ", ")
}
