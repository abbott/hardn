// Package runall is Run All's planner (refactor plan slice 8, unit (b);
// _internal/docs/engineering/engine/control-runall.md): what hardn.yml asks of each control, each
// control planned alone and skipped, said, where it refuses, doesn't apply
// or has nothing to change, and the rest in one plan on the engine. The Run
// All screen (main menu 6) and hardn -r both draw from its Reading, so the
// two never differ. It reads the host only through host.System and the
// engine, writes nothing, and renders nothing: its rows are data and words.
//
// The mock (internal/tools/uigallery/runall.go, gallery-runall.md §5 to §7,
// adopted 2026-11-04) is the specification: raAsk is Asked, raReading.pick,
// alone, port and userThere are Read.
package runall

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/apparmor"
	backupctl "github.com/abbott/hardn/pkg/engine/controls/backup"
	dnsctl "github.com/abbott/hardn/pkg/engine/controls/dns"
	fwctl "github.com/abbott/hardn/pkg/engine/controls/firewall"
	"github.com/abbott/hardn/pkg/engine/controls/kernelsettings"
	"github.com/abbott/hardn/pkg/engine/controls/logforward"
	"github.com/abbott/hardn/pkg/engine/controls/ssh"
	"github.com/abbott/hardn/pkg/engine/controls/sshchange"
	"github.com/abbott/hardn/pkg/engine/controls/timesync"
	"github.com/abbott/hardn/pkg/engine/controls/updates"
	"github.com/abbott/hardn/pkg/engine/controls/users"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/pve"
	"github.com/abbott/hardn/pkg/host/revert"
)

// The words (gallery-runall.md §6, decided 2026-11-04): the screen's title
// and question, and a row's outcome where it is not the change's own.
const (
	Title    = "Run All"
	Question = "Apply this plan?"

	WordsAsked     = "Already as asked"
	WordsNothing   = "Nothing asked"
	WordsStatus    = "Status only"
	WordsUnchanged = "Used, not changed"
	WordsRefused   = "Refused"
	WordsPending   = "Change pending"
	// WordsAfterFirewall is root login off where the firewall is planned
	// with it (decision 5 (a)).
	WordsAfterFirewall = "After the firewall: run Run All again"
	// WordsAfterUpgrade is a row the openssh upgrade defers (afterUpgrade).
	WordsAfterUpgrade = "After the openssh upgrade: run Run All again"
	// WordsAfterUser is the allowed users where the list would start and
	// only the user this run creates could prove it: no admin there yet
	// can log in by key and become root (design-allowed-users.md, B4).
	WordsAfterUser = "After the user: run Run All again"
	// PendingWords are a change waiting for hardn confirm's, in full: the
	// SSH Login screen's (pkg/screens/ssh), where the journal holds an
	// applied lockout-risk change (revert.State.Waiting). An unfinished
	// rollback, or a change that did not finish, is revert's own words,
	// with its hardn rollback.
	PendingWords = "A change is waiting for hardn confirm. Confirm it from a new connection, or let it roll back, then try again."

	// wordsSetServers is Syslog Settings' change and NTP Settings', each
	// screen's item.
	wordsSetServers = "Set servers"
	// wordsApplySettings is Kernel Settings' change, the screen's item.
	wordsApplySettings = "Apply settings"

	// The Allowed Users row's words (design-allowed-users.md, R4): the
	// list started, names added, and the names sshd's list has that
	// hardn.yml's lacks, which Run All never removes.
	wordsAllow     = "Allow "
	wordsAdd       = "Add "
	wordsAlsoAllow = "sshd also allows "

	userMgmt = "User Management's: "
	sshLogin = "SSH's: "

	// The SSH Login row's words (_internal/docs/engineering/engine/design-root-login-key.md §3):
	// the change, by the value sshd is set to; and, where nothing is
	// planned and sshd's value is not the one asked, why: root login off,
	// stricter than either middle value, or the other middle value, which
	// Run All never moves between (decision 4 (a)).
	rootOff       = "Root login off"
	keyOnly       = "Root key-only"
	forcedOnly    = "Root forced commands only"
	wordsStricter = "Stricter already: root login off"
	wordsLeft     = "Left as it is: "

	// The Listen Address row's words
	// (_internal/docs/engineering/engine/design-ssh-listen-address.md §3): the change, "Listen
	// on 192.0.2.10 alone"; and wordsLeft with sshd's addresses where
	// Run All leaves them (listen).
	wordsListen = "Listen on "
	wordsAll    = "all addresses"
)

// rootWords are the SSH Login row's words for a value of sshd's
// PermitRootLogin.
var rootWords = map[string]string{"no": rootOff, pve.RootLogin: keyOnly, sshchange.ForcedCommandsOnly: forcedOnly}

// Kind is a row's outcome.
type Kind uint8

// The outcomes.
const (
	// Planned: in the one plan; Words are the change's.
	Planned Kind = iota + 1
	// AsAsked: planned alone, nothing to change; or the port sshd listens
	// on; or the user there, an admin with every asked key.
	AsAsked
	// NothingAsked: hardn.yml asks nothing of it.
	NothingAsked
	// Left: Run All never plans it: AppArmor, status only; Backup, its
	// settings the plan's backups.
	Left
	// NotApplicable: the control's check says it is not for this host;
	// Words are its reason.
	NotApplicable
	// Refused: planned alone, it refuses; Refusal is why, in full.
	Refused
	// Pending: a change is journalled; Refusal is PendingWords where it
	// waits for hardn confirm, else revert's words (words).
	Pending
	// Elsewhere: another screen's: the port SSH Login's, a user there
	// User Management's, with what is missing.
	Elsewhere
	// Later: root login off skipped where the firewall is planned
	// (decision 5 (a)); the next Run All plans it.
	Later
)

var kindNames = [...]string{"", "planned", "as asked", "nothing asked", "left", "not applicable", "refused", "pending", "elsewhere", "later"}

func (k Kind) String() string {
	if int(k) < len(kindNames) && k != 0 {
		return kindNames[k]
	}
	return fmt.Sprintf("Kind(%d)", k)
}

// Input is what Read reads with: the caller's, as each screen's Options are.
type Input struct {
	System host.System
	Facts  detect.Facts
	// Config is hardn.yml as loaded: what Run All is asked.
	Config *config.Config
	// Session is the session applying the change (revert.ReadSession), as
	// the engine's: the SSH Port row reads sshd with it.
	Session revert.Session
	// Getenv is hardn's environment (os.Getenv in hardn): SUDO_USER and
	// DOAS_USER, for Create's and root login's proofs. nil is an empty
	// environment.
	Getenv func(string) string
	// Revert are the journal's options, as the engine's Options.Revert:
	// the revert state is read with them before any plan, and they are
	// Auto Updates' record's (updates.Auto.Records). Zero in hardn.
	Revert revert.Options
	// Version is hardn's, which Auto Updates' record carries.
	Version string
	// NewEngine returns the engine each plan is made with, as the screens'
	// NewEngine: the caller's options (the session, the backups hardn.yml's,
	// the revert options). Read plans with it and never applies.
	NewEngine func(progress func(engine.Event)) *engine.Engine
}

// getenv is in.Getenv, never nil.
func (in Input) getenv(k string) string {
	if in.Getenv == nil {
		return ""
	}
	return in.Getenv(k)
}

// rows are the controls Run All lists on every host, in the screen's
// order, v0.10.0's: the main menu's rows of then, DNS among them and
// Kernel not (the main menu's own rows changed on 2026-11-14,
// _internal/docs/engineering/engine/gallery-menu-layout.md; Run All's did not).
func rows(cfg *config.Config) []engine.Control {
	var out []engine.Control
	for _, cs := range [][]engine.Control{users.Controls(), ssh.Controls(), fwctl.Controls(), dnsControls(cfg), updates.Controls(), apparmor.Controls()} {
		out = append(out, cs...)
	}
	return out
}

// dnsControls are dnsctl.Controls(cfg); none with config.DNSSupport off:
// Run All has no DNS row then, and configureDns asks nothing.
func dnsControls(cfg *config.Config) []engine.Control {
	if !config.DNSSupport {
		return nil
	}
	return dnsctl.Controls(cfg)
}

// IDs are the rows' controls, in the screen's order: User, SSH Login, SSH
// Auth, SSH Port, Firewall, DNS, Auto Updates, AppArmor, then Backup.
func IDs() []string {
	var ids []string
	for _, c := range rows(nil) {
		ids = append(ids, c.ID())
	}
	return append(ids, backupctl.ID)
}

// IDsFor are the rows' controls with cfg as hardn.yml: IDs, and, after
// SSH Port, Listen Address where the file has sshListenAddress with an
// address (config.ListenAsked; design-ssh-listen-address.md §3), then
// Allowed Users where sshAllowedUsers names anyone
// (design-allowed-users.md, decision 4); and, before
// Backup, Syslog Settings where syslogServers names a server, NTP Settings
// where ntpServers names any, and Kernel Settings where kernel is
// true. With none its row is not listed (gallery-logforward.md, decision 9
// (a); gallery-timesync.md, decision 15 (a); gallery-sysctl.md, decision 18
// (a)).
func IDsFor(cfg *config.Config) []string {
	ids := IDs()
	if cfg == nil {
		return ids
	}
	if len(cfg.SshAllowedUsers) > 0 {
		ids = slices.Insert(ids, slices.Index(ids, ssh.Port{}.ID())+1, sshchange.UsersID)
	}
	if _, ok := cfg.ListenAsked(); ok {
		ids = slices.Insert(ids, slices.Index(ids, ssh.Port{}.ID())+1, sshchange.ListenID)
	}
	var more []string
	if len(cfg.SyslogServers) > 0 {
		more = append(more, logforward.ID)
	}
	if len(cfg.NTPServers) > 0 {
		more = append(more, timesync.ID)
	}
	if cfg.KernelSettings {
		more = append(more, kernelsettings.ID)
	}
	return slices.Insert(ids, len(ids)-1, more...)
}

// Checked are the controls whose checks the rows show: IDs' but Backup's,
// Allowed Users' and Listen Address', Syslog Settings', NTP Settings' and Kernel Settings' where hardn.yml asks
// for them (IDsFor),
// then Backup's.
func Checked(cfg *config.Config) []engine.Control {
	out := rows(cfg)
	if cfg != nil && len(cfg.SshAllowedUsers) > 0 {
		out = append(out, sshchange.Users{})
	}
	if cfg != nil {
		if _, ok := cfg.ListenAsked(); ok {
			out = append(out, sshchange.Listen{})
		}
	}
	if cfg != nil && len(cfg.SyslogServers) > 0 {
		out = append(out, logforward.Controls(cfg)...)
	}
	if cfg != nil && len(cfg.NTPServers) > 0 {
		out = append(out, timesync.Controls(cfg)...)
	}
	if cfg != nil && cfg.KernelSettings {
		out = append(out, kernelsettings.Controls()...)
	}
	return append(out, backupctl.Settings{Config: cfg})
}

// Ask is what hardn.yml asks Run All of one row (decision 4 (a)).
type Ask struct {
	// Control is what Run All plans; nil where it plans nothing.
	Control engine.Control
	// Words are the change's, the row's when it is planned.
	Words string
	// Port is the SSH Port row's sshPort, compared with sshd's listeners
	// alone: never planned (decision 3).
	Port uint16
	// Unfixed: asked by the host, not hardn.yml: the openssh upgrade, on
	// Alpine, only where sshd lacks CVE-2026-123158's fix
	// (sshchange.ReadFix); the row is Nothing asked elsewhere.
	Unfixed bool
}

// Asked reports whether hardn.yml asks anything of the row.
func (a Ask) Asked() bool { return a.Control != nil || a.Port != 0 }

// Asked is the mapping, hardn.yml's keys to the controls, key by key
// (decision 4 (a)): users, Create of every user listed, each with admin
// rights and their own keys, the grant asking the user's password, or none
// with the entry's adminNoPassword true, as -c's (Read plans those of them
// with no account: user); permitRootLogin, where the file has the
// line (config.RootLoginAsked: no line, nothing asked; the deprecated
// disableRootSSH true is "no"), root login set to its value, "yes" asking
// nothing, key-only on Proxmox VE whatever the value, never loosened
// (sshchange.Disallow, as -d's; design-root-login-key.md, decisions 3 and
// 4 (a)); sshPort, compared only; sshListenAddress, where the file has
// the line with an address (config.ListenAsked), sshd's listen addresses
// narrowed to its list, never widened (sshchange.Listen, OnlyNarrows;
// design-ssh-listen-address.md §4); sshAllowedUsers, its names added to
// sshd's allowed users, none removed (sshchange.UsersInclude;
// design-allowed-users.md, R4 and B3; Read adds the listed users it
// creates or finds as asked: allowList);
// enableUfwSshPolicy true, Enable; configureDns true with nameservers, the
// nameservers; enableAutoUpdates true, on (never off);
// syslogServers, Set servers (never Stop forwarding); ntpServers,
// Set servers (never Remove servers); kernel true, Apply settings
// (never Remove settings). SSH Auth asks
// no key: on Alpine, where sshd lacks CVE-2026-123158's fix, it is the
// openssh upgrade (sshchange.Upgrade; the maintainer, 2026-11-08). Every
// other row asks nothing: AppArmor and Backup.
func Asked(in Input, id string) Ask {
	cfg := in.Config
	switch id {
	case users.ID:
		// A users that is not valid asks nothing here: its row is refused
		// (pick).
		all := News(cfg)
		if len(all) == 0 {
			return Ask{}
		}
		return Ask{Control: users.Admin{Action: users.ActionCreate, All: all, Getenv: in.getenv}, Words: createWords(all, len(all) == 1)}
	case ssh.Login{}.ID():
		want, ok := cfg.RootLoginAsked()
		if !ok || want == config.RootLoginYes {
			return Ask{} // no line, or "yes": root login left as it is
		}
		words := rootWords[string(want)]
		if in.Facts.Platform.Distro == detect.DistroProxmox {
			words = keyOnly
		}
		return Ask{Control: sshchange.Disallow{Root: sshchange.Root{Want: string(want), Getenv: in.getenv}}, Words: words}
	case ssh.Auth{}.ID():
		if in.Facts.Platform.Distro != detect.DistroAlpine {
			return Ask{}
		}
		return Ask{Control: sshchange.Upgrade{}, Words: sshchange.UpgradeTitle, Unfixed: true}
	case ssh.Port{}.ID():
		if cfg.SshPort <= 0 || cfg.SshPort > 65535 {
			return Ask{}
		}
		return Ask{Port: uint16(cfg.SshPort)}
	case sshchange.ListenID:
		addrs, ok := cfg.ListenAsked()
		if !ok {
			return Ask{}
		}
		return Ask{Control: sshchange.Listen{To: addrs, OnlyNarrows: true}, Words: wordsListen + sshchange.ListenWords(addrs)}
	case sshchange.UsersID:
		// Names added, none removed (R4); the list is sshAllowedUsers'
		// names (B3), and Read adds the listed users (allowList). A key
		// that is not valid asks nothing here: its row is refused (pick).
		list, err := cfg.SshAllowedUsers.Resolve()
		if err != nil || len(list) == 0 {
			return Ask{}
		}
		return Ask{Control: sshchange.Users{Action: sshchange.UsersInclude, List: list, Getenv: in.getenv}, Words: wordsAllow + sshchange.UsersWords(list)}
	case fwctl.ID:
		if !cfg.EnableUfwSshPolicy {
			return Ask{}
		}
		return Ask{Control: fwctl.Incoming{Action: fwctl.ActionEnable}, Words: wordsEnableSSH}
	case dnsctl.ID:
		if !config.DNSSupport || !cfg.ConfigureDns || len(cfg.Nameservers) == 0 {
			return Ask{}
		}
		return Ask{Control: dnsctl.Nameservers{Config: cfg}, Words: fmt.Sprintf("Set %d nameservers", len(cfg.Nameservers))}
	case updates.ID:
		if !cfg.EnableAutoUpdates {
			return Ask{}
		}
		return Ask{Control: updates.Auto{Action: updates.AutoOn, Records: in.Revert, Version: in.Version}, Words: "Turn on"}
	case logforward.ID:
		// Set servers alone, never Stop forwarding (decision 9 (a)).
		if len(cfg.SyslogServers) == 0 {
			return Ask{}
		}
		return Ask{Control: logforward.Forward{Action: logforward.ActionSet, Config: cfg}, Words: wordsSetServers}
	case timesync.ID:
		// Set servers alone, never Remove servers (decision 15 (a)).
		if len(cfg.NTPServers) == 0 {
			return Ask{}
		}
		return Ask{Control: timesync.Sync{Action: timesync.ActionSet, Config: cfg}, Words: wordsSetServers}
	case kernelsettings.ID:
		// Apply settings alone, never Remove settings (decision 18 (a)).
		if !cfg.KernelSettings {
			return Ask{}
		}
		return Ask{Control: kernelsettings.Settings{Action: kernelsettings.ActionApply}, Words: wordsApplySettings}
	}
	return Ask{}
}

// left are the rows Run All never plans, and their words (decision 1 (a)).
var left = map[string]string{
	apparmor.ID:  WordsStatus,
	backupctl.ID: WordsUnchanged,
}

// News are the users hardn.yml asks for (config.UsersAsked) as Create
// makes them, Run All's and -c's: each an admin, the grant asking the
// user's password, or none with the entry's adminNoPassword true, with
// every key of the entry. Nil where users names none or is not valid.
func News(cfg *config.Config) []users.New {
	asked, err := cfg.UsersAsked()
	if err != nil {
		return nil
	}
	var out []users.New
	for _, u := range asked {
		out = append(out, users.New{Name: u.Name, Admin: true, NoPassword: u.AdminNoPassword, Keys: u.SshKeys})
	}
	return out
}

// createWords are the User row's words for the users created
// (_internal/docs/engineering/engine/design-users-list.md §3): "Create george, carol"; with one
// user listed (one), today's, "Create george, 1 key": with several the key
// counts are in the plan.
func createWords(create []users.New, one bool) string {
	if one {
		return fmt.Sprintf("Create %s, %s", create[0].Name, keys(len(create[0].Keys)))
	}
	var names []string
	for _, n := range create {
		names = append(names, n.Name)
	}
	return "Create " + strings.Join(names, ", ")
}

// keys is "1 key" or "n keys".
func keys(n int) string {
	if n == 1 {
		return "1 key"
	}
	return fmt.Sprintf("%d keys", n)
}

// Row is one control's row: its check, and what Run All does with it.
type Row struct {
	ID     string
	Title  string        // the control's (its check's)
	Report engine.Report // the control's check: the state the main menu maps
	Kind   Kind
	// Words are the row's outcome: the change, or why none.
	Words string
	// Refusal is a Refused or Pending row's why, in full: the control's
	// refusal (as the screens word one), the users read's error, or a
	// change journalled's (words). Err is the refusal itself.
	Refusal string
	Err     error
	// Control is a Planned row's control, as the plan has it; nil where
	// With plans the row.
	Control engine.Control
	// With is the row whose control plans this Planned row too: SSH
	// Login's, for the allowed users, where both are planned
	// (sshchange.LoginUsers, one write of 00-hardn.conf), and for the
	// listen address, or Allowed Users' for it where root login is not
	// planned (sshchange.OneWrite). "" elsewhere.
	With string
}

// Reading is the host read for Run All.
type Reading struct {
	Config *config.Config
	Facts  detect.Facts
	// Reports are each row's check, in Rows' order.
	Reports []engine.Report
	Rows    []Row
	// Busy: a change waits for hardn confirm, or its rollback has not
	// finished (revert.State.Busy), read once before any plan.
	Busy bool
	// Plan is the Planned rows' controls in one plan; nil where none is
	// planned or a change is pending.
	Plan *engine.Plan
	// Refusal is what refuses Apply all before asking, in full: a change
	// journalled (words), or the one plan's refusal. Err is the refusal
	// itself.
	Refusal string
	Err     error

	state revert.State // the revert state Busy was read from
	// users are hardn.yml's users by how the host has them (users.Sort),
	// read once before the rows; usersErr why they are not read.
	users    users.Sorted
	usersErr error
}

// Planned are the rows in the plan.
func (r Reading) Planned() []Row { return r.of(Planned) }

// Refused are the rows whose control refused alone: each is said before
// the review ("<row> skipped: <Refusal>").
func (r Reading) Refused() []Row { return r.of(Refused) }

// Waiting are the rows left to the next Run All (Later), in order: their
// Words say what they wait for.
func (r Reading) Waiting() []Row { return r.of(Later) }

// LeftAsIs are the rows hardn.yml asks something of that Run All leaves as
// the host has it ("Left as it is: ..."), in order: root login, and the
// listen address where the list would add one.
func (r Reading) LeftAsIs() []Row {
	var out []Row
	for _, rw := range r.Rows {
		if strings.HasPrefix(rw.Words, wordsLeft) {
			out = append(out, rw)
		}
	}
	return out
}

// Pending reports whether a change waits for hardn confirm.
func (r Reading) Pending() bool { return len(r.of(Pending)) > 0 }

// Lockout reports whether the plan is lockout-risk: confirmed or reverted
// from a new connection. The hostname is typed whatever the risk
// (decision 6 (a)).
func (r Reading) Lockout() bool { return r.Plan != nil && r.Plan.Risk >= engine.RiskLockout }

// Controls are the Planned rows' controls, in the rows' order: the plan's.
// A row planned by another row's control (Row.With) has none of its own.
func (r Reading) Controls() []engine.Control {
	var out []engine.Control
	for _, rw := range r.Planned() {
		if rw.Control != nil {
			out = append(out, rw.Control)
		}
	}
	return out
}

// Row is the row of control id.
func (r Reading) Row(id string) (Row, bool) {
	i := slices.IndexFunc(r.Rows, func(rw Row) bool { return rw.ID == id })
	if i < 0 {
		return Row{}, false
	}
	return r.Rows[i], true
}

func (r Reading) of(k Kind) []Row {
	var out []Row
	for _, rw := range r.Rows {
		if rw.Kind == k {
			out = append(out, rw)
		}
	}
	return out
}

// Read reads the host for Run All, writing nothing: the revert state first,
// then each row's check; each row hardn.yml asks of (Asked) planned alone,
// in the screen's order, Kernel Settings left out in a container; root
// login off skipped where the firewall is
// planned too (decision 5 (a)), the allowed users with it, which wait
// behind the user too where only that user could prove the list
// (afterUser); root login off and the allowed users made one control
// where both are planned (oneSSHWrite); then the planned rows' controls in one
// plan, whose refusal refuses Apply all. Where a change is pending, every
// row asked of but the port and those Not Applicable is Pending and
// nothing is planned. The error is ctx's, the revert state's or the
// checks' (detection's): a control's refusal is its row's.
func Read(ctx context.Context, in Input) (Reading, error) {
	if in.System == nil || in.Config == nil || in.NewEngine == nil {
		return Reading{}, fmt.Errorf("runall: %w: Read needs a System, a Config and NewEngine", fs.ErrInvalid)
	}
	r := Reading{Config: in.Config, Facts: in.Facts}
	st, err := revert.ReadState(ctx, in.System, in.Revert)
	if err != nil {
		return Reading{}, fmt.Errorf("runall: the change journal: %w", err)
	}
	r.Busy, r.state = st.Busy(), st
	reports, err := newEngine(in).Check(ctx, Checked(in.Config))
	if err != nil {
		return Reading{}, fmt.Errorf("runall: %w", err)
	}
	if all := News(in.Config); len(all) > 0 {
		// The host's users first (design-users-list.md, decision 3 (a)).
		rd, err := users.Read(ctx, in.System, in.Facts, in.Getenv)
		if err == nil {
			r.users, err = rd.Sort(ctx, in.System, all)
		}
		if r.usersErr = err; ctx.Err() != nil {
			return Reading{}, ctx.Err()
		}
	}
	for _, id := range IDsFor(in.Config) {
		rep, _ := report(reports, id)
		if id == kernelsettings.ID && !kernelsettings.Shown(rep.Status) {
			continue // no row in a container (gallery-sysctl.md, decision 16 (a))
		}
		r.Reports = append(r.Reports, rep)
		r.Rows = append(r.Rows, r.pick(ctx, in, id, rep))
	}
	r.afterUpgrade()
	r.afterFirewall()
	r.afterUser()
	r.comingUser()
	r.oneSSHWrite()
	r.userAllowed()
	r.noSSHWords()
	for _, rw := range r.Rows {
		if rw.Kind == Pending {
			r.Refusal, r.Err = rw.Refusal, rw.Err
			return r, nil
		}
	}
	if err := r.combine(ctx, in); err != nil {
		return Reading{}, err
	}
	return r, nil
}

// combine plans the Planned rows' controls in one plan, kept in r.Plan;
// its first refusal refuses Apply all (r.Err, r.Refusal). Decision 5 (a)
// leaves the engine nothing it refuses on the gallery's hosts; the refusal
// stays, a guard for a conflict the rule does not cover. The error is the
// engine's.
func (r *Reading) combine(ctx context.Context, in Input) error {
	planned := r.Controls()
	if len(planned) == 0 {
		return nil
	}
	p, err := newEngine(in).Plan(ctx, planned, in.Config)
	if err != nil {
		return fmt.Errorf("runall: %w", err)
	}
	r.Plan = p
	if len(p.Refused) > 0 {
		r.Err = p.Refused[0]
		r.Refusal = words(r.Err)
	}
	return nil
}

// newEngine is the caller's engine, its progress unused: Read never
// applies.
func newEngine(in Input) *engine.Engine { return in.NewEngine(func(engine.Event) {}) }

// report is the report of control id.
func report(reports []engine.Report, id string) (engine.Report, bool) {
	i := slices.IndexFunc(reports, func(r engine.Report) bool { return r.Control == id })
	if i < 0 {
		return engine.Report{Control: id}, false
	}
	return reports[i], true
}

// pick is the row of control id: left alone (the Firewall on Rocky Linux
// and AlmaLinux too); nothing asked (the openssh
// upgrade where sshd has the fix, or where that is not established); Not
// Applicable by its check; the port compared; pending where a change
// waits; else its control planned alone.
func (r Reading) pick(ctx context.Context, in Input, id string, rep engine.Report) Row {
	rw := Row{ID: id, Title: rep.Title, Report: rep}
	a := Asked(in, id)
	switch {
	case id == sshchange.UsersID && allowedErr(in.Config) != nil:
		refused(&rw, allowedErr(in.Config))
	case id == users.ID && usersErr(in.Config) != nil:
		refused(&rw, usersErr(in.Config))
	case left[id] != "":
		rw.Kind, rw.Words = Left, left[id]
	case id == fwctl.ID && in.Facts.Platform.Distro.EL():
		// The Firewall screen's on Rocky Linux and AlmaLinux, whatever
		// enableUfwSshPolicy says (the maintainer, 2026-11-10: "Leave to
		// the screen"; el-firewalld.md §1.7).
		rw.Kind, rw.Words = Left, WordsStatus
	case !a.Asked():
		rw.Kind, rw.Words = NothingAsked, WordsNothing
	case rep.Status.State == engine.NotApplicable:
		rw.Kind, rw.Words = NotApplicable, rep.Status.Detail
	case a.Unfixed && sshchange.ReadFix(ctx, in.System, in.Facts).Fixed != detect.No:
		rw.Kind, rw.Words = NothingAsked, WordsNothing
	case a.Control == nil:
		r.port(ctx, in, a.Port, &rw)
	case r.Busy:
		pending(&rw, &revert.PendingError{State: r.state})
	case id == users.ID:
		r.user(ctx, in, &rw)
	case id == sshchange.UsersID:
		r.allowed(ctx, in, a, &rw)
	case id == ssh.Login{}.ID():
		r.rootLogin(ctx, in, a, &rw)
	case id == sshchange.ListenID:
		r.listen(ctx, in, a, &rw)
	default:
		r.alone(ctx, in, a, &rw)
	}
	return rw
}

// rootLogin is the SSH Login row (_internal/docs/engineering/engine/design-root-login-key.md
// §3), planned alone as any row. Where nothing is planned and sshd's
// PermitRootLogin is not the value asked, the row says why it stays:
// "Stricter already: root login off" where sshd has no and a middle value
// is asked; "Left as it is: root key-only", or "root forced commands
// only", where sshd has the other middle value. On Proxmox VE, where every
// value asked is root key-only, key-only is as asked. Before any of these
// words, and "Already as asked", the Match blocks are read as a planned
// change reads them: one that lets root in more than the value asked
// refuses the row, in that change's code and words
// (sshchange.RootMatchMore, SSH_MATCH_LETS_MORE; §9).
func (r Reading) rootLogin(ctx context.Context, in Input, a Ask, rw *Row) {
	r.alone(ctx, in, a, rw)
	d, ok := a.Control.(sshchange.Disallow)
	if rw.Kind != AsAsked || !ok {
		return
	}
	sr, err := sshchange.Read(ctx, in.System, in.Facts, in.Session, in.Getenv)
	if err != nil || sr.EffErr != nil {
		return
	}
	if err := sr.RootMatchMore(d.Want); err != nil {
		refused(rw, err)
		return
	}
	switch have := sr.RootValue(); {
	case have == d.Want || (sr.PVE && have == pve.RootLogin):
	case have == "no":
		rw.Words = wordsStricter
	case rootWords[have] != "":
		rw.Words = wordsLeft + strings.ToLower(rootWords[have][:1]) + rootWords[have][1:]
	}
}

// listen is the Listen Address row
// (_internal/docs/engineering/engine/design-ssh-listen-address.md §3 and §4, "Run All only
// narrows"), planned alone as any row: "Listen on 192.0.2.10 alone" where
// sshd listens on an address outside the list and on every address of
// it. Where nothing is planned and sshd's addresses are not the list, the
// row says what they stay: "Left as it is: 192.0.2.10", where the list
// has an address sshd does not listen on, which Run All never adds, or
// the host is Proxmox VE, where the address is never changed (decision
// 4 (a)).
func (r Reading) listen(ctx context.Context, in Input, a Ask, rw *Row) {
	r.alone(ctx, in, a, rw)
	l, ok := a.Control.(sshchange.Listen)
	if rw.Kind != AsAsked || !ok {
		return
	}
	sr, err := sshchange.Read(ctx, in.System, in.Facts, in.Session, in.Getenv)
	if err != nil {
		return
	}
	if u, err := sr.ListenNext(ctx, in.System, l); err == nil && u.Left {
		rw.Words = wordsLeft + addrsWords(u.Now)
	}
}

// addrsWords are sshd's listen addresses as a row names them:
// "192.0.2.10, 2001:db8::10", and "all addresses" for 0.0.0.0 and ::.
func addrsWords(addrs []netip.Addr) string {
	if sshchange.ListenAll(addrs) {
		return wordsAll
	}
	names := make([]string, len(addrs))
	for i, a := range addrs {
		names[i] = a.String()
	}
	return strings.Join(names, ", ")
}

// allowedErr is why hardn.yml's sshAllowedUsers is not used: an entry that
// is no plain name, or one named twice (config.ErrAllowedUsers).
func allowedErr(cfg *config.Config) error {
	_, err := cfg.SshAllowedUsers.Resolve()
	return err
}

// usersErr is why hardn.yml's users is not used: an entry that is no plain
// name or root, or a name given twice (config.ErrUsers).
func usersErr(cfg *config.Config) error {
	_, err := cfg.UsersAsked()
	return err
}

// allowList is the list of allowed users Run All sets
// (_internal/docs/engineering/engine/design-users-list.md, decision 5 (a)): names,
// sshAllowedUsers', then every listed user Run All creates, where the User
// row is planned, or found as asked. One left to User Management is not
// added: that account may be someone else's. The deprecated username is
// added whatever the host has of it, where it is a plain name, as before
// users (config.OldUser; §5).
func (r Reading) allowList(names []string) []string {
	out := slices.Clone(names)
	add := func(n string) {
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	if old := r.Config.OldUser(); old != "" {
		if config.PlainUser(old) {
			add(old)
		}
		return out
	}
	if rw, ok := r.Row(users.ID); ok && rw.Kind == Planned {
		for _, n := range r.users.Create {
			add(n.Name)
		}
	}
	for _, n := range r.users.AsAsked {
		add(n)
	}
	return out
}

// allowed is the Allowed Users row (design-allowed-users.md, R4 and B3),
// refused as the User row is where users is not valid or the accounts are
// not read; its list sshAllowedUsers' names and the listed users (allowList),
// planned alone as any row, then worded from sshd's list as hardn has it
// (sshchange.Reading.UsersNames): with no list, "Allow george, alice", the
// list as it starts; with one, "Add bob", the names it lacks, on Proxmox
// VE root too where the line leaves it out; and the
// names it has that hardn.yml does not ask for, which stay, "sshd also
// allows deploy", after the change's words or, with nothing to add, alone.
func (r Reading) allowed(ctx context.Context, in Input, a Ask, rw *Row) {
	u, ok := a.Control.(sshchange.Users)
	if !ok {
		return
	}
	// No list without the listed admins: one set from sshAllowedUsers
	// alone would leave them out.
	if err := cmp.Or(usersErr(in.Config), r.usersErr); err != nil {
		refused(rw, err)
		return
	}
	asked := r.allowList(u.List)
	u.List = asked
	a.Control, a.Words = u, wordsAllow+sshchange.UsersWords(asked)
	r.alone(ctx, in, a, rw)
	if rw.Kind != Planned && rw.Kind != AsAsked {
		return
	}
	sr, err := sshchange.Read(ctx, in.System, in.Facts, in.Session, in.Getenv)
	if err != nil {
		return
	}
	now, line := sr.UsersNames(), sr.Access().Own
	var add, also []string
	for _, n := range asked {
		if !slices.Contains(now, n) && (!sr.PVE || n != "root") {
			add = append(add, n)
		}
	}
	if sr.PVE && len(line) > 0 && !slices.Contains(line, "root") {
		add = append(add, "root") // kept there by hardn: the control adds it
	}
	for _, n := range now {
		if !slices.Contains(asked, n) {
			also = append(also, n)
		}
	}
	if rw.Kind == Planned && len(line) > 0 {
		rw.Words = wordsAdd + strings.Join(add, ", ")
	}
	if len(also) == 0 {
		return
	}
	if rw.Kind == AsAsked {
		rw.Words = wordsAlsoAllow + strings.Join(also, ", ")
		return
	}
	rw.Words += "; " + wordsAlsoAllow + strings.Join(also, ", ")
}

// pending makes rw a change journalled's.
func pending(rw *Row, err error) {
	rw.Kind, rw.Words, rw.Refusal, rw.Err = Pending, WordsPending, words(err), err
}

// refused makes rw refused by err.
func refused(rw *Row, err error) {
	rw.Kind, rw.Words, rw.Refusal, rw.Err = Refused, WordsRefused, words(err), err
}

// port is the SSH Port row: as asked where sshd listens on sshPort, else
// SSH Login's to change (decision 3); refused where sshd cannot be read
// (sshd -T's error, the reading's EffErr; no host keys in the words of
// SSH Login's refusal, steps.NoHostKeys).
func (r Reading) port(ctx context.Context, in Input, want uint16, rw *Row) {
	sr, err := sshchange.Read(ctx, in.System, in.Facts, in.Session, in.Getenv)
	if err == nil {
		err = steps.NoHostKeys(in.Facts, sr.ServerWorld, sr.EffErr)
	}
	switch {
	case err != nil:
		refused(rw, err)
	case slices.Contains(sr.Effective.Listeners.Ports(), want):
		rw.Kind, rw.Words = AsAsked, WordsAsked
	default:
		rw.Kind, rw.Words = Elsewhere, fmt.Sprintf("%s%d", sshLogin, want)
	}
}

// alone plans a's control alone, writing nothing: a refusal, nothing to
// change, or planned. A change pending
// is Busy, read first (pick); one journalled since is the engine's
// refusal, Refused in its words.
func (r Reading) alone(ctx context.Context, in Input, a Ask, rw *Row) {
	p, err := newEngine(in).Plan(ctx, []engine.Control{a.Control}, in.Config)
	if err == nil && len(p.Refused) > 0 {
		err = p.Refused[0]
	}
	switch {
	case err != nil:
		refused(rw, err)
	case len(p.Changes) == 0:
		rw.Kind, rw.Words = AsAsked, WordsAsked
	case p.Risk == engine.RiskLockout && in.Session.NoLogin():
		// Nobody to confirm it, and off a terminal it would refuse every
		// other row's change with it.
		refused(rw, steps.NoLogin(in.Session))
	default:
		rw.Kind, rw.Words, rw.Control = Planned, a.Words, a.Control
	}
}

// user is the User row (_internal/docs/engineering/engine/design-users-list.md, decision 3 (a)
// and §3): the listed users with no account planned alone, in one control,
// "Create george, carol"; a user there as asked, an admin with every listed
// key, is as asked, and with all of them so the row is; one there and not
// as asked is left to User Management, named after the change's words,
// "Create carol. User Management's: george", or alone where no one is
// created: Run All does not change a user that is there. With one user
// listed the words are today's: "Create george, 1 key", and "User
// Management's: not an admin, 1 key missing". Any other refusal of one
// user refuses the row, naming the user (users.Admin.All). Refused, the
// read's error its why, where the users cannot be read.
func (r Reading) user(ctx context.Context, in Input, rw *Row) {
	if r.usersErr != nil {
		refused(rw, r.usersErr)
		return
	}
	s := r.users
	one := len(s.Create)+len(s.AsAsked)+len(s.Left) == 1
	left := ""
	if len(s.Left) > 0 {
		var names []string
		for _, l := range s.Left {
			names = append(names, l.Name)
		}
		left = userMgmt + strings.Join(names, ", ")
		if one {
			left = userMgmt + strings.Join(s.Left[0].Missing, ", ")
		}
	}
	switch {
	case len(s.Create) > 0:
		r.alone(ctx, in, Ask{Control: users.Admin{Action: users.ActionCreate, All: s.Create, Getenv: in.getenv}, Words: createWords(s.Create, one)}, rw)
		if rw.Kind == Planned && left != "" {
			rw.Words += ". " + left
		}
	case left != "":
		rw.Kind, rw.Words = Elsewhere, left
	default:
		rw.Kind, rw.Words = AsAsked, WordsAsked
	}
}

// The Firewall row's words when Enable is planned: SSH let through, or,
// where the SSH rows say the host has no SSH server, Enable alone.
const (
	wordsEnableSSH   = "Enable, SSH allowed"
	wordsEnableNoSSH = "Enable"
)

// noSSHWords words a planned Enable wordsEnableNoSSH where SSH Login's
// report is Not Applicable for want of an SSH server (ssh.DetailNoServer):
// its plan lets no SSH through (steps.PlanUFWEnable).
func (r *Reading) noSSHWords() {
	login, ok := report(r.Reports, ssh.Login{}.ID())
	if !ok || login.Status.State != engine.NotApplicable || login.Status.Detail != ssh.DetailNoServer {
		return
	}
	for i, rw := range r.Rows {
		if rw.ID == fwctl.ID && rw.Kind == Planned && rw.Words == wordsEnableSSH {
			r.Rows[i].Words = wordsEnableNoSSH
		}
	}
}

// afterUpgrade is decision 5 (a)'s rule for the openssh upgrade (the
// maintainer, 2026-11-08): it claims sshd, as Enable and root login off
// do, so where it is planned they are skipped, said on their rows, and so
// is a Create refused because sshd lacks the fix (users.ErrPasswordBypass),
// which the upgrade lifts; the next Run All plans them on the host as the
// upgrade left it.
func (r *Reading) afterUpgrade() {
	if !slices.ContainsFunc(r.Rows, func(rw Row) bool { return rw.ID == (ssh.Auth{}).ID() && rw.Kind == Planned }) {
		return
	}
	for i, rw := range r.Rows {
		switch {
		case rw.Kind == Planned && (rw.ID == fwctl.ID || rw.ID == (ssh.Login{}).ID() || rw.ID == sshchange.UsersID || rw.ID == sshchange.ListenID),
			rw.Kind == Refused && rw.ID == users.ID && errors.Is(rw.Err, users.ErrPasswordBypass):
			r.Rows[i].Kind, r.Rows[i].Words, r.Rows[i].Control, r.Rows[i].Refusal, r.Rows[i].Err = Later, WordsAfterUpgrade, nil, "", nil
		}
	}
}

// afterFirewall is decision 5 (a): where Enable and root login off both
// plan changes, the engine refuses them as one plan (engine.ErrConflict:
// each plans sshd and ufw from the host as it is now), so the firewall is
// planned and root login off skipped, said on its row; the next Run All
// plans it on the host as the firewall left it.
func (r *Reading) afterFirewall() {
	if !slices.ContainsFunc(r.Rows, func(rw Row) bool { return rw.ID == fwctl.ID && rw.Kind == Planned }) {
		return
	}
	for i, rw := range r.Rows {
		if rw.Kind == Planned && (rw.ID == (ssh.Login{}).ID() || rw.ID == sshchange.UsersID || rw.ID == sshchange.ListenID) {
			r.Rows[i].Kind, r.Rows[i].Words, r.Rows[i].Control = Later, WordsAfterFirewall, nil
		}
	}
}

// afterUser is the allowed users where the list would start with no admin
// there yet able to log in by key and become root
// (sshchange.ErrNoAdmin), and this run creates the user: the proof reads
// the host as it is, so an account that is not there yet proves nothing
// (design-allowed-users.md, B4). The row waits, said on it; the next Run
// All plans it with the user there.
func (r *Reading) afterUser() {
	if !slices.ContainsFunc(r.Rows, func(rw Row) bool { return rw.ID == users.ID && rw.Kind == Planned }) {
		return
	}
	for i, rw := range r.Rows {
		if rw.ID == sshchange.UsersID && rw.Kind == Refused && errors.Is(rw.Err, sshchange.ErrNoAdmin) {
			r.Rows[i].Kind, r.Rows[i].Words, r.Rows[i].Control, r.Rows[i].Refusal, r.Rows[i].Err = Later, WordsAfterUser, nil, "", nil
		}
	}
}

// comingUser tells the Allowed Users row's control of the accounts the
// User row creates in this plan (sshchange.Users.Coming), which are then
// not warned of as having no local account. Where the User row is not
// planned (refused, later, not asked) no account is coming, and none of
// its users is in the list (allowList).
func (r *Reading) comingUser() {
	if !slices.ContainsFunc(r.Rows, func(rw Row) bool { return rw.ID == users.ID && rw.Kind == Planned }) {
		return
	}
	var coming []string
	for _, n := range r.users.Create {
		coming = append(coming, n.Name)
	}
	for i, rw := range r.Rows {
		if u, ok := rw.Control.(sshchange.Users); ok && rw.Kind == Planned {
			u.Coming = coming
			r.Rows[i].Control = u
		}
	}
}

// oneSSHWrite is root login, set to the value asked, and the allowed users where both are
// planned (design-allowed-users.md, B4): as two controls the engine
// refuses them (engine.ErrConflict: both back up 00-hardn.conf, and both
// claim sshd), so SSH Login's row plans both as one control
// (sshchange.LoginUsers: one write, one reload, one check, the proof of
// root login off run on the list as it will be), and the Allowed Users
// row, still planned, names that row (Row.With). The listen address,
// where it is planned with either or both, is in the same write
// (design-ssh-listen-address.md §4; sshchange.OneWrite): the first of SSH
// Login, Allowed Users and Listen Address planned has the control, and
// the others name its row.
func (r *Reading) oneSSHWrite() {
	planned := func(id string) int {
		return slices.IndexFunc(r.Rows, func(rw Row) bool { return rw.ID == id && rw.Kind == Planned })
	}
	login, list, listen := planned(ssh.Login{}.ID()), planned(sshchange.UsersID), planned(sshchange.ListenID)
	var one sshchange.OneWrite
	var at []int
	if login >= 0 {
		d, ok := r.Rows[login].Control.(sshchange.Disallow)
		if !ok {
			return
		}
		one.Disallow, at = &d, append(at, login)
	}
	if list >= 0 {
		u, ok := r.Rows[list].Control.(sshchange.Users)
		if !ok {
			return
		}
		one.Users, at = &u, append(at, list)
	}
	if listen >= 0 {
		l, ok := r.Rows[listen].Control.(sshchange.Listen)
		if !ok {
			return
		}
		one.Listen, at = &l, append(at, listen)
	}
	if len(at) < 2 {
		return
	}
	if one.Listen == nil {
		r.Rows[at[0]].Control = sshchange.LoginUsers{Disallow: *one.Disallow, Users: *one.Users}
	} else {
		r.Rows[at[0]].Control = one
	}
	for _, i := range at[1:] {
		r.Rows[i].Control, r.Rows[i].With = nil, r.Rows[at[0]].ID
	}
}

// userAllowed is the User row's Create where hardn's list of allowed users
// may be in force (design-allowed-users.md, B5). Where the Allowed Users
// row is planned, its list has the users created (allowList) and Create stays as it is.
// Else Create is sshchange.Create: the new user is added to hardn's list
// in the same plan, hardn.yml not saved (Run All saves nothing); or, where
// another planned row changes sshd (the firewall, root login off, the
// listen address, the openssh upgrade), which the engine would refuse beside it, the plan
// only says the user isn't in Allowed Users.
func (r *Reading) userAllowed() {
	user := slices.IndexFunc(r.Rows, func(rw Row) bool { return rw.ID == users.ID && rw.Kind == Planned })
	if user < 0 || slices.ContainsFunc(r.Rows, func(rw Row) bool { return rw.ID == sshchange.UsersID && rw.Kind == Planned }) {
		return
	}
	a, ok := r.Rows[user].Control.(users.Admin)
	if !ok {
		return
	}
	sshd := slices.ContainsFunc(r.Rows, func(rw Row) bool {
		return rw.Kind == Planned && (rw.ID == fwctl.ID || rw.ID == (ssh.Login{}).ID() || rw.ID == (ssh.Auth{}).ID() || rw.ID == sshchange.ListenID)
	})
	r.Rows[user].Control = sshchange.Create{Admin: a, WarnOnly: sshd}
}

// words are a refusal in the screens' words: PendingWords where a change
// waits for hardn confirm (revert.State.Waiting); revert's own for any
// other change journalled (an unfinished rollback, a change that did not
// finish), with its hardn rollback; else a control's refusal as screenkit.RefusalWords has
// it, its why and its fix each a sentence, or the error's own (the test
// holds the two the same).
func words(err error) string {
	var pe *revert.PendingError
	if errors.As(err, &pe) && pe.State.Waiting() {
		return PendingWords
	}
	var rf *steps.Refusal
	if !errors.As(err, &rf) || rf.Why == "" {
		return fullStop(err.Error())
	}
	if rf.Fix == "" {
		return fullStop(rf.Why)
	}
	first, n := utf8.DecodeRuneInString(rf.Fix)
	return fullStop(rf.Why) + " " + fullStop(string(unicode.ToUpper(first))+rf.Fix[n:])
}

// fullStop is s ending in one full stop, as screenkit.FullStop.
func fullStop(s string) string {
	return strings.TrimSuffix(strings.TrimSpace(s), ".") + "."
}
