package configscreen

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	usersctl "github.com/abbott/hardn/pkg/engine/controls/users"
	"github.com/abbott/hardn/pkg/engine/logview"
	"github.com/abbott/hardn/pkg/engine/steps"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/authkeys"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/logfwd"
	"github.com/abbott/hardn/pkg/host/revert"
	"github.com/abbott/hardn/pkg/output"
	"github.com/abbott/hardn/pkg/screens/screenkit"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/flow"
	"github.com/abbott/hardn/pkg/ui/form"
	"github.com/abbott/hardn/pkg/ui/nav"
	"github.com/abbott/hardn/pkg/ui/screen"
	"github.com/abbott/hardn/pkg/version"
)

// Editing hardn.yml (_internal/docs/engineering/engine/design-config-edit.md, adopted 2026-11-15,
// every (a) of its §4 and decision 13): "Edit a setting", the keys numbered;
// a key's entry, checked under its field and asked again; its save through
// the flow (screenkit.Session.Change), whose plan is steps.PlanSave of that
// key alone, so that -n's mode, held in memory, is never written; then one line saying where the key acts. Nothing is applied to
// the host: the change is hardn.yml's.

// The fields' words. The mocks' (design §3) where it has them; the rest
// chosen here (design §7).
const (
	askPort     = "Enter SSH port [%d]"
	askUser     = "Enter username"
	askTimeout  = "Enter confirm timeout (Enter for %s)"
	askRoot     = "Enter root login, as sshd's PermitRootLogin"
	askRootNow  = "Enter root login [%s]"
	askKey      = "Enter SSH public key"
	askNTP      = "Enter NTP server"
	askSyslog   = "Enter syslog server"
	askProto    = "Enter protocol [tcp]"
	askLogPort  = "Enter port [%d]"
	askCAFile   = "Enter CA file"
	pickKey     = "Select a key to remove"
	pickUser    = "Select a user to remove"
	pickKeyUser = "Select a user"
	askListen   = "Enter listen address"
	pickListen  = "Select an address to remove"
	pickServer  = "Select a server to remove"
	pickChange  = "Select a server"
	askNewProto = "Enter protocol [%s]"
	// The questions.
	askSave      = "Save %s?"
	askSaveValue = "Save %s: %t?"
	// The refusals under a field.
	badPort    = "Not a port between 1 and 65535"
	badTimeout = "Not a time of %s or more, such as 90s or 5m"
	badKey     = "Not an SSH public key hardn takes"
	sameKey    = "%s has this key already"
	sameUser   = "%s is in users already"
	rootUser   = "root can't be listed"
	badIPv6    = "An IPv6 address, which hardn does not set yet"
	badHost    = "Not an IPv4 address or a host name"
	badProto   = "Not udp, tcp or tls"
	badRoot    = "Not no, prohibit-password, forced-commands-only or yes"
	// Where a saved key acts (decision 5 (a)).
	actsRunAll = "Run All applies it."
	actsNTP    = "Set them under NTP Settings, or with Run All."
	actsSyslog = "Set them under Syslog Settings, or with Run All."
	actsPort   = "sshd's port is not changed. Change it under " + screen.SSHTitle + " (2)."
	actsStart  = "From the next start."
	// actsListenAdd is sshListenAddress's line where the save adds an
	// address: Run All only narrows sshd to the list
	// (_internal/docs/engineering/engine/design-ssh-listen-address.md §4), and the SSH screen's
	// Listen address adds one.
	actsListenAdd = "Run All adds no address. Add it under " + screen.SSHTitle + ", Listen address."
	// udpOnly is decision 13's line: Syslog Settings' words for busybox
	// syslogd's refusal of a TCP or TLS server, then where and how to change
	// it: Change protocol, under Edit a setting (2026-11-16).
	udpOnly = "busybox syslogd is UDP only. Change protocol under Edit a setting."
)

// acts is the line after a key's save; a key with none says nothing:
// confirmTimeout acts at once. sshListenAddress's is listenActs'.
var acts = map[string]string{
	config.UsersKey: actsRunAll, config.RootLoginKey: actsRunAll, "enableUfwSshPolicy": actsRunAll,
	"configureDns": actsRunAll, "kernel": actsRunAll, "enableAutoUpdates": actsRunAll,
	"ntpServers": actsNTP, "syslogServers": actsSyslog, "sshPort": actsPort, "checkReleases": actsStart,
	"checkCVEs": actsStart,
}

// toggles are the yes/no keys, each with its field of the configuration.
var toggles = map[string]func(*config.Config) *bool{
	"enableUfwSshPolicy": func(c *config.Config) *bool { return &c.EnableUfwSshPolicy },
	"configureDns":       func(c *config.Config) *bool { return &c.ConfigureDns },
	"kernel":             func(c *config.Config) *bool { return &c.KernelSettings },
	"checkReleases":      func(c *config.Config) *bool { return &c.CheckReleases },
	"checkCVEs":          func(c *config.Config) *bool { return &c.CheckCVEs },
	"enableAutoUpdates":  func(c *config.Config) *bool { return &c.EnableAutoUpdates },
}

// listenActs is the line after sshListenAddress's save, from the list
// before and after it: an address added, actsListenAdd; one removed with
// some left, actsRunAll, which narrows sshd to them; the last removed,
// nothing, since Run All has no list to narrow to.
func listenActs(before, after []netip.Addr) string {
	switch {
	case slices.ContainsFunc(after, func(a netip.Addr) bool { return !slices.Contains(before, a) }):
		return actsListenAdd
	case len(after) == 0:
		return ""
	}
	return actsRunAll
}

// saveID is the save's change, and saveControl the control that plans it:
// the save of keys alone, from the configuration the engine plans with.
const saveID = "config/save"

type saveControl struct{ keys []string }

func (saveControl) ID() string                          { return "config" }
func (saveControl) Title() string                       { return "Configuration" }
func (saveControl) Applies(detect.Facts) (bool, string) { return true, "" }
func (saveControl) Check(context.Context, host.System, detect.Facts) (engine.Status, error) {
	return engine.Status{State: engine.NotApplicable}, nil
}
func (c saveControl) Plan(ctx context.Context, sys host.System, in engine.Input) ([]engine.Change, error) {
	return steps.PlanSave(ctx, sys, saveID, in.Config, c.keys)
}

// runner is one run of the screen.
type runner struct {
	o     Options
	s     screenkit.Session
	saved bool // the last change saved hardn.yml
}

// draw returns the hardn.yml screen as the file is now, its item bound.
func (r *runner) draw(ctx context.Context) nav.Screen {
	v := View(r.o.Config, r.o.Found)
	if note := r.note(ctx, r.o.Config); note != "" {
		v.Notes = map[string]string{"syslogServers": note}
	}
	sub := v.SubMenu()
	menu := nav.Menu{Exit: sub.Menu.Exit}
	for _, it := range sub.Menu.Items {
		menu.Options = append(menu.Options, nav.Option{Item: it, Action: func() error { return r.keys(ctx) }})
	}
	return sub.Screen(r.o.Prompter.Ctx, menu)
}

// note is LoggerNote on the screen's host.
func (r *runner) note(ctx context.Context, cfg *config.Config) string {
	return LoggerNote(ctx, r.o.System, r.o.Facts, cfg)
}

// LoggerNote is decision 13's line: that busybox syslogd is UDP only, and
// where to change the server, where the host's logger is busybox syslogd
// and cfg lists a server that is not UDP; "" otherwise, and where the list
// is not valid or the logger is not read. The host is read only for a list
// with such a server.
func LoggerNote(ctx context.Context, sys host.System, f detect.Facts, cfg *config.Config) string {
	servers, err := cfg.SyslogServers.Resolve()
	if err != nil || !slices.ContainsFunc(servers, func(s config.LogServer) bool { return s.Protocol != config.LogUDP }) {
		return ""
	}
	if rd := logfwd.Read(ctx, sys, f); rd.Err != nil || rd.Logger != logfwd.Busybox {
		return ""
	}
	return udpOnly
}

// keys is "Edit a setting": the keys and their values, until the user goes
// back; a sub-menu, on a cleared screen (nav.Prompter.Sub).
func (r *runner) keys(ctx context.Context) error {
	p := r.o.Prompter
	return p.Sub(func() nav.Screen {
		values := texts(r.o.Config)
		for k, v := range values {
			values[k] = logview.Safe(v)
		}
		edit := screen.ConfigEdit{Values: values} // texts has no configureDns while DNS support is off
		sub := edit.SubMenu()
		menu := nav.Menu{Exit: sub.Menu.Exit}
		keys := edit.Keys()
		for i, it := range sub.Menu.Items {
			menu.Options = append(menu.Options, nav.Option{Item: it, Action: func() error { return r.edit(ctx, keys[i]) }})
		}
		return sub.Screen(p.Ctx, menu)
	})
}

// edit is one key: a yes/no key turned over, a value asked, or a list's
// screen.
func (r *runner) edit(ctx context.Context, key string) error {
	cfg := r.o.Config
	if field, ok := toggles[key]; ok {
		to := !*field(cfg)
		return r.save(ctx, key, form.Form{}, fmt.Sprintf(askSaveValue, key, to), func(c *config.Config) { *field(c) = to })
	}
	var entry string
	switch key {
	case "sshPort":
		f := &form.Text{Title: fmt.Sprintf(askPort, cfg.SshPort), Default: strconv.Itoa(cfg.SshPort), Value: &entry, Validate: func(s string) error {
			if !isPort(s) {
				return errors.New(badPort)
			}
			return nil
		}}
		return r.save(ctx, key, one(f), fmt.Sprintf(askSave, key), func(c *config.Config) { c.SshPort, _ = strconv.Atoi(entry) })
	case config.RootLoginKey:
		// Typed, and checked against sshd's four values, as a syslog
		// server's protocol is (design-root-login-key.md, decision 7 (a)).
		// Enter keeps the value hardn.yml asks; with none, a value is typed.
		f := &form.Text{Title: askRoot, Value: &entry, Validate: func(s string) error {
			if !config.RootLogin(s).Valid() {
				return errors.New(badRoot)
			}
			return nil
		}}
		if now, ok := cfg.RootLoginAsked(); ok {
			f.Title, f.Default = fmt.Sprintf(askRootNow, now), string(now)
		}
		return r.save(ctx, key, one(f), fmt.Sprintf(askSave, key), func(c *config.Config) { _ = c.SetRootLogin(config.RootLogin(entry)) })
	case "confirmTimeout":
		f := &form.Text{Title: fmt.Sprintf(askTimeout, short(revert.DefaultTimeout.String())), Value: &entry, Validate: func(s string) error {
			if s == "" {
				return nil
			}
			d, err := revert.ParseTimeout(s)
			if err == nil {
				_, err = revert.ResolveTimeout(nil, &d)
			}
			if err != nil {
				return fmt.Errorf(badTimeout, short(revert.MinTimeout.String()))
			}
			return nil
		}}
		return r.save(ctx, key, one(f), fmt.Sprintf(askSave, key), func(c *config.Config) { c.ConfirmTimeout = entry })
	}
	return r.list(ctx, key)
}

// one is a form of one field.
func one(f form.Field) form.Form { return form.Form{Fields: []form.Field{f}} }

// short is a duration's text without its zero units: "3m0s" is "3m".
func short(d string) string {
	if strings.HasSuffix(d, "m0s") {
		d = strings.TrimSuffix(d, "0s")
	}
	return d
}

// isPort reports whether s is a port, 1 to 65535, in digits alone.
func isPort(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == s
}

// save runs one key's change through the flow: the form, each answer
// checked; the plan, the save of key alone from a copy of hardn.yml edited
// by set; the question; the save. Once saved it says where the key acts,
// and decision 13's line for syslogServers; a checkReleases saved drops
// the release question's mark (version.Asker.Forget). A save of users
// saves the deprecated keys it empties too (setUsers).
func (r *runner) save(ctx context.Context, key string, f form.Form, question string, set func(*config.Config)) error {
	cfg := r.o.Config
	keys := []string{key}
	if key == config.UsersKey {
		keys = append(keys, oldUserKeys(cfg)...)
	}
	r.saved = false
	listenWas, _ := cfg.ListenAsked()
	var listenNow []netip.Addr
	err := r.s.Change(ctx, screenkit.Change{
		Step: screen.ConfigStep(key),
		Flow: flow.Flow{Form: f, Confirm: func(flow.Plan) flow.Confirm { return flow.Confirm{Question: question} }},
		Controls: func(edited *config.Config) []engine.Control {
			set(edited)
			listenNow, _ = edited.ListenAsked()
			return []engine.Control{saveControl{keys: keys}}
		},
	})
	if !r.saved {
		return err
	}
	if key == "checkReleases" {
		// Either way, the key is the person's from now on: a false the
		// release question wrote is not asked about again.
		_ = (&version.Asker{System: r.o.System, Now: r.o.Now}).Forget(ctx)
	}
	var msgs component.Messages
	line := acts[key]
	if key == config.ListenAddressKey {
		line = listenActs(listenWas, listenNow)
	}
	if line != "" {
		msgs = append(msgs, component.Message{Text: line})
	}
	if key == "syslogServers" {
		if note := r.note(ctx, cfg); note != "" {
			msgs = append(msgs, component.Message{Kind: component.MessageWarn, Text: note})
		}
	}
	if len(msgs) == 0 {
		return err
	}
	if werr := r.s.Say(msgs)(); err == nil {
		err = werr
	}
	return err
}

// ran records whether a change saved hardn.yml, then gives the run on.
func (r *runner) ran(run output.Run) {
	r.saved = run.Mode == output.ModeApply && run.Result != nil && run.Err == nil && !run.Declined && !run.Result.Nothing
	if r.o.Ran != nil {
		r.o.Ran(run)
	}
}

// list is a list key's screen: its entries, Add and Remove, until the user
// goes back, a sub-menu (nav.Prompter.Sub); one entry a save.
func (r *runner) list(ctx context.Context, key string) error {
	p := r.o.Prompter
	return p.Sub(func() nav.Screen {
		cfg := r.o.Config
		v := screen.ConfigList{Key: key, Entries: entries(cfg, key)}
		switch key {
		case "syslogServers":
			v.Note = r.note(ctx, cfg)
		case config.UsersKey:
			v.Keys = slices.ContainsFunc(cfg.UserList(), func(u config.User) bool { return len(u.SshKeys) > 0 })
		}
		sub := v.SubMenu()
		menu := nav.Menu{Exit: sub.Menu.Exit}
		for _, it := range sub.Menu.Items {
			action := func() error { return r.add(ctx, key) }
			switch {
			case it.Key == screen.ConfigListRemove:
				action = func() error { return r.remove(ctx, key, v.Entries) }
			case key == config.UsersKey && it.Key == screen.ConfigListAddKey:
				action = func() error { return r.addKey(ctx, v.Entries) }
			case key == config.UsersKey && it.Key == screen.ConfigListRemoveKey:
				action = func() error { return r.removeKey(ctx) }
			case it.Key == screen.ConfigListChange:
				action = func() error { return r.changeSyslog(ctx, v.Entries) }
			}
			menu.Options = append(menu.Options, nav.Option{Item: it, Action: action})
		}
		return sub.Screen(p.Ctx, menu)
	})
}

// entries are key's list as its screen shows it, each of the file's words
// made safe: a server; a syslog server with its port and protocol; a user
// with their keys counted, and adminNoPassword where their entry sets it.
func entries(cfg *config.Config, key string) []string {
	var out []string
	switch key {
	case config.UsersKey:
		for _, u := range cfg.UserList() {
			out = append(out, logview.Safe(u.Name)+", "+userAbout(u))
		}
	case "ntpServers":
		for _, s := range cfg.NTPServers {
			out = append(out, logview.Safe(s))
		}
	case config.ListenAddressKey:
		for _, s := range cfg.SshListenAddress {
			out = append(out, logview.Safe(s))
		}
	case "syslogServers":
		for _, s := range cfg.SyslogServers {
			proto, port := s.Protocol, s.Port
			if proto == "" {
				proto = config.LogTCP
			}
			if port == 0 {
				port = defaultPort(proto)
			}
			out = append(out, logview.Safe(fmt.Sprintf("%s:%d %s", s.Server, port, strings.ToUpper(proto))))
		}
	}
	return out
}

// defaultPort is a syslog server's port where none is given.
func defaultPort(proto string) int {
	if proto == config.LogTLS {
		return config.LogPortTLS
	}
	return config.LogPort
}

// remove is a list's Remove: the entry picked by number, then the save.
func (r *runner) remove(ctx context.Context, key string, shown []string) error {
	title := pickServer
	switch key {
	case config.UsersKey:
		title = pickUser
	case config.ListenAddressKey:
		title = pickListen
	}
	opts := make([]form.Option[int], len(shown))
	for i, e := range shown {
		opts[i] = form.Option[int]{Label: e, Value: i}
	}
	var gone int
	f := &form.Select[int]{Title: title, Options: opts, Value: &gone}
	return r.save(ctx, key, one(f), fmt.Sprintf(askSave, key), func(c *config.Config) {
		switch key {
		case config.UsersKey:
			setUsers(c, slices.Delete(c.UserList(), gone, gone+1))
		case "ntpServers":
			c.NTPServers = slices.Delete(slices.Clone(c.NTPServers), gone, gone+1)
		case "syslogServers":
			c.SyslogServers = slices.Delete(slices.Clone(c.SyslogServers), gone, gone+1)
		case config.ListenAddressKey:
			// The last one removed leaves the key with none: nothing asked.
			_ = c.SetListen(slices.Delete(c.SshListenAddress.Addrs(), gone, gone+1))
		}
	})
}

// add is a list's Add: one entry asked and checked, the whole list with it
// by the key's own check, then the save.
func (r *runner) add(ctx context.Context, key string) error {
	cfg := r.o.Config
	question := fmt.Sprintf(askSave, key)
	var entry string
	switch key {
	case config.UsersKey:
		f := &form.Text{Title: askUser, Value: &entry, Validate: func(s string) error {
			switch err := usersctl.CheckNameForm(s); {
			case err != nil:
				return errors.New(strings.TrimSuffix(screenkit.RefusalWords(err), "."))
			case s == "root":
				return errors.New(rootUser)
			case slices.ContainsFunc(cfg.UserList(), func(u config.User) bool { return u.Name == s }):
				return nav.Warn(fmt.Sprintf(sameUser, s))
			}
			return nil
		}}
		return r.save(ctx, key, one(f), question, func(c *config.Config) { setUsers(c, append(c.UserList(), config.User{Name: entry})) })
	case "ntpServers":
		f := &form.Text{Title: askNTP, Value: &entry, Validate: func(s string) error {
			if err := checkHost(s); err != nil {
				return err
			}
			_, err := append(slices.Clone(cfg.NTPServers), s).Resolve()
			return words(err, config.ErrNTPServers, len(cfg.NTPServers)+1)
		}}
		return r.save(ctx, key, one(f), question, func(c *config.Config) { c.NTPServers = append(slices.Clone(c.NTPServers), entry) })
	case config.ListenAddressKey:
		// One bare address, as the key takes it (config.ParseListenAddress),
		// and the list with it by the key's own check: none twice, none
		// beside the 0.0.0.0 or :: that holds it.
		with := func(s string) ([]netip.Addr, error) {
			a, err := config.ParseListenAddress(strings.TrimSpace(s))
			if err != nil {
				return nil, err
			}
			list := append(cfg.SshListenAddress.Addrs(), a)
			return list, new(config.Config).SetListen(list)
		}
		f := &form.Text{Title: askListen, Value: &entry, Validate: func(s string) error {
			if _, err := with(s); err != nil {
				why := strings.TrimSuffix(err.Error(), ": "+config.ErrListenAddress.Error())
				return errors.New(strings.TrimPrefix(why, "config: "+config.ListenAddressKey+": "))
			}
			return nil
		}}
		return r.save(ctx, key, one(f), question, func(c *config.Config) {
			if list, err := with(entry); err == nil {
				_ = c.SetListen(list)
			}
		})
	}
	return r.addSyslog(ctx)
}

// setUsers makes list c's users. Where users had no entry and the
// deprecated username is set, list starts from that user (Config.UserList),
// so the edit carries the user over: username, sshKeys and adminNoPassword
// are emptied and the file ends with users alone
// (_internal/docs/engineering/engine/design-users-list.md, "Built"). Otherwise the old keys were
// carried to no one, and stay as written.
func setUsers(c *config.Config, list config.Users) {
	if list == nil {
		list = config.Users{}
	}
	if c.OldUser() != "" {
		c.Username, c.SshKeys, c.AdminNoPassword = "", nil, false
	}
	c.Users = list
}

// oldUserKeys are the deprecated keys cfg gives a value, which a save of
// users empties (setUsers): none where their user is not carried over.
func oldUserKeys(cfg *config.Config) []string {
	if cfg.OldUser() == "" {
		return nil
	}
	keys := []string{"username"}
	if len(cfg.SshKeys) > 0 {
		keys = append(keys, "sshKeys")
	}
	if cfg.AdminNoPassword {
		keys = append(keys, "adminNoPassword")
	}
	return keys
}

// addKey is users' Add key: the user picked by number, where there is more
// than one; the key asked, refused where it is no public key or the user
// has it; then the save.
func (r *runner) addKey(ctx context.Context, shown []string) error {
	cfg := r.o.Config
	opts := make([]form.Option[int], len(shown))
	for i, e := range shown {
		opts[i] = form.Option[int]{Label: e, Value: i}
	}
	var at int
	var entry string
	f := form.Form{Fields: []form.Field{
		&form.Select[int]{Title: pickKeyUser, Options: opts, Value: &at},
		&form.Text{Title: askKey, Value: &entry, Validate: func(s string) error {
			k, err := authkeys.ParsePublic(s)
			if err != nil {
				return errors.New(badKey)
			}
			u := cfg.UserList()[at]
			for _, line := range u.SshKeys {
				if o, err := authkeys.ParsePublic(line); err == nil && o.Same(k) {
					return nav.Warn(fmt.Sprintf(sameKey, logview.Safe(u.Name)))
				}
			}
			return nil
		}},
	}}
	if len(shown) == 1 {
		f.Fields = f.Fields[1:] // the one user
	}
	return r.save(ctx, config.UsersKey, f, fmt.Sprintf(askSave, config.UsersKey), func(c *config.Config) {
		list := c.UserList()
		list[at].SshKeys = append(slices.Clone(list[at].SshKeys), entry)
		setUsers(c, list)
	})
}

// removeKey is users' Remove key: every user's keys, each with its user,
// type, comment and fingerprint, never the key; one picked by number, then
// the save.
func (r *runner) removeKey(ctx context.Context) error {
	type place struct{ user, key int }
	var opts []form.Option[place]
	for i, u := range r.o.Config.UserList() {
		for j, line := range u.SshKeys {
			about := notValid
			if k, err := authkeys.ParsePublic(line); err == nil {
				about = strings.Join(strings.Fields(k.Type+" "+k.Comment+" "+k.Fingerprint), " ")
			}
			opts = append(opts, form.Option[place]{Label: logview.Safe(u.Name + ": " + about), Value: place{i, j}})
		}
	}
	var gone place
	f := &form.Select[place]{Title: pickKey, Options: opts, Value: &gone}
	return r.save(ctx, config.UsersKey, one(f), fmt.Sprintf(askSave, config.UsersKey), func(c *config.Config) {
		list := c.UserList()
		list[gone.user].SshKeys = slices.Delete(slices.Clone(list[gone.user].SshKeys), gone.key, gone.key+1)
		setUsers(c, list)
	})
}

// addSyslog is syslogServers' Add: the address, the protocol [tcp], the
// port [514, or 6514 for tls] and, for tls, the CA file; each checked as it
// is typed, the whole list with the new block by SyslogServers.Resolve at
// the last field. The block written holds only what differs from the
// defaults.
func (r *runner) addSyslog(ctx context.Context) error {
	cfg := r.o.Config
	var server, proto, port, ca string
	block := func() config.SyslogServer {
		b := config.SyslogServer{Server: server, CAFile: ca}
		if proto != config.LogTCP {
			b.Protocol = proto
		}
		if n, _ := strconv.Atoi(port); n != defaultPort(proto) {
			b.Port = n
		}
		return b
	}
	whole := func() error {
		_, err := append(slices.Clone(cfg.SyslogServers), block()).Resolve()
		return words(err, config.ErrSyslogServers, len(cfg.SyslogServers)+1)
	}
	tls := func() bool { return proto == config.LogTLS }
	f := form.Form{Fields: []form.Field{
		&form.Text{Title: askSyslog, Value: &server, Validate: checkHost},
		&form.Text{Title: askProto, Default: config.LogTCP, Value: &proto, Validate: func(s string) error {
			switch s {
			case config.LogUDP, config.LogTCP:
				return nil
			case config.LogTLS:
				if _, isAddr, _ := config.ResolveHost(server); isAddr {
					return errors.New("TLS needs the server's name, as its certificate has it")
				}
				return nil
			}
			return errors.New(badProto)
		}},
		&form.Text{TitleFunc: func() string { return fmt.Sprintf(askLogPort, defaultPort(proto)) }, Value: &port, Validate: func(s string) error {
			if s == "" {
				s = strconv.Itoa(defaultPort(proto))
			}
			if !isPort(s) {
				return errors.New(badPort)
			}
			if tls() {
				return nil // the CA file is asked next, and the list checked there
			}
			was := port
			port = s
			defer func() { port = was }()
			return whole()
		}},
		&form.Text{Title: askCAFile, Value: &ca, Skip: func() bool { return !tls() }, Validate: func(s string) error {
			was := ca
			ca = s
			defer func() { ca = was }()
			return whole()
		}},
	}}
	return r.save(ctx, "syslogServers", f, fmt.Sprintf(askSave, "syslogServers"), func(c *config.Config) {
		if !tls() {
			ca = ""
		}
		c.SyslogServers = append(slices.Clone(c.SyslogServers), block())
	})
}

// changeSyslog is syslogServers' Change protocol: the server picked by
// number, as Remove picks it; its protocol [the current]; the port
// [the new protocol's default] only where the protocol changed and the
// server's port was the old protocol's default or unset, an explicit other
// port kept as it is; for tls, the CA file. The whole list, the server's
// block changed in place, is checked by SyslogServers.Resolve at the last
// field asked. Only that block changes; the same protocol changes nothing.
func (r *runner) changeSyslog(ctx context.Context, shown []string) error {
	cfg := r.o.Config
	opts := make([]form.Option[int], len(shown))
	for i, e := range shown {
		opts[i] = form.Option[int]{Label: e, Value: i}
	}
	var at int
	var proto, port, ca string
	old := func() config.SyslogServer { return cfg.SyslogServers[at] }
	oldProto := func() string {
		if p := old().Protocol; p != "" {
			return p
		}
		return config.LogTCP
	}
	cur := func() string { // Enter keeps the protocol
		if proto == "" {
			return oldProto()
		}
		return proto
	}
	changed := func() bool { return cur() != oldProto() }
	followsDefault := func() bool { p := old().Port; return p == 0 || p == defaultPort(oldProto()) }
	tls := func() bool { return cur() == config.LogTLS }
	block := func() config.SyslogServer {
		b := old()
		if !changed() {
			return b
		}
		b.Protocol, b.CAFile = "", ""
		if cur() != config.LogTCP {
			b.Protocol = cur()
		}
		if tls() {
			b.CAFile = ca
		}
		if followsDefault() {
			b.Port = 0
			if n, _ := strconv.Atoi(port); port != "" && n != defaultPort(cur()) {
				b.Port = n
			}
		}
		return b
	}
	whole := func() error {
		l := slices.Clone(cfg.SyslogServers)
		l[at] = block()
		_, err := l.Resolve()
		return words(err, config.ErrSyslogServers, at+1)
	}
	f := form.Form{Fields: []form.Field{
		&form.Select[int]{Title: pickChange, Options: opts, Value: &at},
		&form.Text{TitleFunc: func() string { return fmt.Sprintf(askNewProto, oldProto()) }, Value: &proto, Validate: func(s string) error {
			if s == "" {
				s = oldProto()
			}
			switch s {
			case config.LogUDP, config.LogTCP, config.LogTLS:
			default:
				return errors.New(badProto)
			}
			was := proto
			proto = s
			defer func() { proto = was }()
			if s == config.LogTLS && changed() {
				if _, isAddr, _ := config.ResolveHost(old().Server); isAddr {
					return errors.New("TLS needs the server's name, as its certificate has it")
				}
				return nil // the port or the CA file is asked next
			}
			if changed() && followsDefault() {
				return nil // the port is asked next
			}
			return whole()
		}},
		&form.Text{TitleFunc: func() string { return fmt.Sprintf(askLogPort, defaultPort(cur())) }, Value: &port,
			Skip: func() bool { return !changed() || !followsDefault() }, Validate: func(s string) error {
				if s == "" {
					s = strconv.Itoa(defaultPort(cur()))
				}
				if !isPort(s) {
					return errors.New(badPort)
				}
				if tls() {
					return nil // the CA file is asked next, and the list checked there
				}
				was := port
				port = s
				defer func() { port = was }()
				return whole()
			}},
		&form.Text{Title: askCAFile, Value: &ca, Skip: func() bool { return !tls() || !changed() }, Validate: func(s string) error {
			was := ca
			ca = s
			defer func() { ca = was }()
			return whole()
		}},
	}}
	return r.save(ctx, "syslogServers", f, fmt.Sprintf(askSave, "syslogServers"), func(c *config.Config) {
		l := slices.Clone(c.SyslogServers)
		l[at] = block()
		c.SyslogServers = l
	})
}

// checkHost refuses a server that is not an IPv4 address or a host name, an
// IPv6 address in its own words.
func checkHost(s string) error {
	switch _, _, err := config.ResolveHost(s); {
	case errors.Is(err, config.ErrHostIPv6):
		return errors.New(badIPv6)
	case err != nil:
		return errors.New(badHost)
	}
	return nil
}

// words is a list's refusal (NTPServers.Resolve's, SyslogServers.Resolve's)
// as a field says it: config's own words for what is not valid, without the
// sentinel's. The entry's number goes only where the entry is the one typed,
// the list's entry typed ("server 2: tls needs caFile" is "TLS needs
// caFile"); a fault of an entry the file already holds keeps its number
// ("Server 1: tls needs caFile"), so that it does not read as the typed
// one's. nil for nil.
func words(err, sentinel error, typed int) error {
	if err == nil {
		return nil
	}
	why := strings.TrimPrefix(err.Error(), sentinel.Error()+": ")
	if rest, ok := strings.CutPrefix(why, fmt.Sprintf("server %d: ", typed)); ok {
		why = rest
	}
	switch {
	case strings.HasPrefix(why, "tls "):
		why = "TLS " + strings.TrimPrefix(why, "tls ")
	case !strings.HasPrefix(why, "caFile"):
		why = strings.ToUpper(why[:1]) + why[1:]
	}
	return errors.New(why)
}
