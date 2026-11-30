package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/backup"
	"github.com/abbott/hardn/pkg/host/reload"
	"github.com/abbott/hardn/pkg/host/revert"
	"github.com/abbott/hardn/pkg/host/revert/plans"
	"github.com/abbott/hardn/pkg/host/sshd"
	"github.com/abbott/hardn/pkg/host/sshd/migrate"
	"github.com/abbott/hardn/pkg/host/sudoers"
)

func setupMigrate(fs *flag.FlagSet) func(context.Context, *driver) error {
	o := lockoutFlags(fs)
	apply := fs.Bool("apply", false, "carry the migration out under confirm-or-revert (without it: plan and check only)")
	configFile := fs.String("config-file", "", "the sshConfigFile a v0.3.x hardn.yml named, if any")
	return func(ctx context.Context, d *driver) error {
		o.planOnly = o.planOnly || !*apply
		return d.lockoutCommand(ctx, o, func(b base) (lockout, error) { return d.planMigrate(ctx, b, *configFile) })
	}
}

// planMigrate plans the migration of the legacy SSH files into
// 00-hardn.conf (_internal/docs/engineering/safety/sshd-migrate.md §6, the engine's order): Find,
// PlanFor, Check (sshd.Validate and the login-path comparison over a copy)
// and the reload's plan, all before anything changes. Once reloaded, sshd
// -T must show what Check showed of the copy (sameEffective). The
// rollback's reload is migrate.Plan.Rollback: the listeners that accept
// connections now, Plan.Listening.All (on a socket host, ssh.socket's),
// with the socket drop-ins the plan removes named as restored. It is
// planned now too (Plan.CheckRollback), so that a migration whose rollback
// could not give the socket back what it is configured for (listen.conf
// never in effect, D9) is refused before anything changes; and a listener
// change is refused where what is configured is not what is bound
// (inEffect).
func (d *driver) planMigrate(ctx context.Context, b base, configFile string) (lockout, error) {
	lc := lockout{base: b, summary: "legacy hardn SSH files migrated into 00-hardn.conf"}
	found, err := migrate.Find(ctx, d.sys, migrate.FindRequest{ConfigFile: configFile})
	if err != nil {
		return lc, err
	}
	for _, a := range found.Artifacts {
		d.say("legacy: %v (%v) %s", a.Kind, a.Gen, a.Path)
	}
	for _, l := range found.Left {
		d.say("left as it is: %s: %s", l.Path, l.Why)
	}
	plan, err := migrate.PlanFor(migrate.Input{Found: found, SSH: b.facts.SSH, Platform: b.facts.Platform, Before: b.before})
	if err != nil || plan.Empty() {
		return lc, err
	}
	for _, op := range plan.Ops {
		d.say("step %v %s: %s", op.Kind, op.Path, op.Note)
	}
	for _, c := range plan.Dropped {
		d.say("dropped %s:%d %q: %s", c.File, c.Line, c.Text, c.Why)
	}
	opts := migrate.Options{RunDir: b.runDir, Binary: b.binary}
	after, findings, err := migrate.Check(ctx, d.sys, plan, opts)
	if err != nil {
		return lc, err
	}
	d.sayEffective("migrated (a copy)", after, findings)
	drops, err := d.socketDropIns(ctx, b)
	if err != nil {
		return lc, err
	}
	rp, err := reload.PlanFor(reload.Input{SSH: b.facts.SSH, Change: plan.Reload(after), DropIns: plan.SocketDropIns(drops)})
	if err != nil {
		return lc, err
	}
	// The rollback's reload, over the drop-ins as they are now: what its
	// restore gives back (listen.conf among them).
	rb := plan.Rollback()
	if err := plan.CheckRollback(drops); err != nil {
		return lc, err
	}
	if rp.Listen {
		if err := d.inEffect(ctx, b, plan.Listening.All); err != nil {
			return lc, err
		}
	}
	if err := d.checkFree(ctx, rp); err != nil {
		return lc, err
	}
	lc.adds = rp.Adds
	if lc.ufw, err = d.planUFW(ctx, b, plan.Listening, ufwKeep, portsOf(rp.Adds)); err != nil {
		return lc, err
	}
	var paths []string
	for _, s := range plan.Sources {
		paths = append(paths, s.Path)
	}
	lc.files = &files{
		paths: paths, keywords: rb.Keywords, restored: rb.After, socketDropIns: rb.RestoredDropIns, reload: rp,
		write: func(ctx context.Context, run *backup.Run) (reload.Plan, error) {
			opts.Backup = run
			rep, err := migrate.Apply(ctx, d.sys, plan, opts)
			if err != nil {
				return reload.Plan{}, err
			}
			drops, err := d.socketDropIns(ctx, b)
			if err != nil {
				return reload.Plan{}, err
			}
			return reload.PlanFor(reload.Input{SSH: b.facts.SSH, Change: plan.Reload(rep.After), DropIns: drops})
		},
		want: func(_ context.Context, got sshd.Effective) error { return sameEffective(after, got) },
	}
	return lc, nil
}

// inEffect refuses a listener change on a host whose configured
// listeners, configured, are not the ones that accept connections now
// (reload.CheckInEffect: one of them not bound, or none of them the one
// the applying session is connected to): the reload would drop what is
// bound but not configured, and the rollback would not bring it back. A
// remote session whose connection is not established fails it, closed; a
// console session has no port to keep.
func (d *driver) inEffect(ctx context.Context, b base, configured []sshd.Listener) error {
	var server netip.AddrPort
	if b.session.Remote {
		c, err := revert.ParseConn(b.session.Conn)
		if err != nil {
			return fmt.Errorf("the port this session is connected to is not established (%v), so the change cannot be shown to keep it: %w", err, reload.ErrNotInEffect)
		}
		server = c.Server
	}
	return reload.CheckInEffect(ctx, d.sys, b.facts.SSH.Mode, configured, server)
}

// sameEffective checks that sshd -T after the reload shows what
// migrate.Check showed of the migrated copy: the lockout-relevant settings,
// the Port set and sshd's listeners. An Unknown on either side is not a
// pass.
func sameEffective(want, got sshd.Effective) error {
	var bad []string
	for _, s := range []struct {
		kw        string
		want, got sshd.Setting
	}{
		{"permitrootlogin", want.PermitRootLogin, got.PermitRootLogin},
		{"passwordauthentication", want.PasswordAuthentication, got.PasswordAuthentication},
		{"kbdinteractiveauthentication", want.KbdInteractiveAuthentication, got.KbdInteractiveAuthentication},
		{"pubkeyauthentication", want.PubkeyAuthentication, got.PubkeyAuthentication},
	} {
		if !s.want.Known || !s.got.Known || s.want.Value != s.got.Value {
			bad = append(bad, fmt.Sprintf("%s %q (known %v), migrated copy %q (known %v)", s.kw, s.got.Value, s.got.Known, s.want.Value, s.want.Known))
		}
	}
	if !want.Port.Known || !got.Port.Known || !sameStrings(want.Port.Values, got.Port.Values) {
		bad = append(bad, fmt.Sprintf("port %v (known %v), migrated copy %v (known %v)", got.Port.Values, got.Port.Known, want.Port.Values, want.Port.Known))
	}
	str := func(ls []sshd.Listener) []string {
		var out []string
		for _, l := range ls {
			out = append(out, l.String())
		}
		return out
	}
	if !got.Listeners.Known || !sameStrings(str(want.Listeners.SSHD), str(got.Listeners.SSHD)) {
		bad = append(bad, fmt.Sprintf("listeners %v (known %v), migrated copy %v", got.Listeners.SSHD, got.Listeners.Known, want.Listeners.SSHD))
	}
	if len(bad) > 0 {
		return fmt.Errorf("sshd -T does not show the migrated configuration: %s", strings.Join(bad, "; "))
	}
	return nil
}

// sameStrings reports whether a and b hold the same values, in any order.
func sameStrings(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

func setupSudoers(fs *flag.FlagSet) func(context.Context, *driver) error {
	user := fs.String("user", "", "the user to grant, such as alice")
	grant := fs.String("grant", "nopasswd", "nopasswd, password, or none (remove hardn's files for the user)")
	vars := fs.String("env", "", "variables to keep, comma-separated, such as HARDN_CONFIG (sudo env_keep, doas setenv)")
	tool := fs.String("tool", "", "sudo or doas when both are installed (default: the one installed)")
	o := lockoutFlags(fs)
	return func(ctx context.Context, d *driver) error {
		pol := sudoers.Policy{User: *user}
		switch *grant {
		case "nopasswd":
			pol.Grant = sudoers.GrantNoPassword
		case "password":
			pol.Grant = sudoers.GrantPassword
		case "none":
			pol.Grant = sudoers.GrantNone
		default:
			return fmt.Errorf("--grant %q: nopasswd, password or none: %w", *grant, errUsage)
		}
		if *vars != "" {
			pol.Env = strings.Split(*vars, ",")
		}
		want := sudoers.ToolUnknown
		switch *tool {
		case "":
		case "sudo":
			want = sudoers.ToolSudo
		case "doas":
			want = sudoers.ToolDoas
		default:
			return fmt.Errorf("--tool %q: sudo or doas: %w", *tool, errUsage)
		}
		if *user == "" {
			return fmt.Errorf("--user is required: %w", errUsage)
		}
		return d.sudoers(ctx, pol, want, o)
	}
}

// sudoers grants pol through the tool detect's facts name (sudoers.Choose):
// the whole configuration and each candidate are checked first (visudo -c,
// visudo -cf on a copy, doas -C), every file it writes or removes is backed
// up, and a failed check after the write puts the old files back
// (sudoers.Apply). It is journalled as one plan step (plans.Sudoers),
// recorded before Apply, so that `hardn rollback <id>` undoes it with
// sudoers.Rollback, which puts back only a file that holds what the plan
// wrote. A plan with a lockout-risk change (a grant removed, or one that
// asks for a password, sudoers.RiskLockout) is a lockout-risk change under
// confirm-or-revert, with its boot unit, under the run lock (revert.LockRun)
// as apply's: the timer runs `hardn rollback <id>` unless a new SSH
// connection confirms, which also shows that elevation still works there.
// Any other is journalled without a timer and cleared once applied
// (revert.Done). A failure after Arm rolls it back at once; when Apply
// refused before it wrote anything, the plan step leaves the journal
// first, so that the rollback only ends the change.
func (d *driver) sudoers(ctx context.Context, pol sudoers.Policy, want sudoers.Tool, o *lockoutOpts) error {
	f, err := d.detect(ctx, d.sys)
	if err != nil {
		return err
	}
	c := sudoers.Choose(f, want)
	d.say("elevation: %v (flavour %v)", c.Tool, c.Flavor)
	if c.Err != nil {
		return c.Err
	}
	st, err := sudoers.Read(ctx, d.sys, c, []string{pol.User})
	if err != nil {
		return err
	}
	plan, err := sudoers.PlanFor(st, []sudoers.Policy{pol})
	if err != nil {
		return err
	}
	for _, ch := range plan.Changes {
		verb := "write"
		if ch.Remove {
			verb = "remove"
		}
		check := "the whole configuration, checked after the change"
		if len(ch.Check) > 0 {
			check = host.FormatArgv(ch.Check)
		}
		d.say("plan: %s %s (%v, risk %v); checked with %s", verb, ch.Path, ch.Mode, ch.Risk, check)
	}
	for _, fd := range plan.Findings {
		d.say("finding %v: %s:%d %s", fd.Kind, fd.File, fd.Line, fd.Detail)
	}
	lockout := slices.ContainsFunc(plan.Changes, func(ch sudoers.Change) bool { return ch.Risk == sudoers.RiskLockout })
	var boot bootStep
	if lockout && len(plan.Changes) > 0 {
		if boot, err = d.planBoot(ctx, f.Init, o.hardn); err != nil {
			return fmt.Errorf("refused before anything changed: %w", err)
		}
		d.sayBoot(boot)
	}
	switch {
	case len(plan.Changes) == 0:
		d.say("nothing to change")
		return nil
	case o.planOnly:
		d.say("--plan-only: nothing changed")
		return nil
	}
	summary := fmt.Sprintf("%v rules for %s: grant %v", c.Tool, pol.User, pol.Grant)
	if len(pol.Env) > 0 {
		summary += ", keep " + strings.Join(pol.Env, " ")
	}
	step, err := plans.Sudoers(plan, summary)
	if err != nil {
		return fmt.Errorf("refused before anything changed: %w", err)
	}
	opts := d.revertOptions(o.hardn)
	j := revert.Journal{ID: revert.NewID(d.now()), Risk: revert.RiskOther, Summary: summary}
	if lockout {
		// The run lock, as apply holds it for the other lockout-risk
		// changes (engine-boot.md §2.10), from before the boot unit's
		// install to the last write: `hardn rollback --boot`, run by hand
		// between the install and Arm, would find nothing journalled and
		// remove the unit.
		unlock, err := revert.LockRun(ctx, d.sys, opts, "p2drive, change "+j.ID)
		if err != nil {
			return fmt.Errorf("not applied: %w", err)
		}
		defer func() { _ = unlock() }()
	}
	runDir := path.Join(runRoot, j.ID)
	if err := d.sys.MkdirAll(ctx, runDir, 0o700); err != nil {
		return err
	}
	defer d.end(ctx, base{runDir: runDir})
	run, err := backup.Open(d.sys, backup.Settings{Path: o.backupPath, Enabled: true}, j.ID)
	if err != nil {
		return fmt.Errorf("not applied: %w", err)
	}
	if lockout {
		if j, err = d.lockoutJournal(ctx, j, o); err != nil {
			return err
		}
		if err := d.ensureBoot(ctx, boot, runDir, run, opts); err != nil {
			return err
		}
	}
	if j, err = revert.Arm(ctx, d.sys, j, f.Init, opts); err != nil {
		return fmt.Errorf("not applied: %w", err)
	}
	fail := func(step string, err error) error { return d.rollBack(ctx, j.ID, opts, step, err) }
	// Write-ahead: the plan step before any file changes. Rollback undoes
	// only what holds the plan's content, so it is harmless if Apply never
	// wrote.
	j.Undo = []revert.Step{step}
	if err := revert.Record(ctx, d.sys, j, opts); err != nil {
		return fail("journal the sudoers plan", err)
	}
	for _, ch := range plan.Changes {
		r, err := run.Backup(ctx, ch.Path, backup.RollbackRequired)
		if err != nil {
			return fail("backup of "+ch.Path, err)
		}
		d.say("backup %d: %s (%s) in %s", r.Entry.Seq, ch.Path, r.Entry.Kind, run.Dir())
	}
	res, err := sudoers.Apply(ctx, d.sys, plan, sudoers.Options{RunDir: runDir})
	if res.Cleanup != nil {
		d.say("the copies were not all removed: %v", res.Cleanup)
	}
	switch {
	case err != nil && len(res.Installed) == 0 && !res.Restored && !errors.Is(err, sudoers.ErrNotRestored):
		// Apply refused before it wrote anything (a configuration visudo
		// rejects already, a file changed since Read, Ctrl-C): the plan's
		// inverse is not needed, and would fail on the same cause, leaving
		// the rollback unfinished. It leaves the journal first, under a
		// context of its own; the rollback then only ends the change.
		j.Undo = nil
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), journalTimeout)
		rerr := revert.Record(rctx, d.sys, j, opts)
		cancel()
		return fail("sudoers", errors.Join(err, rerr))
	case err != nil && res.Restored:
		return fail("sudoers", fmt.Errorf("%w (the old files are back and checked)", err))
	case err != nil:
		return fail("sudoers", fmt.Errorf("%w; the backups are in %s", err, run.Dir()))
	}
	// sudo -n cannot ask a password, so it fails under a password grant
	// [unverified: sudo(8) -n]: there, a command that asks is the check.
	check := "`sudo -n true` (`doas -n true` on Alpine)"
	if pol.Grant == sudoers.GrantPassword {
		check = "`sudo -v`, which asks the password (`doas true` on Alpine)"
	}
	var written, removed []string
	for _, ch := range plan.Changes {
		if !slices.Contains(res.Installed, ch.Path) {
			continue
		}
		if ch.Remove {
			removed = append(removed, ch.Path)
		} else {
			written = append(written, ch.Path)
		}
	}
	d.say("written %v, removed %v; check it with `sudo -l -U %s` (or `doas -C`), and as %s, %s", written, removed, pol.User, pol.User, check)
	if !lockout {
		if err := revert.Done(ctx, d.sys, j.ID, opts); err != nil {
			return fail("clear the journal", err)
		}
		return nil
	}
	if j, err = revert.MarkApplied(ctx, d.sys, j.ID, opts); err != nil {
		return fail("mark applied", err)
	}
	d.say("change %s applied; it is rolled back at %s unless confirmed.", j.ID, j.Deadline().Format(time.RFC3339))
	d.say("to keep it: from another machine, open a new SSH connection as %s, check %s or `sudo -l`, and run `sudo %s confirm`.", pol.User, check, o.hardn)
	d.say("to undo it now: sudo %s rollback %s", o.hardn, j.ID)
	return nil
}

// lockoutJournal makes j a lockout-risk change for Arm: the confirm window
// (--timeout), the session applying it (revert.ReadSession), and the hardn
// binary the timer runs (--hardn), whose SHA-256 is printed.
func (d *driver) lockoutJournal(ctx context.Context, j revert.Journal, o *lockoutOpts) (revert.Journal, error) {
	timeout, err := o.window()
	if err != nil {
		return j, err
	}
	j.Risk, j.TimeoutSeconds = revert.RiskLockout, int(timeout/time.Second)
	if j.Session, err = d.session(ctx, d.sys); err != nil {
		d.say("session: %v (only a new SSH connection can confirm)", err)
	}
	d.sayHardn(ctx, o.hardn)
	return j, nil
}
