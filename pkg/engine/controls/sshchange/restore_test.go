package sshchange_test

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/restore"
	"github.com/abbott/hardn/pkg/host/backup"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/revert"
	"github.com/abbott/hardn/pkg/host/revert/plans"
	"github.com/abbott/hardn/pkg/host/sshd"
	"github.com/abbott/hardn/pkg/host/sshd/migrate"
	"github.com/abbott/hardn/pkg/host/sudoers"
	"github.com/abbott/hardn/pkg/output"
	"github.com/abbott/hardn/pkg/screens/screenkit"
)

const runID = "20261102T080000Z-0a0b0c0d"

// hold gives v a backup run whose 00-hardn.conf is data, "" for none there
// before, taken as the engine takes one.
func (v *vm) hold(data string) *vm {
	v.t.Helper()
	ctx := context.Background()
	now, there := v.f.Entry(sshd.HardnDropIn)
	if data == "" {
		_ = v.f.Remove(ctx, sshd.HardnDropIn)
	} else {
		v.f.AddFile(sshd.HardnDropIn, []byte(data), 0o644, 0, 0)
	}
	r, err := backup.Open(v.f, backup.Settings{Path: backup.DefaultPath, Enabled: true}, runID)
	if err != nil {
		v.t.Fatal(err)
	}
	if _, err := r.Backup(ctx, sshd.HardnDropIn, backup.RollbackRequired); err != nil {
		v.t.Fatal(err)
	}
	if there {
		v.f.AddFile(sshd.HardnDropIn, now.Data, 0o644, 0, 0)
	} else {
		_ = v.f.Remove(ctx, sshd.HardnDropIn)
	}
	v.boot()
	return v
}

// restoreOf is the restore of runID on a host of v's, and what it found.
func restoreOf() (restore.Files, *restore.Found) {
	found := &restore.Found{}
	return restore.Files{Dir: backup.DefaultPath, Run: runID, Getenv: sudoGeorge, Found: found}, found
}

// conf is a 00-hardn.conf of hardn's with lines.
func conf(lines ...string) string {
	return "# Managed by hardn.\n# Set by hardn:\n" + strings.Join(lines, "\n") + "\n"
}

// TestRestore: a run's 00-hardn.conf goes back through a lockout-risk plan of
// the file, sshd's reload and the check of sshd -T, on ssh.service, on
// ssh.socket and on Rocky Linux; sshd then shows the run's settings; the
// revert timer's rollback puts back what the restore found.
func TestRestore(t *testing.T) {
	ctx := context.Background()
	for _, tt := range []struct {
		name      string
		host      func(*testing.T) *vm
		now, then string
		shows     string
		title     string
	}{
		{"no file before", debianVM, conf("PermitRootLogin no"), "", "permitrootlogin prohibit-password", "Delete 00-hardn.conf"},
		{"root login off again", debianVM, conf("PasswordAuthentication no"), conf("PermitRootLogin no"), "permitrootlogin no", "Restore 00-hardn.conf"},
		{"the file deleted since", debianVM, "", conf("PermitRootLogin no"), "permitrootlogin no", "Restore 00-hardn.conf"},
		{"the allowed users", debianVM, conf("AllowUsers george"), conf("AllowUsers george alice"), "allowusers alice", "Restore 00-hardn.conf"},
		{"Rocky Linux", rockyVM, conf("PermitRootLogin no"), "", "permitrootlogin prohibit-password", "Delete 00-hardn.conf"},
		{"ssh.socket", func(t *testing.T) *vm {
			v := newVM(t, ubuntu2604(), true, george, alice)
			v.socket = true
			return v
		}, conf("PermitRootLogin no"), "", "permitrootlogin prohibit-password", "Delete 00-hardn.conf"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := tt.host(t)
			if tt.now != "" {
				v.file(sshd.HardnDropIn, tt.now)
			}
			v.hold(tt.then)
			before := snapshot(v)
			c, found := restoreOf()
			e, p := planOn(t, v, c)
			if err := p.Err(); err != nil || p.Risk != engine.RiskLockout {
				t.Fatalf("plan: %v, risk %v", err, p.Risk)
			}
			var titles []string
			for _, ch := range p.Changes {
				if ch.Stage != engine.StageBoot {
					titles = append(titles, ch.Heading())
					if ch.Risk != engine.RiskLockout {
						t.Errorf("%q is %v", ch.Heading(), ch.Risk)
					}
				}
			}
			if len(titles) != 3 || titles[0] != tt.title || !strings.HasPrefix(titles[1], "Reload sshd") || titles[2] != "sshd -T shows the restored settings" {
				t.Errorf("planned %q", titles)
			}
			if found.SSH == nil || len(found.Left) != 0 {
				t.Errorf("found %+v", found)
			}
			res, err := e.Apply(ctx, p)
			if err != nil {
				t.Fatal(err)
			}
			if got, ok := v.f.Entry(sshd.HardnDropIn); string(got.Data) != tt.then || ok != (tt.then != "") {
				t.Errorf("00-hardn.conf is %q, there %t", got.Data, ok)
			}
			if out := v.sshd([]string{"sshd", "-T", "-f", sshd.MainConfig}).Stdout; !strings.Contains(out, tt.shows+"\n") {
				t.Errorf("sshd -T shows\n%s\nwant %q", out, tt.shows)
			}
			opts := revert.Options{Now: func() time.Time { return now.Add(time.Minute) }, Hardn: hardnBinary, Reason: revert.ReasonTimeout, Plans: plans.Registry()}
			if _, err := revert.Rollback(ctx, v.sys(), res.ID, opts); err != nil {
				t.Fatal(err)
			}
			after := snapshot(v)
			for name, was := range before {
				if after[name] != was {
					t.Errorf("%s rolled back:\n%q\nwas\n%q", name, after[name], was)
				}
			}
			if len(after) != len(before) {
				t.Errorf("%d files rolled back, were %d", len(after), len(before))
			}
		})
	}
}

// TestRestoreComment: a run's file sshd reads the same settings from is put
// back plain, with no reload and nothing to confirm.
func TestRestoreComment(t *testing.T) {
	v := debianVM(t).file(sshd.HardnDropIn, conf("PermitRootLogin no")).hold("# mine\n" + conf("PermitRootLogin no"))
	c, _ := restoreOf()
	_, p := planOn(t, v, c)
	if err := p.Err(); err != nil || len(p.Changes) != 1 || p.Risk != engine.RiskPlain {
		t.Errorf("plan: %v, %d changes, risk %v", err, len(p.Changes), p.Risk)
	}
}

// TestRestoreRefusals: a restore refuses, before anything is written, what
// sshd refuses, another port or address, and what each setting it tightens
// would refuse, in that change's words.
func TestRestoreRefusals(t *testing.T) {
	noKey := george
	noKey.keys = nil
	passwords := func(v *vm) *vm { return v.file(sshd.DropInDir+"/50-cloud-init.conf", "PasswordAuthentication yes\n") }
	for _, tt := range []struct {
		name        string
		host        func(*testing.T) *vm
		now, then   string
		code, words string
	}{
		{"the port", debianVM, conf("Port 22"), conf("Port 2020"), "BACKUP_SSH_LISTENS_ELSEWHERE",
			"This backup has SSH on port 2020, and it's on 22 now. Change the port in SSH first, then try again."},
		{"a port more", debianVM, conf("Port 22"), conf("Port 22", "Port 2020"), "BACKUP_SSH_LISTENS_ELSEWHERE",
			"This backup has SSH on ports 22 and 2020, and it's on 22 now. Change the port in SSH first, then try again."},
		{"the address", debianVM, conf("ListenAddress 192.0.2.20"), "", "BACKUP_SSH_LISTENS_ELSEWHERE",
			"This backup has SSH listening on all addresses, and it listens on 192.0.2.20 alone now. Change it in SSH first, then try again."},
		{"a setting hardn doesn't write", debianVM, conf("PermitRootLogin no"), conf("PermitRootLogin no", "PubkeyAuthentication no"), "BACKUP_SSH_OTHER_SETTINGS",
			"This backup also changes PubkeyAuthentication in 00-hardn.conf. Change it there by hand first, then try again."},
		{"one it lacks", debianVM, conf("PermitRootLogin no", "DenyUsers george"), conf("PermitRootLogin no"), "BACKUP_SSH_OTHER_SETTINGS",
			"This backup also changes DenyUsers in 00-hardn.conf. Change it there by hand first, then try again."},
		{"in another order", debianVM, conf("AcceptEnv A", "AcceptEnv B"), conf("AcceptEnv B", "AcceptEnv A"), "BACKUP_SSH_OTHER_SETTINGS",
			"This backup also changes AcceptEnv in 00-hardn.conf."},
		{"a Match block sshd -T doesn't show", debianVM, conf("PermitRootLogin no"), conf("PermitRootLogin no", "Match User george", "AllowUsers nobody"), "BACKUP_SSH_OTHER_SETTINGS",
			"This backup also changes a Match block in 00-hardn.conf. Change it there by hand first, then try again."},
		{"no admin left by key", func(t *testing.T) *vm { return newVM(t, debian13(), true, noKey, alice) }, "", conf("PermitRootLogin no"), "SSH_NO_ADMIN_LOGIN",
			"No admin could log in over SSH afterwards"},
		{"root's own session", func(t *testing.T) *vm {
			v := debianVM(t)
			v.log = ""
			v.logIn("publickey", "root", "192.0.2.10")
			return v
		}, "", conf("PermitRootLogin no"), "SSH_ROOT_SESSION", "You're logged in as root over SSH."},
		{"the session's password", func(t *testing.T) *vm {
			v := passwords(debianVM(t))
			v.log = ""
			v.logIn("password", "alice", "192.0.2.10")
			return v
		}, "", conf("PasswordAuthentication no"), "SSH_PASSWORD_SESSION", "You logged in with a password."},
		{"root and passwords off together, one admin by password", func(t *testing.T) *vm {
			return passwords(newVM(t, debian13(), true, noKey, alice)).console()
		}, "", conf("PermitRootLogin no", "PasswordAuthentication no"), "SSH_NO_ADMIN_LOGIN", "No admin could log in over SSH afterwards"},
		{"the session's user left out", debianVM, "", conf("AllowUsers alice"), "SSH_USERS_SESSION_LEFT_OUT", "You're logged in as george. Add george first."},
		{"the cluster's root", func(t *testing.T) *vm { return newVM(t, pve9(), false) }, "", conf("PermitRootLogin no"), "PVE_ROOT_LOGIN_NOT_KEPT", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := tt.host(t)
			if tt.now != "" {
				v.file(sshd.HardnDropIn, tt.now)
			}
			v.hold(tt.then)
			before := snapshot(v)
			c, _ := restoreOf()
			_, p := planOn(t, v, c)
			err := p.Err()
			if output.CodeOf(err) != tt.code {
				t.Fatalf("refused %s: %v", output.CodeOf(err), err)
			}
			if tt.words != "" && !strings.Contains(said(p), tt.words) {
				t.Errorf("said %q, want %q", said(p), tt.words)
			}
			if after := snapshot(v); fmt.Sprint(after) != fmt.Sprint(before) {
				t.Error("planning wrote")
			}
		})
	}
}

// TestRestoreWithUsers: root's login is not closed on the strength of a key,
// or of a grant that asks no password, that the same restore deletes; with
// neither in the run, it is closed.
func TestRestoreWithUsers(t *testing.T) {
	const keys, grant = "/home/george/.ssh/authorized_keys", sudoers.DropInDir + "/hardn-grant-george"
	for gone, code := range map[string]string{"": "", keys: "SSH_NO_ADMIN_LOGIN", grant: "SSH_NO_ADMIN_LOGIN"} {
		ctx := context.Background()
		v := newVM(t, debian13(), false, george, alice).console()
		v.f.AddFile(grant, []byte(sudoers.Header+"george ALL=(ALL) NOPASSWD: ALL\n"), sudoers.SudoMode, 0, 0)
		names := []string{sshd.HardnDropIn}
		v.f.AddFile(sshd.HardnDropIn, []byte(conf("PermitRootLogin no")), 0o644, 0, 0)
		had, there := v.f.Entry(gone)
		if there {
			names = append(names, gone)
			_ = v.f.Remove(ctx, gone)
		}
		r, err := backup.Open(v.f, backup.Settings{Path: backup.DefaultPath, Enabled: true}, runID)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			if _, err := r.Backup(ctx, name, backup.RollbackRequired); err != nil {
				t.Fatal(err)
			}
		}
		_ = v.f.Remove(ctx, sshd.HardnDropIn)
		if there {
			v.f.AddFile(gone, had.Data, had.Mode.Perm(), had.UID, had.GID)
		}
		v.boot()
		c, _ := restoreOf()
		c.Getenv = nil // the session user is not known, so neither file going is refused for itself
		if _, p := planOn(t, v, c); code == "" && p.Err() != nil || code != "" && output.CodeOf(p.Err()) != code {
			t.Errorf("%q gone: %v, want %q", gone, p.Err(), code)
		}
	}
}

// said is the plan's first refusal as the screen says it.
func said(p *engine.Plan) string {
	if len(p.Refused) == 0 {
		return "no refusal"
	}
	return screenkit.RefusalWords(p.Refused[0])
}

// TestRestoreRejected: a copy sshd refuses is refused with sshd's line, and
// nothing is written.
func TestRestoreRejected(t *testing.T) {
	v := debianVM(t).hold(conf("PermitRootLogin no"))
	run := v.f.Handler
	v.f.Handler = func(argv []string, in []byte) hostfake.Response {
		if path.Base(argv[0]) == "sshd" && slices.Contains(argv, "-t") {
			f := argv[slices.Index(argv, "-f")+1]
			drop := strings.TrimSuffix(f, "sshd_config") + "sshd_config.d/00-hardn.conf"
			return hostfake.Response{Stderr: drop + ": line 3: Bad configuration option: Foo\r\n" + f + ": terminating, 1 bad configuration options\r\n", ExitCode: 255}
		}
		return run(argv, in)
	}
	c, _ := restoreOf()
	_, p := planOn(t, v, c)
	if got := said(p); output.CodeOf(p.Err()) != "SSHD_CONFIG_INVALID" || got != "sshd refuses this copy of 00-hardn.conf: line 3: Bad configuration option: Foo." {
		t.Errorf("%s: %q", output.CodeOf(p.Err()), got)
	}
}

// TestRestoreOldFiles: a run of the move of an older hardn's SSH files is not
// restored, and says so.
func TestRestoreOldFiles(t *testing.T) {
	ctx := context.Background()
	v := debianVM(t)
	r, err := backup.Open(v.f, backup.Settings{Path: backup.DefaultPath, Enabled: true}, runID)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{sshd.HardnDropIn, migrate.ListenConf} {
		if _, err := r.Backup(ctx, name, backup.RollbackRequired); err != nil {
			t.Fatal(err)
		}
	}
	v.file(sshd.HardnDropIn, conf("PermitRootLogin no"))
	c, _ := restoreOf()
	_, p := planOn(t, v, c)
	if got := said(p); output.CodeOf(p.Err()) != "BACKUP_NOT_RESTORED" || got != "SSH isn't restored from this backup: it holds SSH files from an older version." {
		t.Errorf("%s: %q", output.CodeOf(p.Err()), got)
	}
}
