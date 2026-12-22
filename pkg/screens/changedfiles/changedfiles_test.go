package changedfiles_test

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine/confirm"
	"github.com/abbott/hardn/pkg/engine/controls"
	"github.com/abbott/hardn/pkg/engine/controls/apparmor"
	backupctl "github.com/abbott/hardn/pkg/engine/controls/backup"
	"github.com/abbott/hardn/pkg/engine/controls/dns"
	"github.com/abbott/hardn/pkg/engine/controls/firewall"
	"github.com/abbott/hardn/pkg/engine/controls/kernelsettings"
	"github.com/abbott/hardn/pkg/engine/controls/logforward"
	"github.com/abbott/hardn/pkg/engine/controls/restore"
	"github.com/abbott/hardn/pkg/engine/controls/ssh"
	"github.com/abbott/hardn/pkg/engine/controls/sshchange"
	"github.com/abbott/hardn/pkg/engine/controls/timesync"
	"github.com/abbott/hardn/pkg/engine/controls/updates"
	"github.com/abbott/hardn/pkg/engine/controls/users"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/revert"
	"github.com/abbott/hardn/pkg/screens/changedfiles"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/nav"
	"github.com/abbott/hardn/pkg/ui/prompt"
	"github.com/abbott/hardn/pkg/ui/screen"
	"github.com/abbott/hardn/pkg/ui/term"
	"github.com/abbott/hardn/pkg/ui/uitest"
)

// Synthetic values only: george, the files hardn writes.

const planID = "20261019T120000Z-1a2b3c4d"

var when = time.Date(2026, 10, 19, 12, 0, 0, 0, time.UTC)

func row(path, control, how string, removed bool) revert.FileRow {
	r := revert.FileRow{Path: path, Control: control, How: how, Time: when, SHA256: strings.Repeat("ab", 32), PlanID: planID, Removed: removed}
	if how == revert.HowEdited {
		r.Before = strings.Repeat("cd", 32)
	}
	if removed {
		r.SHA256 = ""
	}
	return r
}

// list is a host's list, sorted by path as the engine writes it.
var list = revert.FileList{SchemaVersion: revert.FilesVersion, Files: []revert.FileRow{
	row("/etc/apt/apt.conf.d/52hardn-auto-upgrades", "updates.auto", revert.HowCreated, false),
	row("/etc/chrony/chrony.conf", "time.sync", revert.HowEdited, false),
	row("/etc/chrony/sources.d/hardn.sources", "time.sync", revert.HowCreated, false),
	row("/etc/chrony/sources.d/ubuntu-ntp-pools.sources", "time.sync", revert.HowEdited, true),
	row("/etc/example.conf", "example.other", revert.HowCreated, false),
	row("/etc/ssh/sshd_config.d/00-hardn.conf", "ssh.listen", revert.HowCreated, false),
	row("/etc/sudoers.d/hardn-grant-george", "users.admin", revert.HowCreated, false),
	row("/etc/sysctl.d/90-hardn.conf", "kernel.settings", revert.HowCreated, false),
	row("/etc/ufw/applications.d/hardn", "firewall.incoming", revert.HowCreated, true),
	row("/home/george/.ssh/authorized_keys", "users.admin", revert.HowCreated, false),
}}

// TestView: the rows not removed, under Created and Edited, each area's
// menu name once per section with its paths sorted, the names in the menu's
// order, an unknown control by its id last; one name in both sections; an
// error is the one line naming the list.
func TestView(t *testing.T) {
	want := screen.ChangedFiles{
		Created: []screen.ChangedFile{
			{Control: "User", Paths: []string{"/etc/sudoers.d/hardn-grant-george", "/home/george/.ssh/authorized_keys"}},
			{Control: "SSH", Paths: []string{"/etc/ssh/sshd_config.d/00-hardn.conf"}},
			{Control: "Kernel", Paths: []string{"/etc/sysctl.d/90-hardn.conf"}},
			{Control: "Auto Updates", Paths: []string{"/etc/apt/apt.conf.d/52hardn-auto-upgrades"}},
			{Control: "NTP Settings", Paths: []string{"/etc/chrony/sources.d/hardn.sources"}},
			{Control: "example.other", Paths: []string{"/etc/example.conf"}},
		},
		Edited: []screen.ChangedFile{{Control: "NTP Settings", Paths: []string{"/etc/chrony/chrony.conf"}}},
	}
	if got := changedfiles.View(list, nil, "/var/lib/hardn/files.json"); !reflect.DeepEqual(got, want) {
		t.Errorf("View\n%+v\nwant\n%+v", got, want)
	}
	got := changedfiles.View(revert.FileList{}, revert.ErrFiles, "/var/lib/hardn/files.json")
	if !reflect.DeepEqual(got, screen.ChangedFiles{Err: "Can't read /var/lib/hardn/files.json"}) {
		t.Errorf("View of an error: %+v", got)
	}
}

// TestNames: every control that can write a file the list keeps has a menu
// name: the main menu's controls, DNS's, SSH's changes and confirm's
// clean-up. AppArmor writes nothing, and the Backup control only hardn.yml,
// which the list leaves out.
func TestNames(t *testing.T) {
	ids := []string{dns.ID, sshchange.ListenID, sshchange.MigrateID, sshchange.UsersID, confirm.ControlID}
	for _, c := range controls.Menu(config.DefaultConfig()) {
		ids = append(ids, c.ID())
	}
	for _, id := range ids {
		if id == apparmor.ID || id == backupctl.ID {
			continue
		}
		if name, _ := changedfiles.Name(id); name == id {
			t.Errorf("control %s has no menu name", id)
		}
		if !revert.ValidControl(id) {
			t.Errorf("control %s: not a name the files list takes", id)
		}
	}
	if name, _ := changedfiles.Name("example.other"); name != "example.other" {
		t.Errorf("an unknown control is named %q, want its id", name)
	}
}

// TestRestoreAreas: Backup Runs names what a run changed as this screen names
// it (restore's areas).
func TestRestoreAreas(t *testing.T) {
	for area, control := range map[restore.Area]string{restore.User: users.ID, restore.SSH: ssh.Login{}.ID(), restore.Firewall: firewall.ID, restore.Kernel: kernelsettings.ID,
		restore.Updates: updates.ID, restore.DNS: dns.ID, restore.NTP: timesync.ID, restore.Syslog: logforward.ID} {
		if name, _ := changedfiles.Name(control); name != string(area) {
			t.Errorf("%s is %q here and %q in Backup Runs", control, name, area)
		}
	}
}

// listHost is a fake host with the state directory, root's, 0700, and data as
// the list, mode perm.
func listHost(data []byte, perm fs.FileMode) *hostfake.System {
	f := hostfake.New(host.Options{})
	f.AddDir("/var/lib", 0o755, 0, 0)
	f.AddDir(revert.DefaultDir, 0o700, 0, 0)
	if data != nil {
		f.AddFile(revert.DefaultDir+"/"+revert.FilesName, data, perm, 0, 0)
	}
	return f
}

// play runs the screen on sys, plain at 80 columns, the user typing lines.
func play(sys host.System, lines ...string) (string, error, int) {
	var out bytes.Buffer
	env := term.Resolve(term.Options{}, term.Facts{Width: 80, Height: 24})
	ty := uitest.NewTypist(&out, lines...)
	err := changedfiles.Run(context.Background(), changedfiles.Options{
		Prompter: nav.Prompter{Ctx: component.NewCtx(env), In: prompt.New(ty, false), Out: env.Writer(&out)},
		System:   sys,
	})
	return out.String(), err, ty.Unread()
}

// TestRun: the screen reads the list and draws it: the rows; an empty list's
// line, no list at all the same; an unreadable list's warning. 0 returns, q
// quits, the end of the input aborts.
func TestRun(t *testing.T) {
	_, data, err := revert.EncodeFiles(revert.Options{}, list)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		sys   host.System
		lines []string
		has   []string
		want  error
	}{
		{"rows", listHost(data, 0o600), []string{"0"}, []string{"Created by hardn", "   -  User\n      /etc/sudoers.d/hardn-grant-george\n      /home/george/.ssh/authorized_keys\n   -  SSH\n",
			"Edited by hardn", "   -  NTP Settings\n      /etc/chrony/chrony.conf\n"}, nil},
		{"no list", listHost(nil, 0), []string{"q"}, []string{"   -  No files yet"}, nav.ErrQuit},
		{"no directory", hostfake.New(host.Options{}), []string{"0"}, []string{"   -  No files yet"}, nil},
		{"unreadable", listHost([]byte("not json\n"), 0o600), []string{"0"}, []string{"   -  Can't read /var/lib/hardn/files.json"}, nil},
		{"unsafe", listHost(data, 0o666), []string{"0"}, []string{"   -  Can't read /var/lib/hardn/files.json"}, nil},
		{"the end of the input", listHost(data, 0o600), nil, []string{"# Changed Files"}, prompt.ErrAborted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err, unread := play(tc.sys, tc.lines...)
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) || unread != 0 {
				t.Errorf("= %v, %d unread; want %v", err, unread, tc.want)
			}
			for _, s := range append(tc.has, "# Changed Files", "    > Option [0 or q]: ") {
				if !strings.Contains(out, s) {
					t.Errorf("no %q in:\n%s", s, out)
				}
			}
			if strings.Contains(out, "/etc/ufw/applications.d/hardn") || strings.Contains(out, "ubuntu-ntp-pools") {
				t.Errorf("a removed row is shown:\n%s", out)
			}
		})
	}
}

// TestRunNeeds: without a Prompter's In and Out, or a System, Run writes
// nothing and returns an error wrapping fs.ErrInvalid.
func TestRunNeeds(t *testing.T) {
	var out bytes.Buffer
	env := term.Resolve(term.Options{}, term.Facts{Width: 80, Height: 24})
	whole := changedfiles.Options{
		Prompter: nav.Prompter{Ctx: component.NewCtx(env), In: prompt.New(uitest.NewTypist(&out), false), Out: env.Writer(&out)},
		System:   listHost(nil, 0),
	}
	for name, strip := range map[string]func(*changedfiles.Options){
		"no input":  func(o *changedfiles.Options) { o.Prompter.In = nil },
		"no output": func(o *changedfiles.Options) { o.Prompter.Out = nil },
		"no system": func(o *changedfiles.Options) { o.System = nil },
	} {
		o := whole
		strip(&o)
		if err := changedfiles.Run(context.Background(), o); !errors.Is(err, fs.ErrInvalid) || out.Len() != 0 {
			t.Errorf("%s: = %v, wrote %q", name, err, out.String())
		}
	}
}
