package dns_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/dns"
	"github.com/abbott/hardn/pkg/engine/controls/restore"
	"github.com/abbott/hardn/pkg/host/backup"
	hostdns "github.com/abbott/hardn/pkg/host/dns"
	"github.com/abbott/hardn/pkg/output"
)

// lastRun is the one run under the backup path.
func onlyRun(t *testing.T, h *fakeHost) backup.Manifest {
	t.Helper()
	runs, err := backup.Runs(context.Background(), h, backup.DefaultPath)
	if err != nil || len(runs) != 1 {
		t.Fatalf("%d runs, %v", len(runs), err)
	}
	return runs[0]
}

// contents are the DNS files and hardn.yml on h; a file not there is left out.
func contents(h *fakeHost) map[string]string {
	out := map[string]string{}
	for _, name := range []string{hostdns.ResolvConf, hostdns.DropIn, hostdns.UDHCPCConf, hardnYML} {
		if e, ok := h.Entry(name); ok {
			out[name] = string(e.Data)
		}
	}
	return out
}

// restoreOn plans and applies the restore of run id on h with hardn.yml as it
// is now.
func restoreOn(t *testing.T, h *fakeHost, id string) (engine.Result, []string, error) {
	t.Helper()
	ctx := context.Background()
	cfg, err := config.Read(ctx, h, hardnYML)
	if err != nil {
		t.Fatal(err)
	}
	var evs []engine.Event
	e := engineOn(h, &evs)
	p, err := e.Plan(ctx, []engine.Control{restore.Files{Dir: backup.DefaultPath, Run: id}}, cfg)
	if err != nil || p.Err() != nil {
		return engine.Result{}, nil, errors.Join(err, p.Err())
	}
	var titles []string
	for _, c := range p.Changes {
		titles = append(titles, c.Heading())
	}
	res, err := e.Apply(ctx, p)
	return res, titles, err
}

// TestRestore: the restore of a DNS change's run puts back the file, the
// drop-in or udhcpc.conf, and hardn.yml's list with it; systemd-resolved is
// reloaded for its drop-in alone, and shows the servers the run had.
func TestRestore(t *testing.T) {
	was, now := []string{"192.0.2.1"}, []string{"192.0.2.54"}
	for _, tt := range []struct {
		name, host string
		ctl        dns.Nameservers
		twice      bool // the run restored is a second change's, of a drop-in that is there
		want       []string
	}{
		{"a plain file", debian13, dns.Nameservers{}, false, []string{"Restore hardn.yml", "Restore resolv.conf"}},
		{"systemd-resolved, no drop-in before", ubuntu2604, dns.Nameservers{}, false, []string{"Restore hardn.yml", "Delete zz-hardn.conf", "Reload systemd-resolved"}},
		{"systemd-resolved, a drop-in before", ubuntu2604, dns.Nameservers{}, true, []string{"Restore hardn.yml", "Restore zz-hardn.conf", "Reload systemd-resolved"}},
		{"Alpine, udhcpc stopped", alpine324, dns.Nameservers{StopUDHCPC: true}, false, []string{"Restore hardn.yml", "Restore udhcpc.conf", "Restore resolv.conf"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h, cfg := newHost(t, tt.host, was)
			if tt.twice {
				if r, _ := applyOn(t, h, tt.ctl, with(cfg, []string{"192.0.2.99"})); r.Err != nil {
					t.Fatal(r.Err)
				}
				if err := h.RemoveAll(context.Background(), backup.DefaultPath); err != nil {
					t.Fatal(err)
				}
				var err error
				if cfg, err = config.Read(context.Background(), h, hardnYML); err != nil {
					t.Fatal(err)
				}
			}
			before, global := contents(h), slices.Clone(h.global)
			if r, _ := applyOn(t, h, tt.ctl, with(cfg, now)); r.Err != nil {
				t.Fatal(r.Err)
			}
			set := contents(h)
			res, titles, err := restoreOn(t, h, onlyRun(t, h).RunID)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(titles, tt.want) {
				t.Errorf("planned %q, want %q", titles, tt.want)
			}
			if got := contents(h); !sameFiles(got, before) || !slices.Equal(h.global, global) {
				t.Errorf("restored:\n%q, resolved %q\nwas\n%q, %q", got, h.global, before, global)
			}
			if _, _, err := restoreOn(t, h, res.ID); err != nil {
				t.Fatal(err)
			}
			if got := contents(h); !sameFiles(got, set) {
				t.Errorf("the restore undone:\n%q\nwas\n%q", got, set)
			}
		})
	}
}

func sameFiles(a, b map[string]string) bool {
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return len(a) == len(b)
}

// TestRestoreResolved: a reload that loads nothing fails the restore, in
// DNS's words, and every file is back as the restore found it; a
// systemd-resolved that does not run refuses it.
func TestRestoreResolved(t *testing.T) {
	h, cfg := newHost(t, ubuntu2604, []string{"192.0.2.1"})
	if r, _ := applyOn(t, h, dns.Nameservers{}, with(cfg, []string{"192.0.2.53"})); r.Err != nil {
		t.Fatal(r.Err)
	}
	if err := h.RemoveAll(context.Background(), backup.DefaultPath); err != nil {
		t.Fatal(err)
	}
	cfg, _ = config.Read(context.Background(), h, hardnYML)
	if r, _ := applyOn(t, h, dns.Nameservers{}, with(cfg, []string{"192.0.2.54"})); r.Err != nil {
		t.Fatal(r.Err)
	}
	id, set := onlyRun(t, h).RunID, contents(h)
	h.inert = true
	res, _, err := restoreOn(t, h, id)
	if output.CodeOf(err) != "DNS_NOT_EFFECTIVE" || res.Failed == nil || !strings.Contains(err.Error(), "had no effect") {
		t.Errorf("a reload without effect: %v", err)
	}
	if got := contents(h); !sameFiles(got, set) {
		t.Errorf("rolled back:\n%q\nwas\n%q", got, set)
	}
	h.active = "inactive"
	if _, _, err := restoreOn(t, h, id); output.CodeOf(err) != "BACKUP_SERVICE_STOPPED" || !strings.Contains(err.Error(), "systemd-resolved isn't running") {
		t.Errorf("not running: %v", err)
	}
}

// TestRestoreManaged: a resolv.conf another program writes now is that
// program's: refused as a change of the nameservers is, nothing written.
func TestRestoreManaged(t *testing.T) {
	h, cfg := newHost(t, debian13, []string{"192.0.2.1"})
	if r, _ := applyOn(t, h, dns.Nameservers{}, with(cfg, []string{"192.0.2.54"})); r.Err != nil {
		t.Fatal(r.Err)
	}
	h.AddFile(hostdns.ResolvConf, []byte("# Generated by NetworkManager\nnameserver 192.0.2.99\n"), 0o644, 0, 0)
	now := contents(h)
	if _, _, err := restoreOn(t, h, onlyRun(t, h).RunID); output.CodeOf(err) != "DNS_MANAGED" || !strings.Contains(err.Error(), "NetworkManager manages DNS here") {
		t.Errorf("refused %v", err)
	}
	if got := contents(h); !sameFiles(got, now) {
		t.Errorf("wrote\n%q\nwas\n%q", got, now)
	}
}
