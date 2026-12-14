package output_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	"github.com/abbott/hardn/pkg/engine/controls/users"
	"github.com/abbott/hardn/pkg/engine/details"
	"github.com/abbott/hardn/pkg/engine/drift"
	"github.com/abbott/hardn/pkg/engine/header"
	"github.com/abbott/hardn/pkg/engine/risk"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/timesync"
	"github.com/abbott/hardn/pkg/output"
	"github.com/abbott/hardn/pkg/ui/screen"
	"github.com/abbott/hardn/pkg/ui/term"
	"github.com/abbott/hardn/pkg/ui/uitest"
)

// statusYML is hardn.yml as the root fixture reads it: a user with a key,
// SSH on 2020 for george and alice, root login off by the deprecated
// disableRootSSH, a syslog and an NTP server.
const statusYML = `users:
  - name: george
    sshKeys:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGVvcmdlLXN5bnRoZXRpYy1rZXktZm9yLXRlc3Rz george@web-01
sshPort: 2020
disableRootSSH: true
sshAllowedUsers: [george, alice]
enableAutoUpdates: true
syslogServers:
  - server: 192.0.2.51
    protocol: tcp
ntpServers: [192.0.2.10]
`

// statusConfig is c read from yml at fixtureConfig, on the search path.
func statusConfig(t *testing.T, yml string) (*config.Config, config.Found) {
	t.Helper()
	h := hostfake.New(host.Options{})
	h.AddDir("/etc/hardn", 0o755, 0, 0)
	h.AddFile(fixtureConfig, []byte(yml), 0o644, 0, 0)
	c, err := config.Read(context.Background(), h, fixtureConfig)
	if err != nil {
		t.Fatal(err)
	}
	return c, config.Found{Path: fixtureConfig, By: config.FoundSearch, Exists: true}
}

// statusRoot is hardn status as root on the gallery's debian13 host: the
// report to hand over's reading (a second uid 0 and a reboot pending among
// it), hardn.yml read, and a baseline from which SSH's password login
// differs, the listening ports not compared.
func statusRoot(t *testing.T) output.StatusRun {
	t.Helper()
	rs := figmaReports()
	rs = replaced(rs, row("users.admin", "User", engine.Configured, "non-root, sudo", users.CodeUID0))
	rs[2].Status.Evidence = []string{"sshd -T: port 2020"}
	h := upFor(figmaUptime)
	h.Hostname = header.Hostname{Name: "web-01"}
	h.Address.IPv4 = header.Family{Route: detect.Yes, Iface: "eth0", Addr: netip.MustParseAddr("192.0.2.20")}
	h.Reboot = header.Reboot{Pending: detect.Yes, Findings: []engine.Finding{{Code: header.CodeRebootRequired, Detail: header.DetailRebootRequired,
		Source: header.RebootRequiredFile}}}
	l := risk.Assess(rs, h)
	whole := wholeReport()
	whole.OS.Uptime = h.Uptime
	r := detailsRun(whole)
	c, found := statusConfig(t, statusYML)
	r.Reports, r.RiskLevel = rs, &l
	r.Deprecations, r.ConfigPath = c.Deprecations(), c.Path()
	facts := *r.Facts
	check := output.CheckRun{HardnVersion: fixtureVersion, Hostname: "web-01", Facts: &facts, Path: drift.Path,
		Baseline:    &drift.Baseline{Format: drift.Format, HardnVersion: fixtureVersion, Saved: time.Date(2026, 11, 13, 10, 0, 0, 0, time.UTC), User: "george"},
		Differences: []drift.Difference{{Fact: drift.PasswordLogin, Title: "SSH password login", Change: drift.Changed, Was: strp("no"), Is: strp("yes")}},
		Notes:       []drift.Note{{Fact: drift.Ports, Title: "Listening ports", Why: drift.NoSS}}}
	return output.StatusRun{Run: r, Header: h, Config: c, Found: found, Time: markdownNow.Add(1500 * time.Millisecond), User: "root", Root: true, Check: &check}
}

// statusUser is hardn status as george, no hardn.yml found: nothing only
// root reads was read, a check failed, so no row's state is established.
func statusUser() output.StatusRun {
	unread := func(src string) []details.Unread { return []details.Unread{{Source: src, Err: fs.ErrPermission}} }
	r := detailsRun(details.Report{
		OS:     details.OSKernel{Kernel: "6.12.113+deb13-cloud-amd64", Uptime: header.Uptime{Duration: 3 * 24 * time.Hour, Known: true}},
		Host:   details.HostIPs{Hostname: "web-01", Addresses: []details.Address{{Interface: "eth0", Family: "inet", Address: "192.0.2.20/24"}}},
		Users:  details.Users{Unread: unread("/etc/sudoers")},
		CPU:    details.CPU{CPUs: 2, Load: [3]string{"0.01", "0.02", "0.00"}},
		Disk:   details.Disk{Unread: unread("df")},
		Memory: details.Memory{Total: 2 << 30, Available: 1 << 30, AvailableKnown: true},
		Time:   timesync.Reading{Err: fs.ErrPermission},
		Tools:  toolsNotRoot(),
		Logins: details.Logins{Unread: unread("lslogins")},
	})
	r.Reports = []engine.Report{{Control: "ssh.port", Title: "SSH Port", Err: errors.New("sshd -T: permission denied")}}
	h := header.Header{Hostname: header.Hostname{Name: "web-01"}, Uptime: header.Uptime{Duration: 3 * 24 * time.Hour, Known: true}}
	l := risk.Assess(r.Reports, h)
	r.RiskLevel = &l
	return output.StatusRun{Run: r, Header: h, Config: config.DefaultConfig(), Time: markdownNow, User: "george"}
}

// TestStatusDocuments pins hardn status's document: as root with a
// baseline difference, and as a user other than root. Each is one JSON
// value, Build's with risk, config and read, check as root alone, exit
// status 0 whatever the host's state.
func TestStatusDocuments(t *testing.T) {
	for _, tc := range []struct {
		name   string
		run    output.StatusRun
		fields int
	}{
		{"status-root", statusRoot(t), 14},
		{"status-user", statusUser(), 13},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := output.BuildStatus(tc.run)
			var b bytes.Buffer
			if err := output.WriteJSON(&b, d); err != nil {
				t.Fatal(err)
			}
			golden(t, "json/"+tc.name+".json", b.Bytes())
			var m map[string]any
			if err := json.Unmarshal(b.Bytes(), &m); err != nil {
				t.Fatal(err)
			}
			if len(m) != tc.fields || m["risk"] == nil || m["config"] == nil || m["read"] == nil || m["details"] == nil {
				t.Errorf("%d fields, want %d: %v", len(m), tc.fields, m)
			}
			if _, ok := m["check"]; ok != tc.run.Root {
				t.Errorf("check there %v, want %v", ok, tc.run.Root)
			}
			if d.Result.Outcome != output.OutcomeNothingToDo || d.Result.ExitCode != 0 || len(d.Status) == 0 {
				t.Errorf("result %+v, %d rows", d.Result, len(d.Status))
			}
		})
	}
}

// TestStatusFieldsOnThisCommandAlone: Build leaves the level, hardn.yml and
// the reading out of every other document, the report to hand over's run
// among them, and so out of the audit log's lines.
func TestStatusFieldsOnThisCommandAlone(t *testing.T) {
	runs := []output.Run{statusRoot(t).Run, handOverRun(), detailsRun(wholeReport())}
	for _, fx := range fixtures() {
		runs = append(runs, fx.run)
	}
	for i, r := range runs {
		d := output.Build(r)
		if d.Risk != nil || d.Config != nil || d.Read != nil {
			t.Errorf("run %d: risk %v, config %v, read %v", i, d.Risk, d.Config, d.Read)
		}
	}
}

// TestStatusCheckNotRun: where the baseline is not compared, check is left
// out and one finding says why: not root, no baseline, or one not read,
// with its error's code; a fact not compared is said as hardn check says
// it.
func TestStatusCheckNotRun(t *testing.T) {
	notRun := func(d output.Document) []output.Finding {
		var out []output.Finding
		for _, f := range d.Findings {
			if f.Code == output.CodeCheckNotRun {
				out = append(out, f)
			}
		}
		return out
	}
	user := statusUser()
	if d := output.BuildStatus(user); d.Check != nil || !slices.Equal(notRun(d), []output.Finding{{Code: output.CodeCheckNotRun, Detail: "not root", Source: drift.Path}}) {
		t.Errorf("not root: check %v, findings %+v", d.Check, notRun(d))
	}
	for err, want := range map[error]string{
		drift.ErrNoBaseline:         "no baseline (BASELINE_MISSING)",
		drift.ErrFormat:             "the baseline is of another version of its format (BASELINE_OTHER_FORMAT)",
		drift.ErrUnsafe:             "the baseline is not root's alone (BASELINE_UNSAFE)",
		drift.ErrInvalid:            "the baseline is not one hardn wrote (BASELINE_INVALID)",
		errors.New("ss: no answer"): "ss: no answer (UNCLASSIFIED_ERROR)",
	} {
		r := statusRoot(t)
		r.Check = &output.CheckRun{Path: "/var/lib/hardn/baseline.json", Err: fmt.Errorf("drift: %w", err)}
		d := output.BuildStatus(r)
		got := notRun(d)
		if d.Check != nil || len(got) != 1 || !strings.HasSuffix(got[0].Detail, want) || got[0].Source != r.Check.Path || d.Result.ExitCode != 0 {
			t.Errorf("%v: check %v, findings %+v, exit %d", err, d.Check, got, d.Result.ExitCode)
		}
	}
	d := output.BuildStatus(statusRoot(t))
	if len(notRun(d)) != 0 || d.Check == nil || len(d.Check.Differences) != 1 ||
		!slices.ContainsFunc(d.Findings, func(f output.Finding) bool { return f.Code == output.CodeNotCompared && f.Source == drift.Ports }) {
		t.Errorf("compared: check %+v, findings %+v", d.Check, d.Findings)
	}
}

// TestStatusConfig: values has the key of each row of the Configuration
// screen, the DNS keys but while DNS support is off, each typed as JSON;
// found says how the file was found, as hardn config does.
func TestStatusConfig(t *testing.T) {
	c, found := statusConfig(t, statusYML)
	d := output.BuildStatus(output.StatusRun{Config: c, Found: found})
	var want []string
	for _, k := range screen.ConfigKeys() {
		if config.DNSSupport || k != "configureDns" && k != "nameservers" {
			want = append(want, k)
		}
	}
	var got []string
	for k := range d.Config.Values {
		got = append(got, k)
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("keys %v, want %v", got, want)
	}
	data, err := json.Marshal(d.Config)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{`"path":"/etc/hardn/hardn.yml","found":"search path"`, `"sshPort":2020`, `"permitRootLogin":"no"`,
		`"users":[{"name":"george","sshKeys":["ssh-ed25519 `, `"adminNoPassword":false}]`, `"sshAllowedUsers":["george","alice"]`,
		`"syslogServers":[{"server":"192.0.2.51","port":0,"protocol":"tcp","caFile":""}]`, `"confirmTimeout":"3m"`, `"dryRun":false`,
		`"ufwAppProfiles":[]`, `"sshListenAddress":[]`} {
		if !strings.Contains(string(data), part) {
			t.Errorf("no %s in %s", part, data)
		}
	}

	none, _ := statusConfig(t, "sshPort: 22\n")
	for _, tc := range []struct {
		c     *config.Config
		found config.Found
		path  string
		word  string
	}{
		{config.DefaultConfig(), config.Found{}, "", "none"},
		{config.DefaultConfig(), config.Found{Path: "/srv/hardn.yml", By: config.FoundFlag}, "/srv/hardn.yml", "not found"},
		{config.DefaultConfig(), config.Found{Path: "/srv/hardn.yml", By: config.FoundEnv}, "/srv/hardn.yml", "not found"},
		{none, config.Found{Path: fixtureConfig, By: config.FoundFlag, Exists: true}, fixtureConfig, "-f"},
		{none, config.Found{Path: fixtureConfig, By: config.FoundEnv, Exists: true}, fixtureConfig, "HARDN_CONFIG"},
	} {
		got := output.BuildStatus(output.StatusRun{Config: tc.c, Found: tc.found}).Config
		if got.Path != tc.path || got.Found != tc.word {
			t.Errorf("%+v: path %q, found %q; want %q, %q", tc.found, got.Path, got.Found, tc.path, tc.word)
		}
		if v, ok := got.Values["permitRootLogin"]; !ok || v != nil {
			t.Errorf("%+v: permitRootLogin %v, %v; want null, nothing asked", tc.found, v, ok)
		}
	}
}

// TestStatusRisk: the level in the schema's words: the band and kinds as
// risk words them, the score in whole points rounded down.
func TestStatusRisk(t *testing.T) {
	l := risk.Level{Band: risk.Moderate, Score: 74.9, Factors: []risk.Factor{
		{Kind: risk.KindReboot, Detail: "Reboot pending", Established: true},
		{Kind: risk.KindUnknown, Control: "firewall.incoming", Detail: "Counted as not configured"},
	}}
	d := output.BuildStatus(output.StatusRun{Run: output.Run{Mode: output.ModeCheck, RiskLevel: &l}})
	want := &output.Risk{Band: "moderate", Score: 74, Factors: []output.RiskFactor{
		{Kind: "reboot", Detail: "Reboot pending", Established: true},
		{Kind: "unknown", Control: "firewall.incoming", Detail: "Counted as not configured"},
	}}
	if got := d.Risk; got == nil || got.Band != want.Band || got.Score != want.Score || !slices.Equal(got.Factors, want.Factors) {
		t.Errorf("risk %+v, want %+v", got, want)
	}
	if d := output.BuildStatus(output.StatusRun{}); d.Risk != nil {
		t.Errorf("no level: risk %+v", d.Risk)
	}
}

// TestHumanStatus pins the text form, as root and as a user, in each cell
// of the core matrix: off a terminal it is plain.
func TestHumanStatus(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  output.StatusRun
	}{
		{"status-root", statusRoot(t)},
		{"status-user", statusUser()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uitest.Golden(t, "human/"+tc.name, uitest.Core(), func(env term.Env) string {
				return output.HumanStatus(env, tc.run)
			})
		})
	}
	var b bytes.Buffer
	if err := output.WriteStatus(&b, plainEnv(), statusRoot(t)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"[web-01]", "~ Reboot pending", "High ~ weak security", "~ Second root account", "Auto Updates"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %q in:\n%s", want, b.String())
		}
	}
	if strings.Contains(b.String(), "\x1b") {
		t.Errorf("an escape sequence off a terminal:\n%s", b.String())
	}
}
