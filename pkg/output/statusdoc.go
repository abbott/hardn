package output

// hardn status's document and its text (_internal/docs/engineering/engine/design-status.md,
// adopted 2026-12-11, units 1 and 2): one reading of how a host stands, for a
// program on another machine: the System Details document with the checks'
// rows and findings, and three fields of its own, the risk level, hardn.yml as
// read and the reading itself; and, as root with a baseline, hardn check's
// comparison.

import (
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine/drift"
	"github.com/abbott/hardn/pkg/engine/header"
	"github.com/abbott/hardn/pkg/engine/risk"
	"github.com/abbott/hardn/pkg/host/revert"
	"github.com/abbott/hardn/pkg/ui/component"
	"github.com/abbott/hardn/pkg/ui/screen"
	"github.com/abbott/hardn/pkg/ui/term"
	"github.com/abbott/hardn/pkg/ui/theme"
)

// CodeCheckNotRun is the finding of a hardn status that did not compare the
// host with hardn check's baseline: not root, no baseline, or one not read.
const CodeCheckNotRun = "CHECK_NOT_RUN"

// Risk is the risk level (risk.Level), on hardn status's documents alone:
// the main menu's level in the schema's words.
type Risk struct {
	// Band is risk.Band's word: critical, high, moderate, low, minimal,
	// unknown (open).
	Band string `json:"band"`
	// Score is the points the host earns of 100, in whole points, rounded
	// down, so that it is never above the band's lower bound when the band
	// is under it.
	Score int `json:"score"`
	// Forced and Bypass make the band critical whatever the score: a
	// firewall that refuses SSH, and anyone able to log in with a long
	// password.
	Forced bool `json:"forced"`
	Bypass bool `json:"bypass"`
	// Factors explain the level, in its order.
	Factors []RiskFactor `json:"factors"`
}

// RiskFactor is one of the level's factors.
type RiskFactor struct {
	// Kind is risk.Kind's word (open).
	Kind string `json:"kind"`
	// Control is the row it is under; "" for the pending reboot, which has
	// none.
	Control string `json:"control"`
	// Detail is the line the main menu draws, which may change.
	Detail string `json:"detail"`
	// Established: a fact hardn established, not one it could not.
	Established bool `json:"established"`
}

// Config is hardn.yml as hardn status read it.
type Config struct {
	// Path is the file read; the file -f or HARDN_CONFIG names where it is
	// not there; "" with none.
	Path string `json:"path"`
	// Found is how it was found, as hardn config says it: -f, HARDN_CONFIG,
	// search path; not found where -f or HARDN_CONFIG names a file that is
	// not there; none where no file is on the search path. With either of
	// the last two hardn uses its defaults.
	Found string `json:"found"`
	// Values are the keys hardn reads, as hardn.yml names them, each with
	// the value hardn uses (configValues).
	Values map[string]any `json:"values"`
}

// Reading is when hardn status read the host, and as whom.
type Reading struct {
	// Time is in UTC, to the second.
	Time time.Time `json:"time"`
	// User is the account hardn ran as; "" where it is not known.
	User string `json:"user"`
	// Root: hardn ran as root. Otherwise what only root reads is unknown,
	// and the baseline is not compared.
	Root bool `json:"root"`
}

// StatusRun is one run of hardn status: the input of BuildStatus and
// HumanStatus. Run is the reading, as the report to hand over has it (mode
// check: Reports, RiskLevel, Details, Deprecations and ConfigPath).
type StatusRun struct {
	Run
	// Header is the header probe's, for the text's host block.
	Header header.Header
	// Config is hardn.yml as loaded, the defaults where none was; Found how
	// its file was looked for.
	Config *config.Config
	Found  config.Found
	// Time, User and Root are the document's read.
	Time time.Time
	User string
	Root bool
	// Check is hardn check's comparison with the baseline, made as root
	// alone: nil where it was not made.
	Check *CheckRun
}

// BuildStatus maps run r to its document: Build's, mode check, with the
// checks' rows and findings and the System Details report, then risk,
// config and read, and check where root compared the host with a baseline.
// Where it did not, a finding says why (CodeCheckNotRun): hardn status
// reports the baseline and never fails on it. The outcome is nothing-to-do
// and the exit status 0 whatever the host's state: hardn status gates
// nothing. It is pure.
func BuildStatus(r StatusRun) Document {
	d := Build(r.Run)
	d.Result = Result{Outcome: OutcomeNothingToDo, ExitCode: ExitOK}
	if l := r.RiskLevel; l != nil {
		d.Risk = riskOf(*l)
	}
	if r.Config != nil {
		d.Config = configOf(r.Config, r.Found)
	}
	d.Read = &Reading{Time: r.Time.UTC().Truncate(time.Second), User: r.User, Root: r.Root}
	switch c := r.Check; {
	case !r.Root || c == nil:
		d.Findings = append(d.Findings, Finding{Code: CodeCheckNotRun, Detail: statusNotRoot, Source: drift.Path})
	case c.Err != nil:
		d.Findings = append(d.Findings, Finding{Code: CodeCheckNotRun, Detail: fmt.Sprintf("%s (%s)", baselineWords(c.Err), CodeOf(c.Err)),
			Source: c.Path})
	default:
		cd := BuildCheck(*c)
		d.Check = cd.Check
		for _, f := range cd.Findings {
			if f.Code == CodeNotCompared {
				d.Findings = append(d.Findings, f)
			}
		}
	}
	return d
}

// statusNotRoot is CodeCheckNotRun's detail as a user other than root: the
// baseline is root's alone.
const statusNotRoot = "not root"

// baselineWords is why the baseline was not compared: the refusal's own
// words where it is one of drift.Load's, else the error's.
func baselineWords(err error) string {
	for _, s := range []error{drift.ErrNoBaseline, drift.ErrUnsafe, drift.ErrInvalid, drift.ErrFormat} {
		if errors.Is(err, s) {
			return s.Error()
		}
	}
	return err.Error()
}

// riskOf is l in the schema's words.
func riskOf(l risk.Level) *Risk {
	out := &Risk{Band: l.Band.String(), Score: int(math.Floor(l.Score)), Forced: l.Forced, Bypass: l.Bypass, Factors: []RiskFactor{}}
	for _, f := range l.Factors {
		out.Factors = append(out.Factors, RiskFactor{Kind: f.Kind.String(), Control: f.Control, Detail: f.Detail, Established: f.Established})
	}
	return out
}

// foundWords are Config.Found's words, by how the file was looked for.
var foundWords = map[config.FoundBy]string{config.FoundFlag: "-f", config.FoundEnv: "HARDN_CONFIG", config.FoundSearch: "search path"}

// configOf is c, loaded as found says, as the document has it.
func configOf(c *config.Config, found config.Found) *Config {
	out := &Config{Path: c.Path(), Found: "none", Values: configValues(c)}
	switch {
	case !found.Exists && (found.By == config.FoundFlag || found.By == config.FoundEnv):
		out.Path, out.Found = found.Path, "not found"
	case found.By != config.FoundNone:
		out.Found = foundWords[found.By]
	}
	return out
}

// configUser, configProfile and configServer are an item of users,
// ufwAppProfiles and syslogServers, each field as hardn.yml names it and
// always there: a field the file leaves out is its zero value, which hardn
// reads as the default.
type (
	configUser struct {
		Name            string   `json:"name"`
		SshKeys         []string `json:"sshKeys"`
		AdminNoPassword bool     `json:"adminNoPassword"`
	}
	configProfile struct {
		Name        string   `json:"name"`
		Title       string   `json:"title"`
		Description string   `json:"description"`
		Ports       []string `json:"ports"`
		Interface   string   `json:"interface"`
	}
	configServer struct {
		Server   string `json:"server"`
		Port     int    `json:"port"`
		Protocol string `json:"protocol"`
		CAFile   string `json:"caFile"`
	}
)

// configValueOf are the values of the keys hardn reads: the Configuration
// screen's rows' keys (screen.ConfigKeys), each with the value hardn uses.
// users are the users hardn creates, the deprecated username, sshKeys and
// adminNoPassword as one where users lists none (Config.UserList);
// permitRootLogin is what hardn.yml asks, the deprecated disableRootSSH:
// true as "no", null where it asks nothing (Config.RootLoginAsked); dryRun
// is the file's, not the session's; confirmTimeout is the default, 3m,
// where the file sets none; statusGroup is the name as written, "" where
// the file names none. A key the screen lists as not used is no key here,
// as no field of Config holds it.
var configValueOf = map[string]func(c *config.Config) any{
	config.UsersKey: func(c *config.Config) any {
		out := []configUser{}
		for _, u := range c.UserList() {
			out = append(out, configUser{Name: u.Name, SshKeys: nonNil(u.SshKeys), AdminNoPassword: u.AdminNoPassword})
		}
		return out
	},
	"sshPort":               func(c *config.Config) any { return c.SshPort },
	config.ListenAddressKey: func(c *config.Config) any { return nonNil([]string(c.SshListenAddress)) },
	config.RootLoginKey: func(c *config.Config) any {
		if r, ok := c.RootLoginAsked(); ok {
			return string(r)
		}
		return nil
	},
	config.AllowedUsersKey: func(c *config.Config) any { return nonNil([]string(c.SshAllowedUsers)) },
	"enableUfwSshPolicy":   func(c *config.Config) any { return c.EnableUfwSshPolicy },
	"ufwAppProfiles": func(c *config.Config) any {
		out := []configProfile{}
		for _, p := range c.UfwAppProfiles {
			out = append(out, configProfile{Name: p.Name, Title: p.Title, Description: p.Description, Ports: nonNil(p.Ports), Interface: p.Interface})
		}
		return out
	},
	"ufwTrustedInterfaces": func(c *config.Config) any { return nonNil(c.UfwTrustedInterfaces) },
	"configureDns":         func(c *config.Config) any { return c.ConfigureDns },
	"nameservers":          func(c *config.Config) any { return nonNil(c.Nameservers) },
	"enableAutoUpdates":    func(c *config.Config) any { return c.EnableAutoUpdates },
	"syslogServers": func(c *config.Config) any {
		out := []configServer{}
		for _, s := range c.SyslogServers {
			out = append(out, configServer{Server: s.Server, Port: s.Port, Protocol: s.Protocol, CAFile: s.CAFile})
		}
		return out
	},
	"ntpServers":    func(c *config.Config) any { return nonNil([]string(c.NTPServers)) },
	"kernel":        func(c *config.Config) any { return c.KernelSettings },
	"enableBackups": func(c *config.Config) any { return c.EnableBackups },
	"backupPath":    func(c *config.Config) any { return c.BackupPath },
	"dryRun":        func(c *config.Config) any { return c.FileDryRun() },
	"confirmTimeout": func(c *config.Config) any {
		if c.ConfirmTimeout != "" {
			return c.ConfirmTimeout
		}
		return strings.TrimSuffix(revert.DefaultTimeout.String(), "0s") // "3m", as the screen says it
	},
	"checkReleases":       func(c *config.Config) any { return c.CheckReleases },
	"checkCVEs":           func(c *config.Config) any { return c.CheckCVEs },
	config.StatusGroupKey: func(c *config.Config) any { return c.StatusGroup },
}

// dnsKeys are the keys of DNS, which hardn does not read while
// config.DNSSupport is off: the screen lists them under Not used.
var dnsKeys = []string{"configureDns", "nameservers"}

// configValues are configValueOf's values for c, by key. JSON writes an
// object's keys sorted, so their order is fixed.
func configValues(c *config.Config) map[string]any {
	out := map[string]any{}
	for _, k := range screen.ConfigKeys() {
		if !config.DNSSupport && slices.Contains(dnsKeys, k) {
			continue
		}
		if f, ok := configValueOf[k]; ok {
			out[k] = f(c)
		}
	}
	return out
}

// HumanStatus renders run r for a person, at env, as the main menu draws
// the same reading: the host block, its reboot line among it, then the
// risk level with its gloss, then each status row with its factors under
// it, then the rows of what has a problem (StatusViewOf), each block
// after a blank line. The CVE's factors, which the main menu raises as
// its alert, stay lines under the SSH row. Off a terminal it is plain,
// each value whole, as hardn system-details prints. It is pure.
func HumanStatus(env term.Env, r StatusRun) string {
	c := statusCtx(env)
	var l risk.Level
	if r.RiskLevel != nil {
		l = *r.RiskLevel
	}
	v := StatusViewOf(r.Reports, l)
	var blocks []string
	for _, b := range []string{HeaderViewOf("", r.Header).Host.Render(c), v.Risk.Render(c), v.Status.Render(c), v.Info.Render(c)} {
		if b != "" {
			blocks = append(blocks, b)
		}
	}
	return strings.Join(blocks, strings.Repeat("\n", theme.SectionGap+1)) + "\n"
}

// WriteStatus writes HumanStatus's report of r on w, through env's writer,
// or the plain one off a terminal.
func WriteStatus(w io.Writer, env term.Env, r StatusRun) error {
	if _, err := io.WriteString(statusCtx(env).Env.Writer(w), HumanStatus(env, r)); err != nil {
		return fmt.Errorf("output: stdout: %w", err)
	}
	return nil
}

// statusCtx is the components' context for env: plain, each value whole,
// off a terminal (component.OffTerminal), as the readers' reports have it.
func statusCtx(env term.Env) component.Ctx {
	if !env.TTY {
		return component.OffTerminal()
	}
	return component.NewCtx(env)
}
