package output

import (
	"strconv"
	"strings"

	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/tools"
	"github.com/abbott/hardn/pkg/ui/component"
)

// DetailTools is System Details' Tools section: fail2ban, AIDE and auditd,
// as pkg/host/tools reads them. hardn neither installs nor configures them.
// A fact not known, or not read, is null: what only root reads is null as
// another user.
type DetailTools struct {
	Fail2ban DetailFail2ban `json:"fail2ban"`
	AIDE     DetailAIDE     `json:"aide"`
	Auditd   DetailAuditd   `json:"auditd"`
}

// DetailFail2ban is fail2ban: whether it is installed and its service runs,
// and its jails in fail2ban's order, [] for none, null where not read.
type DetailFail2ban struct {
	Installed *bool    `json:"installed"`
	Running   *bool    `json:"running"`
	Jails     []string `json:"jails"`
}

// DetailAIDE is AIDE: whether it is installed, whether its database is
// there, and whether something runs its check.
type DetailAIDE struct {
	Installed *bool `json:"installed"`
	Database  *bool `json:"database"`
	Scheduled *bool `json:"scheduled"`
}

// DetailAuditd is auditd: whether it is installed and its service runs, and
// how many rules the kernel has loaded, null where they were not counted.
type DetailAuditd struct {
	Installed *bool `json:"installed"`
	Running   *bool `json:"running"`
	Rules     *int  `json:"rules"`
}

// triPtr is t as the document has it: null for Unknown.
func triPtr(t detect.Tri) *bool {
	if t == detect.Unknown {
		return nil
	}
	return ptr(t == detect.Yes)
}

// DetailToolsOf is r as the document has it. The screen's rows are drawn
// from it too (ToolRows), so the two cannot say different things.
func DetailToolsOf(r tools.Reading) DetailTools {
	d := DetailTools{
		Fail2ban: DetailFail2ban{Installed: triPtr(r.Fail2ban.Installed), Running: triPtr(r.Fail2ban.Running)},
		AIDE:     DetailAIDE{Installed: triPtr(r.AIDE.Installed), Database: triPtr(r.AIDE.Database), Scheduled: triPtr(r.AIDE.Scheduled)},
		Auditd:   DetailAuditd{Installed: triPtr(r.Auditd.Installed), Running: triPtr(r.Auditd.Running)},
	}
	if r.Fail2ban.JailsRead {
		d.Fail2ban.Jails = append([]string{}, r.Fail2ban.Jails...)
	}
	if r.Auditd.RulesRead {
		d.Auditd.Rules = ptr(r.Auditd.Rules)
	}
	return d
}

// The Tools section's words, the screen's and the Markdown report's
// (approved by the maintainer).
const (
	toolFail2ban    = "fail2ban"
	toolAIDE        = "AIDE"
	toolAuditd      = "auditd"
	toolNotInstall  = "Not installed"
	toolNotKnown    = "Not known"
	toolNotRunning  = "Not running"
	toolRunning     = "Running"
	toolNoJails     = "Running, no jails"
	toolNoDatabase  = "No database"
	toolUnscheduled = "Database present, not scheduled"
	toolScheduled   = "Database present, scheduled"
	toolInstalled   = "Installed"
	toolNoRules     = "Running, no rules"
)

// ToolRows are the Tools section's three rows, always in this order:
// fail2ban, AIDE, auditd. A tool not installed is a plain "Not installed";
// one whose state is not established, "Not known". What only root reads is
// null as another user, so there an installed tool says no more than
// "Running", "Not running" or "Installed". A jail's name is the host's text:
// the caller makes it safe to show.
func ToolRows(d DetailTools) []component.KeyValue {
	return []component.KeyValue{fail2banRow(d.Fail2ban), aideRow(d.AIDE), auditdRow(d.Auditd)}
}

// toolState is the row of a tool's installed and running facts, and
// whether it runs, so its caller goes on: nil Installed or Running is Not
// known; Installed false, Not installed; Running false, Not running.
func toolState(key string, installed, running *bool) (component.KeyValue, bool) {
	switch {
	case installed == nil || *installed && running == nil:
		return component.KeyValue{Key: key, Value: toolNotKnown, State: component.ValueUnknown}, false
	case !*installed:
		return component.KeyValue{Key: key, Value: toolNotInstall, State: component.ValueNone}, false
	case !*running:
		return component.KeyValue{Key: key, Value: toolNotRunning, State: component.ValueWarn}, false
	}
	return component.KeyValue{Key: key, Value: toolRunning}, true
}

func fail2banRow(f DetailFail2ban) component.KeyValue {
	row, running := toolState(toolFail2ban, f.Installed, f.Running)
	switch {
	case !running || f.Jails == nil:
	case len(f.Jails) == 0:
		row.Value, row.State = toolNoJails, component.ValueWarn
	default:
		row.Value, row.State = toolRunning+", "+count(len(f.Jails), "jail")+": "+strings.Join(f.Jails, ", "), component.ValueOK
	}
	return row
}

func aideRow(a DetailAIDE) component.KeyValue {
	switch {
	case a.Installed == nil:
		return component.KeyValue{Key: toolAIDE, Value: toolNotKnown, State: component.ValueUnknown}
	case !*a.Installed:
		return component.KeyValue{Key: toolAIDE, Value: toolNotInstall, State: component.ValueNone}
	case a.Database == nil:
		return component.KeyValue{Key: toolAIDE, Value: toolInstalled}
	case !*a.Database:
		return component.KeyValue{Key: toolAIDE, Value: toolNoDatabase, State: component.ValueWarn}
	case a.Scheduled == nil:
		return component.KeyValue{Key: toolAIDE, Value: toolNotKnown, State: component.ValueUnknown}
	case !*a.Scheduled:
		return component.KeyValue{Key: toolAIDE, Value: toolUnscheduled, State: component.ValueWarn}
	}
	return component.KeyValue{Key: toolAIDE, Value: toolScheduled, State: component.ValueOK}
}

func auditdRow(a DetailAuditd) component.KeyValue {
	row, running := toolState(toolAuditd, a.Installed, a.Running)
	switch {
	case !running || a.Rules == nil:
	case *a.Rules == 0:
		row.Value, row.State = toolNoRules, component.ValueWarn
	default:
		row.Value, row.State = toolRunning+", "+count(*a.Rules, "rule"), component.ValueOK
	}
	return row
}

// count is "1 jail", "2 jails".
func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}
