package output_test

import (
	"encoding/json"
	"io/fs"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/host/detect"
	"github.com/abbott/hardn/pkg/host/tools"
	"github.com/abbott/hardn/pkg/output"
)

// TestDetailTools: the document's tools: null for a fact not known or not
// read, [] for jails read and none, 0 for rules counted and none; what only
// root reads null as another user.
func TestDetailTools(t *testing.T) {
	yes, no := detect.Yes, detect.No
	for _, tt := range []struct {
		name string
		r    tools.Reading
		want string
	}{
		{"none installed", tools.Reading{Root: yes, Fail2ban: tools.Fail2ban{Installed: no}, AIDE: tools.AIDE{Installed: no}, Auditd: tools.Auditd{Installed: no}},
			`{"fail2ban":{"installed":false,"running":null,"jails":null},"aide":{"installed":false,"database":null,"scheduled":null},"auditd":{"installed":false,"running":null,"rules":null}}`},
		{"running, none", tools.Reading{Root: yes, Fail2ban: tools.Fail2ban{Installed: yes, Running: yes, Jails: []string{}, JailsRead: true},
			AIDE: tools.AIDE{Installed: yes, Database: no, Scheduled: yes}, Auditd: tools.Auditd{Installed: yes, Running: yes, RulesRead: true}},
			`{"fail2ban":{"installed":true,"running":true,"jails":[]},"aide":{"installed":true,"database":false,"scheduled":true},"auditd":{"installed":true,"running":true,"rules":0}}`},
		{"not read", tools.Reading{Root: no, Fail2ban: tools.Fail2ban{Installed: yes, Running: yes, JailsErr: fs.ErrPermission},
			AIDE: tools.AIDE{Err: fs.ErrPermission}, Auditd: tools.Auditd{Installed: yes, Running: no}},
			`{"fail2ban":{"installed":true,"running":true,"jails":null},"aide":{"installed":null,"database":null,"scheduled":null},"auditd":{"installed":true,"running":false,"rules":null}}`},
	} {
		got, err := json.Marshal(output.DetailToolsOf(tt.r))
		if err != nil || string(got) != tt.want {
			t.Errorf("%s: %s, %v\nwant %s", tt.name, got, err, tt.want)
		}
	}
}

// TestMarkdownTools: the Markdown report's Tools part is last, in the
// screen's words (output.ToolRows), a jail's name made safe: a value with
// markup is code.
func TestMarkdownTools(t *testing.T) {
	r := wholeReport()
	r.Tools.Fail2ban.Jails = []string{"sshd", "<b>[x](http://e.test)"}
	md := output.Markdown(detailsRun(r), output.MarkdownOptions{})
	i := strings.Index(md, "\n## Tools\n\n")
	if i < 0 || i < strings.Index(md, "\n## Last login\n") {
		t.Fatalf("no Tools part after Last login:\n%s", md)
	}
	part := md[i+len("\n## Tools\n\n"):]
	// The name holds markup, so mdText shows the value as code: no tag, no link.
	want := "- fail2ban: `Running, 2 jails: sshd, <b>[x](http://e.test)`\n- AIDE: Database present, scheduled\n- auditd: Running, 12 rules\n"
	if part != want {
		t.Errorf("the Tools part:\n%s\nwant:\n%s", part, want)
	}
}
