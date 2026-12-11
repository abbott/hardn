//go:build mangen

// hardn gen-man: hardn's man pages, written from its command tree by
// cobra's doc package. Built only with -tags mangen, so the released binary
// neither has the command nor links go-md2man (the plan,
// _internal/docs/engineering/release/man-page-and-completions.md, unit B).
// scripts/packages.sh runs it; make check-man checks it.

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/cobra/doc"
	"github.com/spf13/pflag"

	"github.com/abbott/hardn/pkg/output"
)

func init() { rootCmd.AddCommand(genManCmd()) }

// genManCmd is `SOURCE_DATE_EPOCH=<unix time> hardn gen-man <dir>`: one
// page for each command into dir, hardn.1, hardn-check.1 and so on, dated
// SOURCE_DATE_EPOCH (the commit's time, as for the packages) so that the
// same commit gives the same bytes. Hidden: it is a build step.
func genManCmd() *cobra.Command {
	return &cobra.Command{
		Use:              "gen-man <dir>",
		Short:            "Write hardn's man pages into dir",
		Hidden:           true,
		Args:             cobra.ExactArgs(1),
		PersistentPreRun: func(*cobra.Command, []string) {},
		Run: func(cmd *cobra.Command, args []string) {
			date, err := sourceDate(os.Getenv("SOURCE_DATE_EPOCH"))
			if err != nil {
				sayError("%v", err)
				exit(output.ExitUsage)
			}
			if err := writeManPages(cmd.Root(), args[0], date, Version); err != nil {
				sayError("%v", err)
				exit(output.ExitError)
			}
		},
	}
}

// sourceDate is SOURCE_DATE_EPOCH, a Unix time in seconds, as a time in UTC.
func sourceDate(epoch string) (time.Time, error) {
	if epoch == "" {
		return time.Time{}, errors.New("hardn gen-man needs SOURCE_DATE_EPOCH, the pages' date as a Unix time")
	}
	s, err := strconv.ParseInt(epoch, 10, 64)
	if err != nil || s < 0 {
		return time.Time{}, fmt.Errorf("SOURCE_DATE_EPOCH %q is not a Unix time", epoch)
	}
	return time.Unix(s, 0).UTC(), nil
}

// noManPage are the commands that get no page: the completion script's
// command, documented on hardn(1)'s neighbours' help, and this one.
var noManPage = []string{"completion", "gen-man"}

// writeManPages writes a page for root and for each command under it into
// dir, in section 1, then adds to hardn(1) the sections cobra doesn't write
// (manExtra). It hides the commands in noManPage on root for good: run it
// once, in a process that does nothing after.
func writeManPages(root *cobra.Command, dir string, date time.Time, version string) error {
	root.DisableAutoGenTag = true
	for _, c := range root.Commands() {
		for _, name := range noManPage {
			if c.Name() == name {
				c.Hidden = true
			}
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	source := "hardn"
	if version != "" {
		source += " " + version
	}
	var write func(c *cobra.Command) error
	write = func(c *cobra.Command) error {
		d := date
		header := &doc.GenManHeader{Section: "1", Date: &d, Source: source, Manual: "hardn Manual"}
		var b bytes.Buffer
		if err := doc.GenMan(c, header, &b); err != nil {
			return err
		}
		page := tidyMan(b.Bytes(), date, c)
		if c == root {
			page = rootManPage(page)
		}
		name := strings.ReplaceAll(c.CommandPath(), " ", "-") + ".1"
		if err := os.WriteFile(filepath.Join(dir, name), page, 0o644); err != nil {
			return err
		}
		for _, sub := range c.Commands() {
			if !sub.IsAvailableCommand() || sub.IsAdditionalHelpTopicCommand() {
				continue
			}
			if err := write(sub); err != nil {
				return err
			}
		}
		return nil
	}
	return write(root)
}

// tidyMan makes cobra's page for c what mandoc -T lint passes, and its
// options read as hardn --help shows them: the date in .TH as 2026-12-09
// (cobra writes "Dec 2026"), NAME's dash as \- (a minus, not a hyphen),
// and each option a .TP item (manFlagHeading, manFlagText) where cobra
// writes "--ascii[=false]" and a tab before the text, in filled text. It
// drops the blank lines cobra leaves between them, each of which roff draws
// as a blank line beside the .PP or .TP that already spaces them.
func tidyMan(page []byte, date time.Time, c *cobra.Command) []byte {
	lines := strings.Split(string(page), "\n")
	out := make([]string, 0, len(lines))
	section := ""
	var flag *pflag.Flag // the option whose heading was the line before
	for i, l := range lines {
		switch {
		case l == "":
			continue
		case strings.HasPrefix(l, ".TH "):
			l = strings.Replace(l, `"`+date.Format("Jan 2006")+`"`, `"`+date.Format("2006-01-02")+`"`, 1)
		case strings.HasPrefix(l, ".SH "):
			section = l
		case section == ".SH NAME" && strings.Contains(l, " - "):
			l = strings.Replace(l, " - ", ` \- `, 1)
		case strings.HasPrefix(l, `\fB-`) && i+1 < len(lines) && strings.HasPrefix(lines[i+1], "\t"):
			if n := len(out); n > 0 && out[n-1] == ".PP" {
				out[n-1] = ".TP"
			} else {
				out = append(out, ".TP")
			}
			flag = nil
			if m := manFlagName.FindStringSubmatch(l); m != nil {
				flag = c.Flag(m[1])
			}
			if flag != nil {
				l = manFlagHeading(flag)
			} else {
				l = strings.ReplaceAll(l, "-", `\-`)
			}
		case strings.HasPrefix(l, "\t") && i > 0 && strings.HasPrefix(lines[i-1], `\fB-`):
			if flag != nil {
				l = manFlagText(flag)
			} else {
				l = strings.TrimPrefix(l, "\t")
			}
			flag = nil
		}
		out = append(out, l)
	}
	return []byte(strings.Join(out, "\n") + "\n")
}

// manFlagName finds the long name in cobra's option heading,
// "\fB--color\fP=auto".
var manFlagName = regexp.MustCompile(`\\fB--([A-Za-z0-9][A-Za-z0-9-]*)\\fP`)

// manFlagHeading is f's heading as --help words it: the names, then the
// value's name in italics where it takes one, "-f, --config string",
// "--color auto|always|never"; a switch's names alone, "--ascii".
func manFlagHeading(f *pflag.Flag) string {
	h := `\fB\-\-` + strings.ReplaceAll(f.Name, "-", `\-`) + `\fP`
	if f.Shorthand != "" && f.ShorthandDeprecated == "" {
		h = `\fB\-` + f.Shorthand + `\fP, ` + h
	}
	if name, _ := pflag.UnquoteUsage(f); name != "" {
		h += ` \fI` + name + `\fP`
	}
	return h
}

// manFlagText is f's text as --help words it: its usage, then its default
// where it has one that is not the zero value, "(default auto)".
func manFlagText(f *pflag.Flag) string {
	_, usage := pflag.UnquoteUsage(f)
	switch f.DefValue {
	case "", "false", "0", "0s", "[]", "<nil>":
	default:
		if f.Value.Type() == "string" {
			usage += fmt.Sprintf(" (default %q)", f.DefValue)
		} else {
			usage += " (default " + f.DefValue + ")"
		}
	}
	return usage
}

// rootManPage adds to hardn(1) what cobra doesn't write: FILES,
// ENVIRONMENT and EXIT STATUS before SEE ALSO, and in SEE ALSO the pages
// of what hardn configures and the website.
func rootManPage(page []byte) []byte {
	const seeAlso = "\n.SH SEE ALSO\n"
	i := bytes.Index(page, []byte(seeAlso))
	if i < 0 {
		return append(append(page, manSections...), manSeeAlso...)
	}
	out := append([]byte{}, page[:i+1]...)
	out = append(out, manSections...)
	out = append(out, page[i+1:]...)
	return append(out, manSeeAlso...)
}

// manSeeAlso ends hardn(1)'s SEE ALSO, after cobra's list of the
// commands' pages.
var manSeeAlso = []byte(`.PP
\fBsshd_config\fP(5), \fBsudoers\fP(5), \fBufw\fP(8), \fBfirewall\-cmd\fP(1), \fBsysctl.d\fP(5)
.PP
https://hardn.sh/docs
`)

// manSections are hardn(1)'s FILES, ENVIRONMENT and EXIT STATUS. The facts
// are docs/files.md's, docs/configuration.md's and pkg/output's exit
// statuses; the full lists are on the website.
var manSections = []byte(`.SH FILES
.TP
\fI/etc/hardn/hardn.yml\fP
The configuration. hardn reads the first it finds of: the file \fB\-f\fP names, \fB$HARDN_CONFIG\fP, \fI/etc/hardn/hardn.yml\fP, \fI~/.config/hardn/hardn.yml\fP, \fI~/.hardn.yml\fP and \fI./hardn.yml\fP.
.TP
\fI/etc/hardn/hardn.yml.example\fP
The example configuration, written by a live run where it is missing.
.TP
\fI/etc/ssh/sshd_config.d/00\-hardn.conf\fP
The SSH settings hardn sets.
.TP
\fI/var/log/hardn.log\fP
hardn's log.
.TP
\fI/var/log/hardn/audit.jsonl\fP
The audit log: one line for each plan shown and each change made.
.TP
\fI/var/backups/hardn/\fP
One directory for each run, with the files backed up before its change.
.TP
\fI/var/lib/hardn/\fP
The change waiting for \fBhardn confirm\fP, the baseline \fBhardn check \-\-accept\fP saves, and the files hardn created or edited.
.TP
\fI/var/lib/hardn\-status/status.json\fP
The document \fBhardn status \-\-save\fP writes, readable by root and the group hardn.yml's \fBstatusGroup\fP names.
.PP
Every file hardn writes: https://hardn.sh/docs/files
.SH ENVIRONMENT
.TP
\fBHARDN_CONFIG\fP
The configuration file, where \fB\-f\fP is not given. \fBsudo\fP and \fBdoas\fP drop it: use \fBsudo hardn \-f "$HARDN_CONFIG"\fP.
.TP
\fBHARDN_ASCII\fP, \fBHARDN_PLAIN\fP, \fBHARDN_THEME\fP
As \fB\-\-ascii\fP, \fB\-\-plain\fP and \fB\-\-theme\fP.
.TP
\fBNO_COLOR\fP
No colour, where \fB\-\-color\fP is not given.
.SH EXIT STATUS
.TP
\fB0\fP
Success: nothing needed changing, or every change was applied, one waiting for \fBhardn confirm\fP included.
.TP
\fB1\fP
An error or a refusal. What the run applied, it rolled back.
.TP
\fB2\fP
Bad flags or configuration.
.TP
\fB3\fP
A check or a plan found changes to make, or they were declined.
.TP
\fB130\fP
Interrupted.
`)
