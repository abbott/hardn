package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

// SystemDetailsForm is what hardn system-details' flags ask for: the JSON document,
// the Markdown report or the report, and the warnings to say first. JSON and
// Markdown are never both set.
type SystemDetailsForm struct {
	JSON     bool
	Markdown bool
	Warnings []string
}

// The flags' words (refactor plan slice 1, unit (d)), adopted 2026-10-31.
const (
	sdUseJSON     = "use --output json"
	sdUseFormat   = "use --output json or --output markdown"
	sdDeprecated  = "%s is deprecated: %s"
	sdRefused     = "hardn: %s is refused: %s"
	sdTextDefault = "text is the default"
	sdNoFilter    = "nothing filters the report"
	sdUseRedirect = "use > file"
	sdAlone       = "run it without %s"
)

// rootOperations are root's flags that run something, each with the name a refusal
// gives it. Root's others (-f, -u, -n, -v, --no-color) change nothing here.
var rootOperations = []struct{ flag, name string }{
	{"print-logs", "-p"},
	{"create-user", "-c"},
	{"disable-root", "-d"},
	{"configure-dns", "-g"},
	{"configure-ufw", "-w"},
	{"run-all", "-r"},
}

// refuseRootOperations is the refusal of the first of root's operation flags given
// to command, which would not run it; nil where none is.
func refuseRootOperations(given func(name string) bool, command string) error {
	for _, op := range rootOperations {
		if given(op.flag) {
			return fmt.Errorf(sdRefused, op.name, fmt.Sprintf(sdAlone, command))
		}
	}
	return nil
}

// systemDetailsFlags are the command's flags as given. -E, -S, -O, --json and --yaml
// never did anything and are in no release, so only --output shows in its help.
type systemDetailsFlags struct {
	output, format, section, export string
	json, yaml                      bool
}

// form is decision 1 (a) (gallery-system-details.md §5): --output json is the JSON
// form; --json and -O json become it with a warning; -O text is accepted with a
// warning; --yaml, -O yaml, -S and -E are refused, as is any other value of --output
// or -O. --output markdown is the Markdown report, the report to hand over; the
// deprecated flags beside it still warn, and --output decides. A flag counts as given whatever its value, as --yaml=false. Root's operation
// flags, which this command would not run, are refused too. given says which flags
// were on the command line. A refusal is the error, for exit status 2 (output.ExitUsage).
func (f systemDetailsFlags) form(given func(name string) bool) (SystemDetailsForm, error) {
	if err := refuseRootOperations(given, "system-details"); err != nil {
		return SystemDetailsForm{}, err
	}
	switch {
	case given("yaml"):
		return SystemDetailsForm{}, fmt.Errorf(sdRefused, "--yaml", sdUseJSON)
	case given("format") && f.format != "json" && f.format != "text":
		return SystemDetailsForm{}, fmt.Errorf(sdRefused, "-O "+f.format, sdUseJSON)
	case given("output") && f.output != "json" && f.output != "markdown":
		return SystemDetailsForm{}, fmt.Errorf(sdRefused, "--output "+f.output, sdUseFormat)
	case given("section"):
		return SystemDetailsForm{}, fmt.Errorf(sdRefused, "-S", sdNoFilter)
	case given("export"):
		return SystemDetailsForm{}, fmt.Errorf(sdRefused, "-E", sdUseRedirect)
	}
	markdown := given("output") && f.output == "markdown"
	form := SystemDetailsForm{JSON: given("output") && !markdown, Markdown: markdown}
	if given("json") {
		form.JSON = form.JSON || f.json && !markdown
		form.Warnings = append(form.Warnings, fmt.Sprintf(sdDeprecated, "--json", sdUseJSON))
	}
	if given("format") {
		if f.format == "json" {
			form.JSON = !markdown
			form.Warnings = append(form.Warnings, fmt.Sprintf(sdDeprecated, "-O json", sdUseJSON))
		} else {
			form.Warnings = append(form.Warnings, fmt.Sprintf(sdDeprecated, "-O text", sdTextDefault))
		}
	}
	return form, nil
}

// systemDetailsCmd returns the system-details command, whose flags it reads and whose
// work is run's, cmd/hardn's, which has the host and the terminal: run gets the form,
// or the refusal.
func systemDetailsCmd(run func(SystemDetailsForm, error)) *cobra.Command {
	var f systemDetailsFlags
	cmd := &cobra.Command{
		Use:   "system-details",
		Short: "Display detailed system summary",
		Long:  `Print the host's report: OS and kernel, host and IPs, users, CPU and load, disk, memory, last login, and the tools fail2ban, AIDE and auditd. Save it with > file. --output json prints it as hardn's JSON document. --output markdown prints a report to hand over: the host, its risk level, each control's status and the findings.`,
		Run: func(cmd *cobra.Command, _ []string) {
			run(f.form(cmd.Flags().Changed))
		},
	}
	cmd.Flags().StringVar(&f.output, "output", "", "Print the report in this format (json, markdown)")
	cmd.Flags().StringVarP(&f.export, "export", "E", "", "Refused: use > file")
	cmd.Flags().StringVarP(&f.section, "section", "S", "", "Refused: nothing filters the report")
	cmd.Flags().StringVarP(&f.format, "format", "O", "text", "Deprecated: use --output json")
	cmd.Flags().BoolVar(&f.json, "json", false, "Deprecated: use --output json")
	cmd.Flags().BoolVar(&f.yaml, "yaml", false, "Refused: use --output json")
	for _, name := range []string{"export", "section", "format", "json", "yaml"} {
		_ = cmd.Flags().MarkHidden(name)
	}
	return cmd
}

// configCmd returns the config command, which has no flag of its own: run gets the
// refusal of root's operation flags, or nil.
func configCmd(run func(error)) *cobra.Command {
	return &cobra.Command{
		Use:   "config",
		Short: "Show hardn.yml: the file hardn reads and each key's value",
		Long: `Print which hardn.yml hardn reads (-f, then HARDN_CONFIG, then the search path) and each key's value, as the main menu's Configuration shows them. It changes nothing and doesn't need root.

It shows the file for the user who runs it: HARDN_CONFIG and the home directory are that user's. To see what sudo hardn reads, run sudo hardn config.`,
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			run(refuseRootOperations(cmd.Flags().Changed, "config"))
		},
	}
}
