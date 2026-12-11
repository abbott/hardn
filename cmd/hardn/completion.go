package main

import (
	"fmt"
	"io"
	"sync"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// completionShells are the shells hardn completion writes a script for.
// hardn runs on Linux alone, so cobra's PowerShell script is not offered.
var completionShells = []string{"bash", "zsh", "fish"}

// The value lists the completions offer, each the values the flag's Set
// takes (colorValue, themeValue, the commands' --output).
var (
	colorValues        = []string{"auto", "always", "never"}
	themeValues        = []string{"dark", "light", "auto"}
	outputValues       = []string{"json"}
	detailOutputValues = []string{"json", "markdown"}
)

func init() {
	// hardn's own completion command, in place of cobra's: bash, zsh and
	// fish, and a stdout that holds the script alone (completionCmd).
	rootCmd.CompletionOptions.DisableDefaultCmd = true
	rootCmd.AddCommand(completionCmd())
}

// completionCmd is `hardn completion bash|zsh|fish`: the shell's completion
// script on stdout. It reads nothing and needs no root. Its PersistentPreRun
// is its own, and empty: no revert notice and no --no-color warning, so
// that what the shell sources is the script and nothing else.
func completionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "completion bash|zsh|fish",
		Short: "Print the shell completion script for bash, zsh or fish",
		Long: `Print the completion script for bash, zsh or fish on stdout. It completes
hardn's commands, its flags, and the values of --color, --theme and --output.

Load it for the current shell:
  source <(hardn completion bash)
  source <(hardn completion zsh)
  hardn completion fish | source

A Linux package installs it for every new shell. After the install script,
install it yourself:
  hardn completion bash | sudo tee /usr/share/bash-completion/completions/hardn >/dev/null
  hardn completion zsh | sudo tee /usr/share/zsh/site-functions/_hardn >/dev/null
  hardn completion fish > ~/.config/fish/completions/hardn.fish

On Debian and Ubuntu, zsh reads /usr/share/zsh/vendor-completions in place of
/usr/share/zsh/site-functions.`,
		Args:                  cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs),
		ValidArgs:             completionShells,
		DisableFlagsInUseLine: true,
		PersistentPreRun:      func(*cobra.Command, []string) {},
		Run: func(cmd *cobra.Command, args []string) {
			if err := writeCompletion(cmd.Root(), args[0], cmd.OutOrStdout()); err != nil {
				sayError("%v", err)
				exit(1)
			}
		},
	}
}

// writeCompletion writes shell's completion script for root to w.
func writeCompletion(root *cobra.Command, shell string, w io.Writer) error {
	switch shell {
	case "bash":
		return root.GenBashCompletionV2(w, true)
	case "zsh":
		return root.GenZshCompletion(w)
	case "fish":
		return root.GenFishCompletion(w, true)
	}
	return fmt.Errorf("no completion script for %q: bash, zsh or fish", shell)
}

// isCompletionRequest reports whether cmd is cobra's hidden __complete
// command, which a completion script runs at each Tab: rootPreRun says
// nothing for it, and reads no journal.
func isCompletionRequest(cmd *cobra.Command) bool {
	n := cmd.Name()
	return n == cobra.ShellCompRequestCmd || n == cobra.ShellCompNoDescRequestCmd
}

// completionsOnce registers the completions once, from start, when every
// file's init has added its commands and flags (revert.go's run after
// main.go's).
var completionsOnce sync.Once

// registerCompletions gives each flag that takes a value, and each
// command's arguments, what Tab offers: the value lists above, files for
// -f (hardn.yml), and nothing for the rest, where cobra would offer every
// file in the directory.
func registerCompletions() {
	fixed := func(cmd *cobra.Command, flag string, values []string) {
		mustRegister(cmd.RegisterFlagCompletionFunc(flag, cobra.FixedCompletions(values, cobra.ShellCompDirectiveNoFileComp)))
	}
	fixed(rootCmd, "color", colorValues)
	fixed(rootCmd, "theme", themeValues)
	fixed(rootCmd, "output", outputValues)
	mustRegister(rootCmd.MarkPersistentFlagFilename("config", "yml", "yaml"))
	for _, c := range rootCmd.Commands() {
		switch c.Name() {
		case "check", "status":
			fixed(c, "output", outputValues)
		case "system-details":
			fixed(c, "output", detailOutputValues)
		}
	}
	noFiles(rootCmd)
}

// noFiles gives every command under cmd, cmd too, nothing to offer for its
// arguments and for each flag that takes a value, where nothing above gave
// it a list or a file pattern.
func noFiles(cmd *cobra.Command) {
	if cmd.ValidArgsFunction == nil && len(cmd.ValidArgs) == 0 {
		cmd.ValidArgsFunction = cobra.NoFileCompletions
	}
	cmd.LocalFlags().VisitAll(func(f *pflag.Flag) {
		if f.Value.Type() == "bool" || len(f.Annotations[cobra.BashCompFilenameExt]) > 0 {
			return
		}
		if _, ok := cmd.GetFlagCompletionFunc(f.Name); ok {
			return
		}
		mustRegister(cmd.RegisterFlagCompletionFunc(f.Name, cobra.NoFileCompletions))
	})
	for _, c := range cmd.Commands() {
		noFiles(c)
	}
}

// mustRegister panics on a registration cobra refuses: a flag that is not
// there, or one registered twice, which only a change to hardn can cause.
func mustRegister(err error) {
	if err != nil {
		panic(err)
	}
}
