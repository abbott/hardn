package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

// runCompletion runs hardn with args as root, with stdout in a buffer, and
// fails the test if the run reads the change journal (revertHost): neither
// hardn completion nor a completion script's request does.
func runCompletion(t *testing.T, args ...string) (result, string) {
	t.Helper()
	completionsOnce.Do(registerCompletions)
	var out bytes.Buffer
	r := runHardnWith(t, hostUnreachable, func() {
		prevEUID, prevHost := revertEUID, revertHost
		revertEUID = func() int { return 0 }
		revertHost = func() host.System {
			t.Errorf("hardn %s read the change journal", strings.Join(args, " "))
			return hostfake.New(host.Options{})
		}
		rootCmd.SetOut(&out)
		t.Cleanup(func() {
			revertEUID, revertHost = prevEUID, prevHost
			rootCmd.SetOut(nil)
		})
	}, args...)
	return r, out.String()
}

// TestCompletionScript: hardn completion bash, zsh and fish each print their
// shell's script on stdout and nothing else, as root too: no revert notice,
// nothing on stderr, no host step.
func TestCompletionScript(t *testing.T) {
	for shell, first := range map[string]string{
		"bash": "# bash completion V2 for hardn",
		"zsh":  "#compdef hardn",
		"fish": "# fish completion for hardn",
	} {
		t.Run(shell, func(t *testing.T) {
			r, out := runCompletion(t, "completion", shell)
			if r.ended || r.stderr != "" || len(r.reached) != 0 {
				t.Fatalf("ended %v (%d), reached %v; stderr:\n%s", r.ended, r.code, r.reached, r.stderr)
			}
			if !strings.HasPrefix(out, first) {
				t.Errorf("the script starts %.60q, want %q", out, first)
			}
		})
	}
}

// TestCompletionValues: what Tab offers, as a completion script asks for it
// (cobra's __complete): the value lists, hardn.yml's extensions for -f,
// the shells, and nothing at all where hardn has nothing to offer.
func TestCompletionValues(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string // the offers, one a line, then the directive's line
	}{
		{[]string{"--color", ""}, "auto\nalways\nnever\n:4"},
		{[]string{"--theme", ""}, "dark\nlight\nauto\n:4"},
		{[]string{"--output", ""}, "json\n:4"},
		{[]string{"check", "--output", ""}, "json\n:4"},
		{[]string{"status", "--output", ""}, "json\n:4"},
		{[]string{"status", "--sa"}, "--save\n:4"},
		{[]string{"system-details", "--output", ""}, "json\nmarkdown\n:4"},
		{[]string{"-f", ""}, "yml\nyaml\n:8"},
		{[]string{"-u", ""}, ":4"},
		{[]string{"--confirm-timeout", ""}, ":4"},
		{[]string{"rollback", ""}, ":4"},
		{[]string{"confirm", ""}, ":4"},
		{[]string{"completion", ""}, "bash\nzsh\nfish\n:4"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			r, out := runCompletion(t, append([]string{cobra.ShellCompNoDescRequestCmd}, tc.args...)...)
			if r.ended || r.stderr != "" {
				t.Fatalf("ended %v (%d); stderr:\n%s", r.ended, r.code, r.stderr)
			}
			if got := strings.TrimSpace(out); got != tc.want {
				t.Errorf("offers:\n%s\nwant:\n%s", got, tc.want)
			}
		})
	}
}

// TestCompletionNeverOffersFiles: every visible flag that takes a value, on
// every command, offers its list, hardn.yml's extensions, or nothing:
// never cobra's default, every file in the directory (directive 0). A new
// flag fails here until registerCompletions gives it one of those.
func TestCompletionNeverOffersFiles(t *testing.T) {
	completionsOnce.Do(registerCompletions)
	var walk func(c *cobra.Command, path []string)
	walk = func(c *cobra.Command, path []string) {
		if c.Hidden || c.Name() == "help" {
			return
		}
		c.LocalFlags().VisitAll(func(f *pflag.Flag) { // the root's own persistent flags among them
			if f.Hidden || f.Value.Type() == "bool" {
				return
			}
			args := append(append([]string{cobra.ShellCompNoDescRequestCmd}, path...), "--"+f.Name, "")
			_, out := runCompletion(t, args...)
			if strings.HasSuffix(strings.TrimSpace(out), "\n:0") || strings.TrimSpace(out) == ":0" {
				t.Errorf("%s --%s offers every file", strings.Join(append([]string{"hardn"}, path...), " "), f.Name)
			}
		})
		for _, sub := range c.Commands() {
			walk(sub, append(append([]string{}, path...), sub.Name()))
		}
	}
	walk(rootCmd, nil)
}

// TestCompletionHiddenFlags: a hidden flag is not offered: -g with DNS
// support off, and system-details' retired flags.
func TestCompletionHiddenFlags(t *testing.T) {
	_, root := runCompletion(t, cobra.ShellCompNoDescRequestCmd, "--")
	if !strings.Contains(root, "--color\n") {
		t.Fatalf("no --color among the root's flags:\n%s", root)
	}
	if !config.DNSSupport && strings.Contains(root, "--configure-dns") {
		t.Errorf("--configure-dns offered with DNS support off:\n%s", root)
	}
	_, sd := runCompletion(t, cobra.ShellCompNoDescRequestCmd, "system-details", "--")
	for _, hidden := range []string{"--yaml", "--json", "--format", "--export", "--section"} {
		if strings.Contains(sd, hidden+"\n") {
			t.Errorf("system-details offers %s:\n%s", hidden, sd)
		}
	}
}
