//go:build mangen

package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/abbott/hardn/pkg/output"
)

// manEpoch is the pages' date in these tests: 2026-12-09 08:39:51 UTC.
const manEpoch = "1796836791"

// genMan runs hardn gen-man into a new directory with SOURCE_DATE_EPOCH
// epoch, through the root command as hardn runs it (cobra's own help and
// completion commands added), and returns the directory and the run.
func genMan(t *testing.T, epoch string) (string, result) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "man")
	t.Setenv("SOURCE_DATE_EPOCH", epoch)
	return dir, runHardn(t, hostUnreachable, "gen-man", dir)
}

// TestManPages: a page for each command but completion and gen-man, each
// dated SOURCE_DATE_EPOCH, with hardn(1)'s sections in order, every
// visible flag, no hidden one, and nothing mandoc -T lint warns of that
// tidyMan removes: no blank line, no tab, no "Dec 2026" date; and, where
// mandoc is installed, no warning from mandoc -T lint. The same date gives
// the same bytes. Nothing needs root and no host step runs.
func TestManPages(t *testing.T) {
	dir, r := genMan(t, manEpoch)
	if r.ended || r.stderr != "" || len(r.reached) != 0 {
		t.Fatalf("ended %v (%d), reached %v; stderr:\n%s", r.ended, r.code, r.reached, r.stderr)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	want := []string{"hardn-check.1", "hardn-config.1", "hardn-confirm.1", "hardn-rollback.1", "hardn-status.1", "hardn-system-details.1", "hardn.1"}
	if !slices.Equal(names, want) {
		t.Fatalf("pages %v, want %v", names, want)
	}
	for _, name := range names {
		page := read(t, filepath.Join(dir, name))
		title := strings.ToUpper(strings.TrimSuffix(name, ".1"))
		if th := fmt.Sprintf(".TH %q \"1\" \"2026-12-09\"", title); !strings.Contains(page, th) {
			t.Errorf("%s: no %s line:\n%.200s", name, th, page)
		}
		if strings.Contains(page, "\n\n") || strings.Contains(page, "\t") || strings.Contains(page, "Dec 2026") {
			t.Errorf("%s has a blank line, a tab or cobra's date", name)
		}
		if strings.Contains(page, "completion") || strings.Contains(page, "gen-man") {
			t.Errorf("%s names completion or gen-man", name)
		}
		if strings.Contains(page, "[=") || strings.Contains(page, `\fP=`) {
			t.Errorf("%s has an option in cobra's style, \"--ascii[=false]\" or \"--color=auto\"", name)
		}
	}

	root := read(t, filepath.Join(dir, "hardn.1"))
	at := -1
	for _, sh := range []string{"NAME", "SYNOPSIS", "DESCRIPTION", "OPTIONS", "FILES", "ENVIRONMENT", "EXIT STATUS", "SEE ALSO"} {
		i := strings.Index(root, "\n.SH "+sh+"\n")
		if i <= at {
			t.Errorf("hardn(1): .SH %s missing or out of order", sh)
		}
		at = i
	}
	if !strings.Contains(root, "\nhardn \\- Linux hardening tool\n") {
		t.Errorf("hardn(1): NAME is not \"hardn \\- ...\"")
	}
	rootCmd.LocalFlags().VisitAll(func(f *pflag.Flag) {
		entry := `\fB\-\-` + strings.ReplaceAll(f.Name, "-", `\-`) + `\fP`
		if got := strings.Contains(root, entry); got == f.Hidden {
			t.Errorf("hardn(1): --%s (hidden %v) shown %v", f.Name, f.Hidden, got)
		}
	})
	// Each option as --help words it: a switch's names alone, a value's
	// name in italics, a default that is not the zero value after the text.
	for _, want := range []string{
		"\n.TP\n\\fB\\-\\-ascii\\fP\nUse ASCII glyphs only",
		"\n.TP\n\\fB\\-\\-color\\fP \\fIauto|always|never\\fP\nWhen to colour the output; auto colours a terminal unless NO_COLOR is set or TERM is dumb (default auto)\n",
		"\n.TP\n\\fB\\-f\\fP, \\fB\\-\\-config\\fP \\fIstring\\fP\nSpecify configuration file path\n",
		"\n.TP\n\\fB\\-\\-confirm\\-timeout\\fP \\fIduration\\fP\n",
	} {
		if !strings.Contains(root, want) {
			t.Errorf("hardn(1) has no %q", want)
		}
	}
	if !strings.Contains(root, "\n.TP\n\\fI/var/lib/hardn\\-status/status.json\\fP\n") {
		t.Errorf("hardn(1): FILES has no status.json")
	}
	if status := read(t, filepath.Join(dir, "hardn-status.1")); !strings.Contains(status, "\n.TP\n\\fB\\-\\-save\\fP\n") {
		t.Errorf("hardn-status(1) has no --save")
	}
	for _, code := range []int{output.ExitOK, output.ExitError, output.ExitUsage, output.ExitChanges, output.ExitInterrupted} {
		if !strings.Contains(root, "\n.TP\n\\fB"+strconv.Itoa(code)+"\\fP\n") {
			t.Errorf("hardn(1): EXIT STATUS has no %d", code)
		}
	}

	// mandoc's lint, where mandoc is installed: no warning on any page.
	if mandoc, err := exec.LookPath("mandoc"); err == nil {
		args := []string{"-T", "lint", "-W", "warning"}
		for _, name := range names {
			args = append(args, filepath.Join(dir, name))
		}
		if out, err := exec.Command(mandoc, args...).CombinedOutput(); err != nil || len(out) != 0 {
			t.Errorf("mandoc -T lint: %v\n%s", err, out)
		}
	} else {
		t.Log("mandoc is not installed: the pages are not linted")
	}

	again, _ := genMan(t, manEpoch)
	for _, name := range names {
		if !bytes.Equal([]byte(read(t, filepath.Join(dir, name))), []byte(read(t, filepath.Join(again, name)))) {
			t.Errorf("%s: two runs with the same SOURCE_DATE_EPOCH differ", name)
		}
	}
}

// TestGenManDate: without SOURCE_DATE_EPOCH, or with one that is not a
// Unix time, hardn gen-man writes nothing and ends with a usage error.
func TestGenManDate(t *testing.T) {
	for _, epoch := range []string{"", "x", "-1"} {
		t.Run(strconv.Quote(epoch), func(t *testing.T) {
			dir, r := genMan(t, epoch)
			if !r.ended || r.code != output.ExitUsage || !strings.Contains(r.stderr, "SOURCE_DATE_EPOCH") {
				t.Errorf("ended %v with %d; stderr:\n%s", r.ended, r.code, r.stderr)
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Errorf("%s was made: %v", dir, err)
			}
		})
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
