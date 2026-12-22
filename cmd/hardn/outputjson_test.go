package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/config"
	"github.com/abbott/hardn/pkg/engine"
	planner "github.com/abbott/hardn/pkg/engine/runall"
	hostdns "github.com/abbott/hardn/pkg/host/dns"
	"github.com/abbott/hardn/pkg/output"
	"github.com/abbott/hardn/pkg/ui/term"
)

// --output json on the operation flags (_internal/docs/engineering/engine/design-ansible.md §4.1,
// adopted 2026-11-18): stdout holds one document, the run's audit record's,
// and nothing else; the exit status is the flag's. Each document is pinned by
// a golden under testdata/json, its plan's id written <id>.

// jsonTestVersion is hardn's version while these tests run.
const jsonTestVersion = "0.0.0-json-test"

// runAllSkipYML asks Run All for the firewall, which ufw's absence skips,
// and the nameservers, a plain plan.
const runAllSkipYML = "enableUfwSshPolicy: true\n" + runAllDNSYML

// updatingGoldens reports whether the test runs with -update, which
// pkg/ui/uitest defines and this package's tests link.
func updatingGoldens() bool {
	f := flag.Lookup("update")
	return f != nil && f.Value.String() == "true"
}

// oneDocument fails t unless out is exactly one JSON value, an object, and a
// newline, nothing before or after it; it returns the document.
func oneDocument(t *testing.T, out string) output.Document {
	t.Helper()
	if !strings.HasPrefix(out, "{") || !strings.HasSuffix(out, "}\n") {
		t.Fatalf("stdout is not one JSON object and a newline:\n%s", out)
	}
	dec := json.NewDecoder(strings.NewReader(out))
	var v map[string]any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("stdout: %v:\n%s", err, out)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		t.Fatalf("stdout holds more than one document (%v):\n%s", err, out)
	}
	var d output.Document
	if err := json.Unmarshal([]byte(out), &d); err != nil {
		t.Fatalf("stdout as a Document: %v", err)
	}
	return d
}

// otherChangeID is a change's id (revert's, its time and eight hex digits).
var otherChangeID = regexp.MustCompile(`\d{8}T\d{6}Z-[0-9a-f]{8}`)

// jsonGolden compares out, the plan's id written <id> and any other change's
// <other-id>, with testdata/json/<name>.json, or rewrites it under -update.
func jsonGolden(t *testing.T, name, out string, d output.Document) {
	t.Helper()
	got := []byte(out)
	if d.Result.ID != "" {
		got = bytes.ReplaceAll(got, []byte(d.Result.ID), []byte("<id>"))
	}
	got = otherChangeID.ReplaceAll(got, []byte("<other-id>")) // a change pending's
	path := filepath.Join("testdata", "json", name+".json")
	if updatingGoldens() {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./cmd/hardn -run TestOutputJSON -update to create it)", err)
	}
	if !bytes.Equal(want, got) {
		t.Errorf("%s does not match.\n--- want\n%s\n--- got\n%s", path, want, got)
	}
}

// TestOutputJSON: each operation flag with --output json prints one document
// on stdout and nothing else, with the exit status the flag has without it:
// -g applied, nothing to do, changes without --yes (2, a terminal on stdin or
// not), -n -g's plan (3) and nothing to do (0), a change pending
// (CHANGE_PENDING, 1), an apply rolled back (1, result.rollback) and the
// host changed between the plan and the apply (PLAN_CHANGED, 1); -c applied, and refused by its guard; the
// lockout-risk plans of -d, -w and -r refused, PLAN_REFUSED, result.risk
// lockout, off a terminal and on one, where nothing asks for the hostname;
// -w on Rocky Linux refused before its plan, FIREWALL_EL_READ_ONLY; -r's
// rows skipped in errors[], its plain plan applied with --yes (0), on a
// terminal too, where without --yes it is CONFIRMATION_REQUIRED (2), the
// hostname given on stdin never asked for. Nothing is asked or drawn: stdout
// holds the document alone.
func TestOutputJSON(t *testing.T) {
	type run func(t *testing.T) (result, *dnsSeams)
	g := func(host string, env func() term.Env, args ...string) run {
		return func(t *testing.T) (result, *dnsSeams) {
			h, cfg := newDNSHost(t, host, dnsTestList)
			return runG(t, h, cfg, func(*dnsSeams) {
				if env != nil {
					stdoutEnv = env
				}
			}, args...)
		}
	}
	c := func(refused bool, args ...string) run {
		return func(t *testing.T) (result, *dnsSeams) {
			h, cfg := newUsersHost(t)
			was := createRefuse
			t.Cleanup(func() { createRefuse = was })
			return runC(t, h, cfg, func(*dnsSeams) {
				if refused {
					createRefuse = func(*engine.Plan) error { return refuseCreateLockoutRisk(&engine.Plan{Risk: engine.RiskLockout}) }
				}
			}, args...)
		}
	}
	d := func(env func() term.Env, args ...string) run {
		return func(t *testing.T) (result, *dnsSeams) {
			h, cfg := newSSHHost(t, "debian13")
			return runD(t, h, cfg, env, []string{"web-01"}, nil, args...)
		}
	}
	w := func(host string, env func() term.Env, args ...string) run {
		return func(t *testing.T) (result, *dnsSeams) {
			return runW(t, newFWHost(t, host), env, []string{"web-01"}, nil, args...)
		}
	}
	r := func(yml string, env func() term.Env, args ...string) run {
		return func(t *testing.T) (result, *dnsSeams) {
			h, cfg := newRunAllHost(t, "debian13", yml)
			return runD(t, h, cfg, env, []string{"web-01"}, nil, args...)
		}
	}
	// pending is -g with a change pending: -d's, applied on a terminal and
	// not confirmed.
	pending := func(args ...string) run {
		return func(t *testing.T) (result, *dnsSeams) {
			h, cfg := newRunAllHost(t, "debian13", runAllDNSYML)
			if r, s := runD(t, h, cfg, onTTY, []string{"web-01"}, nil, "-d"); r.ended || !h.armed() {
				t.Fatalf("-d: ended %v with %d, armed %t; report:\n%s\nstderr:\n%s", r.ended, r.code, h.armed(), s.out.String(), r.stderr)
			}
			return runD(t, h, cfg, nil, nil, nil, args...)
		}
	}
	// changed is -g on Debian 13 whose /etc/resolv.conf changes once the plan
	// is made, as the apply begins (engineSignals).
	changed := func(args ...string) run {
		return func(t *testing.T) (result, *dnsSeams) {
			h, cfg := newDNSHost(t, "debian13", dnsTestList)
			return runG(t, h, cfg, func(*dnsSeams) {
				signals := engineSignals
				engineSignals = func(ctx context.Context) (context.Context, context.CancelFunc) {
					h.AddFile(hostdns.ResolvConf, []byte("nameserver 192.0.2.9\n"), 0o644, 0, 0)
					return signals(ctx)
				}
			}, args...)
		}
	}
	for _, tc := range []struct {
		name, golden string
		run          run
		code         int // the exit status; 0: hardn did not exit
		outcome      output.Outcome
		risk         string
		codes        []string // errors[]'s codes, in order
		skipped      string   // a control errors[] names
		plan         bool     // mode plan (-n)
		ran          bool     // Apply ran and did not apply: failed, or refused under the run lock
		rollback     bool     // result.rollback set
	}{
		{name: "-g applied", golden: "g-applied", run: g("debian13", nil, "--yes", "-g", "--output", "json"),
			outcome: output.OutcomeApplied, risk: "plain"},
		{name: "-g nothing to do", golden: "g-nothing-to-do", run: g("configured", nil, "--yes", "-g", "--output", "json"),
			outcome: output.OutcomeNothingToDo, risk: "plain"},
		{name: "-g without --yes", golden: "g-no-yes", run: g("debian13", nil, "-g", "--output", "json"), code: 2,
			outcome: output.OutcomeUsage, risk: "plain", codes: []string{"CONFIRMATION_REQUIRED"}},
		{name: "-g without --yes, stdin a terminal", golden: "g-no-yes-terminal", run: g("debian13", onTTY, "-g", "--output", "json"), code: 2,
			outcome: output.OutcomeUsage, risk: "plain", codes: []string{"CONFIRMATION_REQUIRED"}},
		{name: "-n -g", golden: "g-plan", run: g("debian13", nil, "-n", "-g", "--output", "json"), code: 3,
			outcome: output.OutcomeChangesNeeded, risk: "plain", plan: true},
		{name: "-n -g nothing to do", golden: "g-plan-nothing-to-do", run: g("configured", nil, "-n", "-g", "--output", "json"),
			outcome: output.OutcomeNothingToDo, risk: "plain", plan: true},
		{name: "-g with a change pending", golden: "g-change-pending", run: pending("--yes", "-g", "--output", "json"), code: 1,
			outcome: output.OutcomeRefused, risk: "plain", codes: []string{"CHANGE_PENDING"}},
		{name: "-g rolled back", golden: "g-rolled-back", run: g("inert", nil, "--yes", "-g", "--output", "json"), code: 1,
			outcome: output.OutcomeRolledBack, risk: "plain", codes: []string{"DNS_NOT_EFFECTIVE"}, ran: true, rollback: true},
		{name: "-g, the host changed after the plan", golden: "g-plan-changed", run: changed("--yes", "-g", "--output", "json"), code: 1,
			outcome: output.OutcomeRefused, risk: "plain", codes: []string{"PLAN_CHANGED"}, ran: true},
		{name: "-c applied", golden: "c-applied", run: c(false, "--yes", "-c", "-u", "carol", "--output", "json"),
			outcome: output.OutcomeApplied, risk: "plain"},
		{name: "-c refused by its guard", golden: "c-refused", run: c(true, "--yes", "-c", "-u", "carol", "--output", "json"), code: 1,
			outcome: output.OutcomeRefused, risk: "plain", codes: []string{"PLAN_REFUSED"}},
		{name: "-d off a terminal", golden: "d-lockout-refused", run: d(nil, "--yes", "-d", "--output", "json"), code: 1,
			outcome: output.OutcomeRefused, risk: "lockout", codes: []string{"PLAN_REFUSED"}},
		{name: "-d on a terminal", golden: "d-lockout-refused", run: d(onTTY, "--yes", "-d", "--output", "json"), code: 1,
			outcome: output.OutcomeRefused, risk: "lockout", codes: []string{"PLAN_REFUSED"}},
		{name: "-w off a terminal", golden: "w-lockout-refused", run: w("debian13", nil, "--yes", "-w", "--output", "json"), code: 1,
			outcome: output.OutcomeRefused, risk: "lockout", codes: []string{"PLAN_REFUSED"}},
		{name: "-w on a terminal", golden: "w-lockout-refused", run: w("debian13", onTTY, "--yes", "-w", "--output", "json"), code: 1,
			outcome: output.OutcomeRefused, risk: "lockout", codes: []string{"PLAN_REFUSED"}},
		{name: "-w on Rocky Linux", golden: "w-el", run: w("rocky", nil, "--yes", "-w", "--output", "json"), code: 1,
			outcome: output.OutcomeFailed, risk: "", codes: []string{"FIREWALL_EL_READ_ONLY"}},
		{name: "-w on Rocky Linux, on a terminal", golden: "w-el", run: w("rocky", onTTY, "--yes", "-w", "--output", "json"), code: 1,
			outcome: output.OutcomeFailed, risk: "", codes: []string{"FIREWALL_EL_READ_ONLY"}},
		{name: "-r, a row skipped, applied", golden: "r-skipped-applied", run: r(runAllSkipYML, nil, "--yes", "-r", "--output", "json"), code: 3,
			outcome: output.OutcomeIncomplete, risk: "plain", codes: []string{"UFW_NOT_INSTALLED"}, skipped: "firewall.incoming"},
		{name: "-r, a plain plan on a terminal, --yes", golden: "r-plain-applied-terminal", run: r(runAllDNSYML, onTTY, "--yes", "-r", "--output", "json"),
			outcome: output.OutcomeApplied, risk: "plain"},
		{name: "-r, a plain plan on a terminal, without --yes", golden: "r-plain-no-yes-terminal", run: r(runAllDNSYML, onTTY, "-r", "--output", "json"), code: 2,
			outcome: output.OutcomeUsage, risk: "plain", codes: []string{"CONFIRMATION_REQUIRED"}},
		{name: "-r, a row skipped, lockout-risk off a terminal", golden: "r-skipped-lockout-refused", run: r(runAllYML, nil, "--yes", "-r", "--output", "json"), code: 1,
			outcome: output.OutcomeRefused, risk: "lockout", codes: []string{"PLAN_REFUSED", "UFW_NOT_INSTALLED"}, skipped: "firewall.incoming"},
		{name: "-r, a row skipped, lockout-risk on a terminal", golden: "r-skipped-lockout-refused", run: r(runAllYML, onTTY, "--yes", "-r", "--output", "json"), code: 1,
			outcome: output.OutcomeRefused, risk: "lockout", codes: []string{"PLAN_REFUSED", "UFW_NOT_INSTALLED"}, skipped: "firewall.incoming"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if strings.HasPrefix(tc.name, "-r,") {
				needsDNS(t) // each -r plan here has DNS's change
			}
			was := Version
			t.Cleanup(func() { Version = was })
			Version = jsonTestVersion
			res, s := tc.run(t)
			out := s.out.String()
			if got := map[bool]int{true: res.code}[res.ended]; got != tc.code {
				t.Fatalf("exit status %d (ended %v), want %d; stdout:\n%s\nstderr:\n%s", res.code, res.ended, tc.code, out, res.stderr)
			}
			doc := oneDocument(t, out)
			if doc.Result.Outcome != tc.outcome || doc.Result.ExitCode != tc.code || doc.Result.Risk != tc.risk {
				t.Errorf("result: outcome %q, exitCode %d, risk %q; want %q, %d, %q", doc.Result.Outcome, doc.Result.ExitCode, doc.Result.Risk, tc.outcome, tc.code, tc.risk)
			}
			var codes []string
			for _, e := range doc.Errors {
				codes = append(codes, e.Code)
			}
			if strings.Join(codes, " ") != strings.Join(tc.codes, " ") {
				t.Errorf("errors[]'s codes %q, want %q", codes, tc.codes)
			}
			if tc.skipped != "" {
				if last := doc.Errors[len(doc.Errors)-1]; last.Control != tc.skipped {
					t.Errorf("errors[]'s last names %q, want the row skipped, %q", last.Control, tc.skipped)
				}
				if !strings.Contains(res.stderr, rSkipped) {
					t.Errorf("stderr lacks %q:\n%s", rSkipped, res.stderr)
				}
			}
			if (doc.Mode == output.ModePlan) != tc.plan {
				t.Errorf("mode %q, want plan %t", doc.Mode, tc.plan)
			}
			if (doc.Result.Rollback != nil) != tc.rollback {
				t.Errorf("result.rollback %+v, want set %t", doc.Result.Rollback, tc.rollback)
			}
			ran := tc.ran || !tc.plan && (tc.outcome == output.OutcomeApplied || tc.outcome == output.OutcomeIncomplete || tc.outcome == output.OutcomeNothingToDo && tc.code == 0)
			if s.applies != map[bool]int{true: 1}[ran] {
				t.Errorf("%d applies", s.applies)
			}
			jsonGolden(t, tc.golden, out, doc)
		})
	}
}

// TestOutputJSONRefused: --output on the root command is refused, a usage
// error said on stderr in one line, exit status 2, stdout empty, nothing run:
// a format other than json, -p, -v, no operation flag (the main menu), and
// more than one. check's and system-details' own --output are theirs.
func TestOutputJSONRefused(t *testing.T) {
	for _, tc := range []struct {
		args []string
		said string
	}{
		{[]string{"-g", "--output", "yaml"}, "hardn: --output yaml is refused: use --output json"},
		{[]string{"--output", "json"}, "hardn: --output json is refused: it needs one of " + operationFlags(true)},
		{[]string{"-n", "--output", "json"}, "hardn: --output json is refused: it needs one of " + operationFlags(true)},
		{[]string{"-p", "--output", "json"}, "hardn: -p is refused: run it without --output"},
		{[]string{"-g", "-p", "--output", "json"}, "hardn: -p is refused: run it without --output"},
		{[]string{"-v", "--output", "json"}, "hardn: -v is refused: run it without --output"},
		{[]string{"-g", "-w", "--output", "json"}, "hardn: --output json is refused: it takes one of " + operationFlags(true) + ", not several"},
		{[]string{"-c", "-d", "-u", "carol", "--output", "json"}, "hardn: --output json is refused: it takes one of " + operationFlags(true) + ", not several"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			r := runHardn(t, asRoot, tc.args...)
			if !r.ended || r.code != output.ExitUsage {
				t.Fatalf("ended %v with %d, want 2; stderr:\n%s", r.ended, r.code, r.stderr)
			}
			if r.stderr != tc.said+"\n" || r.stdout != "" || len(r.reached) > 0 {
				t.Errorf("stderr %q, stdout %q, reached %v; want stderr %q alone", r.stderr, r.stdout, r.reached, tc.said)
			}
		})
	}
	t.Run("check's own", func(t *testing.T) {
		r := runHardn(t, asRoot, "check", "--output", "yaml")
		if !r.ended || r.code != output.ExitUsage || !strings.Contains(r.stderr, "hardn: --output yaml is refused: use --output json") {
			t.Errorf("ended %v with %d; stderr:\n%s", r.ended, r.code, r.stderr)
		}
	})
}

// TestOutputJSONBeforeTheEngine: a refusal before the engine runs prints no
// document under --output json (design-ansible.md §4.1; L3's): stdout empty,
// the refusal on stderr, as without it. Here the root check's, exit status 1.
func TestOutputJSONBeforeTheEngine(t *testing.T) {
	r := runHardn(t, hostUnreachable, "-g", "--output", "json")
	if !r.ended || r.code != 1 || r.stdout != "" || r.stderr == "" {
		t.Errorf("ended %v with %d, stdout %q; stderr:\n%s", r.ended, r.code, r.stdout, r.stderr)
	}
	// -r refused by its planner, a change pending (runAllFlag), exit status 1
	t.Run("-r with a change pending", func(t *testing.T) {
		h, cfg := newRunAllHost(t, "debian13", runAllYML)
		if r, s := runD(t, h, cfg, onTTY, []string{"web-01"}, nil, "-r"); r.ended || !h.armed() {
			t.Fatalf("the first -r: ended %v with %d, armed %t; report:\n%s\nstderr:\n%s", r.ended, r.code, h.armed(), s.out.String(), r.stderr)
		}
		r, s := runD(t, h, cfg, nil, nil, nil, "-r", "--output", "json")
		if !r.ended || r.code != 1 || s.out.String() != "" || r.stdout != "" || !strings.Contains(r.stderr, planner.PendingWords) {
			t.Errorf("ended %v with %d, stdout %q; stderr:\n%s", r.ended, r.code, s.out.String()+r.stdout, r.stderr)
		}
	})
}

// TestOutputJSONFramed: on a terminal, stdout inside the output frame
// (frame.go), -g --yes --output json writes the one document alone, no blank
// line before or after it: the frame is disarmed.
func TestOutputJSONFramed(t *testing.T) {
	was := outFrame
	t.Cleanup(func() { outFrame = was })
	outFrame = &frame{}
	h, cfg := newDNSHost(t, "debian13", dnsTestList)
	r, s := runG(t, h, cfg, func(s *dnsSeams) {
		stdoutEnv = onTTY
		engineStdout = framed{outFrame, &s.out} // as terminalWriter makes it on a terminal
	}, "--yes", "-g", "--output", "json")
	outFrame.close() // as hardn ends (start, endRun)
	if r.ended {
		t.Fatalf("ended with %d; stderr:\n%s", r.code, r.stderr)
	}
	if d := oneDocument(t, s.out.String()); d.Result.Outcome != output.OutcomeApplied {
		t.Errorf("outcome %q, want applied", d.Result.Outcome)
	}
}

// TestOutputJSONNoFirstRunQuestion: under --output json hardn.yml loads as
// -n's does (loadExisting), so the first-run question, which LoadConfig asks
// on a terminal and writes on stdout, is never asked.
func TestOutputJSONNoFirstRunQuestion(t *testing.T) {
	h, cfg := newDNSHost(t, "configured", dnsTestList)
	existing := false
	r, s := runG(t, h, cfg, func(*dnsSeams) {
		loadConfig = func(string) (*config.Config, error) {
			t.Error("LoadConfig, which asks the first-run question, was called")
			return cfg, nil
		}
		loadExisting = func(string) (*config.Config, error) { existing = true; return cfg, nil }
		stdoutEnv = onTTY
	}, "--yes", "-g", "--output", "json")
	if r.ended || !existing {
		t.Fatalf("ended %v with %d, loadExisting called %t; stderr:\n%s", r.ended, r.code, existing, r.stderr)
	}
	oneDocument(t, s.out.String())
}
