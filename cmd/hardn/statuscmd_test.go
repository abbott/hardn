package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/engine/drift"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/output"
)

// TestStatusFlags: each refusal's words and exit status 2, nothing read
// and nothing on stdout: root's operation flags, -n, and an --output but
// json.
func TestStatusFlags(t *testing.T) {
	const runAlone = "run it without status"
	for _, tc := range []struct {
		args   []string
		stderr string
	}{
		{[]string{"--output", "yaml"}, "hardn: --output yaml is refused: use --output json"},
		{[]string{"--output", "markdown"}, "hardn: --output markdown is refused: use --output json"},
		{[]string{"-n"}, "hardn: -n is refused: hardn status has no dry run"},
		{[]string{"--dry-run=false"}, "hardn: -n is refused: hardn status has no dry run"},
		{[]string{"-p"}, "hardn: -p is refused: " + runAlone},
		{[]string{"-c"}, "hardn: -c is refused: " + runAlone},
		{[]string{"-d"}, "hardn: -d is refused: " + runAlone},
		{[]string{"-g"}, "hardn: -g is refused: " + runAlone},
		{[]string{"-w"}, "hardn: -w is refused: " + runAlone},
		{[]string{"-r", "--output", "json"}, "hardn: -r is refused: " + runAlone},
		{[]string{"--save", "-n"}, "hardn: -n is refused: hardn status has no dry run"},
		{[]string{"--save", "--output", "yaml"}, "hardn: --output yaml is refused: use --output json"},
		{[]string{"--save", "-r"}, "hardn: -r is refused: " + runAlone},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			s := newCheckSeams()
			s.mode, s.euid = asRoot, 1000 // the refusal comes before --save's root check
			r := s.run(t, append([]string{"status"}, tc.args...)...)
			if !r.ended || r.code != output.ExitUsage || !strings.Contains(r.stderr, tc.stderr) {
				t.Errorf("ended %v with %d; stderr:\n%s", r.ended, r.code, r.stderr)
			}
			if r.stdout != "" || len(r.reached) != 0 || len(s.h.Calls()) != 0 {
				t.Errorf("a refusal wrote %q, reached %v, asked the host %d times", r.stdout, r.reached, len(s.h.Calls()))
			}
		})
	}
}

// statusDoc is hardn status --output json's document.
func statusDoc(t *testing.T, r result) output.Document {
	t.Helper()
	var d output.Document
	if err := json.Unmarshal([]byte(r.stdout), &d); err != nil {
		t.Fatalf("%v: %q; stderr:\n%s", err, r.stdout, r.stderr)
	}
	return d
}

// notRun is d's CHECK_NOT_RUN finding's detail; "" with none.
func notRun(d output.Document) string {
	for _, f := range d.Findings {
		if f.Code == output.CodeCheckNotRun {
			return f.Detail
		}
	}
	return ""
}

// TestStatusAsRoot: as root, the text is the level and the rows, the
// baseline not read; the document holds hardn check's differences once a
// baseline is saved, and says why there are none before. Either exits 0
// whatever the host's state, and writes nothing: no file, no log, no
// audit record.
func TestStatusAsRoot(t *testing.T) {
	s := newCheckSeams()
	s.mode = asRoot
	r := s.run(t, "status")
	if r.ended || r.stderr != "" || !strings.Contains(r.stdout, "Risk Level") || !strings.Contains(r.stdout, "Auto Updates") || strings.Contains(r.stdout, "\x1b") {
		t.Fatalf("text: code %d (ended %v), stdout:\n%s\nstderr:\n%s", r.code, r.ended, r.stdout, r.stderr)
	}
	if s.reads != 0 || len(s.changes(0)) != 0 || logOpened {
		t.Errorf("text: read the baseline's facts %d times, changed %q, log opened %v", s.reads, s.changes(0), logOpened)
	}

	r = s.run(t, "status", "--output", "json")
	d := statusDoc(t, r)
	if r.ended || d.Check != nil || notRun(d) != "no baseline (BASELINE_MISSING)" || d.Result.ExitCode != 0 || d.Read == nil || !d.Read.Root || d.Read.User != "root" {
		t.Errorf("no baseline: code %d (ended %v): %s", r.code, r.ended, r.stdout)
	}

	s.mode = hostUnreachable
	if r := s.run(t, "check", "--accept"); r.ended {
		t.Fatalf("--accept: %d; stderr:\n%s", r.code, r.stderr)
	}
	s.mode = asRoot
	s.facts[5].Value = "yes" // ssh.passwordLogin
	n := len(s.h.Calls())
	r = s.run(t, "status", "--output", "json")
	d = statusDoc(t, r)
	if r.ended || r.stderr != "" || d.Check == nil || len(d.Check.Differences) != 1 || d.Check.Differences[0].Fact != drift.PasswordLogin || notRun(d) != "" ||
		d.Risk == nil || d.Config == nil || d.Details == nil || len(d.Status) == 0 || d.Result.ExitCode != 0 {
		t.Errorf("a difference: code %d (ended %v): %s\nstderr:\n%s", r.code, r.ended, r.stdout, r.stderr)
	}
	if got := s.changes(n); len(got) != 0 || logOpened || len(auditRecords(t, s.h)) != 1 {
		t.Errorf("hardn status changed %q; log opened %v; %d audit records", got, logOpened, len(auditRecords(t, s.h)))
	}
}

// TestStatusAsUser: as a user other than root, nothing refuses it; the
// document says who read it and that the baseline was not compared, the
// baseline is not read, and stderr warns that the reading is not root's.
func TestStatusAsUser(t *testing.T) {
	s := newCheckSeams()
	s.mode, s.euid, s.alice = asRoot, 1000, true
	r := s.run(t, "status", "--output", "json")
	d := statusDoc(t, r)
	if r.ended || d.Read == nil || d.Read.Root || d.Read.User != "alice" || d.Check != nil || notRun(d) != "not root" || d.Result.ExitCode != 0 {
		t.Errorf("code %d (ended %v): %s", r.code, r.ended, r.stdout)
	}
	if !strings.Contains(flat(r.stderr), output.NotRootReading) {
		t.Errorf("stderr does not say the reading is not root's:\n%s", r.stderr)
	}
	if s.reads != 0 || len(s.changes(0)) != 0 {
		t.Errorf("read the host's facts %d times; changed %q", s.reads, s.changes(0))
	}
}

// TestStatusConfigDoesNotLoad: a hardn.yml that does not load is said,
// exit status 1, nothing on stdout.
func TestStatusConfigDoesNotLoad(t *testing.T) {
	s := newCheckSeams()
	r := s.run(t, "status", "--output", "json")
	if !r.ended || r.code != output.ExitError || r.stdout != "" || !strings.Contains(flat(r.stderr), "Failed to load configuration") {
		t.Errorf("ended %v with %d; stdout %q; stderr:\n%s", r.ended, r.code, r.stdout, r.stderr)
	}
}

// statusDir is output.StatusPath's directory.
const statusDir = "/var/lib/hardn-status"

// TestStatusSaveNotRoot: --save as a user other than root is the root
// check's refusal, exit status 1, before hardn.yml or the host is read: the
// one look at the host is for sudo or doas, for the hint. Nothing is
// written or printed.
func TestStatusSaveNotRoot(t *testing.T) {
	for _, args := range [][]string{{"status", "--save"}, {"status", "--save", "--output", "json"}} {
		s := newCheckSeams()
		s.mode, s.euid, s.alice = asRoot, 1000, true
		r := s.run(t, args...)
		if !r.ended || r.code != output.ExitError || r.stdout != "" || !strings.Contains(r.stderr, "needs to be run as root") {
			t.Errorf("%q: code %d (ended %v), stdout %q, stderr:\n%s", args, r.code, r.ended, r.stdout, r.stderr)
		}
		if len(r.reached) != 0 || s.reads != 0 {
			t.Errorf("%q: reached %v, read the facts %d times", args, r.reached, s.reads)
		}
		for _, c := range s.h.Calls() {
			if c.Op != "stat" && c.Op != "lstat" || !strings.HasSuffix(c.Path, "/sudo") && !strings.HasSuffix(c.Path, "/doas") {
				t.Errorf("%q: asked the host %v", args, c)
			}
		}
		if _, ok := s.h.Entry(statusDir); ok {
			t.Errorf("%q: %s was made", args, statusDir)
		}
	}
}

// TestStatusSave: as root, --save writes the document --output json
// prints, hardn check's differences in it, to output.StatusPath, the file
// 0640 and the directory 0750, root's and statusGroup's group; the text is
// printed as without --save. A group changed in hardn.yml is the next
// save's, of the file and the directory, whose mode is put back. No audit
// record, no log.
func TestStatusSave(t *testing.T) {
	s := newCheckSeams()
	s.h.AddGroup(host.Group{Name: "monitor", GID: 4242})
	s.h.AddGroup(host.Group{Name: "ops", GID: 4343})
	if r := s.run(t, "check", "--accept"); r.ended {
		t.Fatalf("--accept: %d; stderr:\n%s", r.code, r.stderr)
	}
	records := len(auditRecords(t, s.h))
	s.mode, s.statusGroup = asRoot, "monitor"
	s.facts[5].Value = "yes" // ssh.passwordLogin

	saved := func(gid int) []byte {
		t.Helper()
		dir, _ := s.h.Entry(statusDir)
		file, ok := s.h.Entry(output.StatusPath)
		if !ok || !file.Mode.IsRegular() || file.Mode.Perm() != output.StatusFileMode || file.UID != 0 || file.GID != gid {
			t.Errorf("file %v (there %v), %d:%d, want gid %d", file.Mode, ok, file.UID, file.GID, gid)
		}
		if !dir.Mode.IsDir() || dir.Mode.Perm() != output.StatusDirMode || dir.UID != 0 || dir.GID != gid {
			t.Errorf("directory %v, %d:%d, want gid %d", dir.Mode, dir.UID, dir.GID, gid)
		}
		return file.Data
	}

	r := s.run(t, "status", "--save", "--output", "json")
	if r.ended || r.stderr != "" {
		t.Fatalf("--save --output json: code %d; stderr:\n%s", r.code, r.stderr)
	}
	if got := saved(4242); string(got) != r.stdout {
		t.Errorf("the file is not the document printed:\n%s\nprinted:\n%s", got, r.stdout)
	}
	if d := statusDoc(t, r); d.Check == nil || len(d.Check.Differences) != 1 || d.Check.Differences[0].Fact != drift.PasswordLogin {
		t.Errorf("the document has no difference: %s", r.stdout)
	}

	if err := s.h.Chmod(t.Context(), statusDir, 0o755); err != nil {
		t.Fatal(err)
	}
	s.statusGroup = "ops"
	r = s.run(t, "status", "--save")
	if r.ended || r.stderr != "" || !strings.Contains(r.stdout, "Risk Level") || strings.HasPrefix(r.stdout, "{") {
		t.Fatalf("--save: code %d (ended %v), stdout:\n%s\nstderr:\n%s", r.code, r.ended, r.stdout, r.stderr)
	}
	var d output.Document
	if err := json.Unmarshal(saved(4343), &d); err != nil || d.Check == nil || d.Read == nil || !d.Read.Root || d.Config == nil || d.Config.Values["statusGroup"] != "ops" {
		t.Errorf("the file after the text: %v, %+v", err, d)
	}
	if n := len(auditRecords(t, s.h)); n != records || logOpened {
		t.Errorf("%d audit records, %d before; log opened %v", n, records, logOpened)
	}
}

// TestStatusSaveGroupRefused: a statusGroup the host has no group of, or
// that is no plain name, is said on stderr, exit status 1, before the host
// is read: nothing is written or printed.
func TestStatusSaveGroupRefused(t *testing.T) {
	for group, words := range map[string]string{
		"monitor":   `hardn.yml's statusGroup: no group "monitor" on this host`,
		"two words": `hardn.yml's statusGroup is not valid: "two words" is no plain group name`,
	} {
		for _, args := range [][]string{{"status", "--save"}, {"status", "--save", "--output", "json"}} {
			s := newCheckSeams()
			s.mode, s.statusGroup = asRoot, group
			r := s.run(t, args...)
			if !r.ended || r.code != output.ExitError || r.stdout != "" || !strings.Contains(r.stderr, words) {
				t.Errorf("%s, %q: code %d (ended %v), stdout %q, stderr:\n%s", group, args, r.code, r.ended, r.stdout, r.stderr)
			}
			for _, c := range s.h.Calls() {
				if c.Op != "lookup-group" {
					t.Errorf("%s, %q: asked the host %v", group, args, c)
				}
			}
		}
	}
}

// TestStatusSaveFails: a save refused, here a symlink at the directory's
// path, is said on stderr, exit status 1, with nothing on stdout, and
// nothing is written through the link.
func TestStatusSaveFails(t *testing.T) {
	for _, args := range [][]string{{"status", "--save"}, {"status", "--save", "--output", "json"}} {
		s := newCheckSeams()
		s.mode = asRoot
		s.h.AddDir("/tmp/elsewhere", 0o777, 1000, 1000)
		s.h.AddSymlink(statusDir, "/tmp/elsewhere")
		r := s.run(t, args...)
		if !r.ended || r.code != output.ExitError || r.stdout != "" || !strings.Contains(r.stderr, "the status file's directory is not root's alone") {
			t.Errorf("%q: code %d (ended %v), stdout %q, stderr:\n%s", args, r.code, r.ended, r.stdout, r.stderr)
		}
		if got := s.changes(0); len(got) != 0 {
			t.Errorf("%q: changed %q", args, got)
		}
	}
}
