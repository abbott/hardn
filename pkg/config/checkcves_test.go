package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/abbott/hardn/pkg/ui/prompt"
)

// TestCheckCVEs: checkCVEs (_internal/docs/engineering/engine/design-cve.md, D2 (a)) is off
// by default, never asked, and written either way, as checkReleases is:
// the first-run save holds it false whether the questions were asked or
// not, and a file that turns it on reads as on.
func TestCheckCVEs(t *testing.T) {
	if DefaultConfig().CheckCVEs {
		t.Fatal("checkCVEs is on by default")
	}
	prevInteractive, prevExample := isInteractive, ensureExample
	ensureExample = func() error { return errors.New("test: /etc/hardn not written") }
	t.Cleanup(func() { isInteractive, ensureExample = prevInteractive, prevExample })
	for _, asked := range []bool{true, false} {
		isInteractive = func() bool { return asked }
		useReader(t, prompt.New(strings.NewReader("\n\n\n\n\n\n\n"), true))
		path := filepath.Join(t.TempDir(), "hardn.yml")
		var err error
		out, _, ended := ask(t, func() { err = CreateDefaultConfig(path, DefaultConfig()) })
		if err != nil || ended {
			t.Fatalf("asked %t: CreateDefaultConfig: %v (ended %v)", asked, err, ended)
		}
		// What it said before the path, which names this test.
		if said, _, _ := strings.Cut(out, path); strings.Contains(strings.ToLower(said), "cve") {
			t.Errorf("asked %t: the CVE check is asked about:\n%s", asked, out)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains("\n"+string(b), "\ncheckCVEs: false\n") {
			t.Errorf("asked %t: no checkCVEs: false in the file:\n%s", asked, b)
		}
		if c, err := LoadConfig(path); err != nil || c.CheckCVEs || !c.FileSets("checkCVEs") {
			t.Errorf("asked %t: read back: %v, %+v", asked, err, c)
		}
	}
	c := DefaultConfig()
	if err := yaml.Unmarshal([]byte("checkCVEs: true\n"), c); err != nil || !c.CheckCVEs || c.CheckReleases {
		t.Errorf("checkCVEs: true read as %+v (%v)", c, err)
	}
	c = DefaultConfig()
	got, err := EditKeys([]byte("sshPort: 2020\n"), c, "checkCVEs")
	if err != nil || string(got) != "sshPort: 2020\ncheckCVEs: false\n" {
		t.Errorf("EditKeys: %v\n%q", err, got)
	}
}
