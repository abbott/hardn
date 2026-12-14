package fetch

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// httpImporters are the packages of hardn whose code imports net/http:
// pkg/version/github and this package make hardn's requests (the release
// check's, the CVE check's), and cmd/hardn takes their transport as a seam
// for its tests. Any other is a request this rule has not seen
// (_internal/docs/engineering/engine/design-cve.md §4, "Fetch and cache").
var httpImporters = []string{"cmd/hardn", "pkg/cve/fetch", "pkg/version/github"}

// moduleRoot is the directory of go.mod above this package.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		up := filepath.Dir(dir)
		if up == dir {
			t.Fatal("no go.mod above the package")
		}
		dir = up
	}
}

// TestHTTPImporters: no package of hardn but httpImporters imports
// net/http or a package under it, whatever its build tags; tests may
// (httptest, a fake transport). Directories Go ignores (".", "_" and
// testdata) are skipped, nested checkouts and _internal with them.
func TestHTTPImporters(t *testing.T) {
	root := moduleRoot(t)
	found := map[string]bool{}
	files := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		files++
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if p == "net/http" || strings.HasPrefix(p, "net/http/") {
				rel, _ := filepath.Rel(root, filepath.Dir(path))
				found[filepath.ToSlash(rel)] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 100 {
		t.Fatalf("read %d files under %s", files, root)
	}
	var got []string
	for p := range found {
		got = append(got, p)
	}
	slices.Sort(got)
	if !slices.Equal(got, httpImporters) {
		t.Errorf("net/http imported by %v, want %v", got, httpImporters)
	}
}

// TestImports: this package takes the standard library and hardn's host
// seam alone: its requests go through net/http and its files through
// host.System, so that hostfake stands for the host in tests.
func TestImports(t *testing.T) {
	matches, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	allowed := []string{"github.com/abbott/hardn/pkg/host", "github.com/abbott/hardn/pkg/host/revert"}
	for _, m := range matches {
		if strings.HasSuffix(m, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), m, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			first, _, _ := strings.Cut(p, "/")
			if strings.Contains(first, ".") && !slices.Contains(allowed, p) || p == "os" || p == "os/exec" || p == "syscall" {
				t.Errorf("%s imports %s", m, p)
			}
		}
	}
}
