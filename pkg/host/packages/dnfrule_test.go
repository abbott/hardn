package packages_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// dnfRunners are the packages whose code runs hardn's dnf commands, each
// of which must hold hardn's own dnf lock (packages.LockDnf).
var dnfRunners = []string{"pkg/host/packages", "pkg/cve/dnf"}

// runCalls are the calls that run a command, by name, and the index of
// the argument that names the program: host.System's methods and
// pkg/host's bounded runs.
var runCalls = map[string]int{
	"Run":             1, // sys.Run(ctx, name, args...)
	"StartDetached":   1,
	"RunInput":        2, // sys.RunInput(ctx, stdin, name, args...)
	"RunInteractive":  2, // sys.RunInteractive(ctx, env, name, args...)
	"RunQuiet":        2, // sys.RunQuiet(ctx, maxOutput, name, args...)
	"RunBounded":      4, // host.RunBounded(ctx, sys, limit, grace, name, args...)
	"RunQuietBounded": 5, // host.RunQuietBounded(ctx, sys, limit, grace, maxOutput, name, args...)
}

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

// TestDnfRunsLocked: in dnfRunners' code, every command run whose program
// is not a string literal other than dnf ("rpm", "uname") is run by a
// function that takes hardn's own dnf lock (a call of LockDnf) and defers
// its unlock; and every function that takes the lock defers its unlock.
// A new dnf argument list run any other way, sys.Run on it directly, fails
// here: run it through packages.RunLocked or packages.RunChange. Tests are
// not read.
func TestDnfRunsLocked(t *testing.T) {
	root := moduleRoot(t)
	var runs, locked int
	for _, dir := range dnfRunners {
		paths, err := filepath.Glob(filepath.Join(root, dir, "*.go"))
		if err != nil || len(paths) == 0 {
			t.Fatalf("%s: no Go files: %v", dir, err)
		}
		for _, path := range paths {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			r, l, bad := checkDnfRuns(fset, f)
			runs, locked = runs+r, locked+l
			for _, b := range bad {
				t.Error(b)
			}
		}
	}
	// RunLocked's and runChange's dnf runs, and the CVE check's lists
	// (runList): a rule that sees none of them reads nothing.
	if locked < 3 || runs < locked {
		t.Errorf("%d runs read, %d of them under the lock: the rule reads nothing", runs, locked)
	}
}

// TestDnfRunsLockedRule: the rule refuses a dnf list run directly, a run
// whose program it cannot read outside the lock, and an unlock not
// deferred; it passes a run under the lock and another program's.
func TestDnfRunsLockedRule(t *testing.T) {
	for _, c := range []struct {
		name, body string
		bad        int
	}{
		{"dnf run directly", `sys.Run(ctx, "dnf", "-C", "repolist")`, 1},
		{"a path to dnf", `host.RunQuietBounded(ctx, sys, l, g, m, "/usr/bin/dnf", args...)`, 1},
		{"an argv run directly", `sys.Run(ctx, argv[0], argv[1:]...)`, 1},
		{"unlock not deferred", "unlock, _ := packages.LockDnf(ctx)\n\tsys.Run(ctx, \"dnf\")\n\tunlock()", 1},
		{"under the lock", "unlock, err := LockDnf(ctx)\n\t_ = err\n\tdefer unlock()\n\tsys.Run(ctx, argv[0], argv[1:]...)", 0},
		{"another program", `sys.Run(ctx, "rpm", "-q", name)`, 0},
		{"through RunLocked", `RunLocked(ctx, ctx, sys, argv)`, 0},
	} {
		src := "package p\n\nfunc f() {\n\t" + c.body + "\n}\n"
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "p.go", src, 0)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if _, _, bad := checkDnfRuns(fset, f); len(bad) != c.bad {
			t.Errorf("%s: %d refused, want %d: %q", c.name, len(bad), c.bad, bad)
		}
	}
}

// checkDnfRuns applies TestDnfRunsLocked's rule to f: the runs it read,
// those that may be dnf's under the lock, and what it refuses.
func checkDnfRuns(fset *token.FileSet, f *ast.File) (runs, locked int, bad []string) {
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		unlocks, deferred := lockUse(fn.Body)
		for _, u := range unlocks {
			if !deferred[u] {
				bad = append(bad, fmt.Sprintf("%s: %s takes hardn's own dnf lock without defer %s()", fset.Position(fn.Pos()), fn.Name.Name, u))
			}
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			i, ok := runCalls[sel.Sel.Name]
			if !ok || i >= len(call.Args) {
				return true
			}
			runs++
			if lit, ok := call.Args[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if name, _ := strconv.Unquote(lit.Value); path.Base(name) != "dnf" {
					return true
				}
			}
			if len(unlocks) == 0 {
				bad = append(bad, fmt.Sprintf("%s: %s runs a command that may be dnf's without hardn's own dnf lock (packages.RunLocked, RunChange)", fset.Position(call.Pos()), fn.Name.Name))
				return true
			}
			locked++
			return true
		})
	}
	return runs, locked, bad
}

// lockUse is the names body binds LockDnf's unlock to, and the names it
// defers a call of.
func lockUse(body *ast.BlockStmt) (unlocks []string, deferred map[string]bool) {
	deferred = map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.AssignStmt:
			if len(s.Rhs) != 1 || len(s.Lhs) == 0 || !isCallOf(s.Rhs[0], "LockDnf") {
				return true
			}
			if id, ok := s.Lhs[0].(*ast.Ident); ok {
				unlocks = append(unlocks, id.Name)
			}
		case *ast.DeferStmt:
			if id, ok := s.Call.Fun.(*ast.Ident); ok {
				deferred[id.Name] = true
			}
		}
		return true
	})
	return unlocks, deferred
}

// isCallOf reports whether e calls name, as name(...) or pkg.name(...).
func isCallOf(e ast.Expr, name string) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return fn.Name == name
	case *ast.SelectorExpr:
		return fn.Sel.Name == name
	}
	return false
}
