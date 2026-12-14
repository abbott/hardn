package packages_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/hostfake"
	"github.com/abbott/hardn/pkg/host/packages"
)

// overlapping is a System whose Run takes a while and records how many
// commands ran at once, and how many of them were dnf's.
type overlapping struct {
	*hostfake.System
	mu            sync.Mutex
	running, most int
	runs          atomic.Int32
}

func (o *overlapping) Run(_ context.Context, _ string, _ ...string) (host.Result, error) {
	o.mu.Lock()
	o.running++
	o.most = max(o.most, o.running)
	o.mu.Unlock()
	o.runs.Add(1)
	time.Sleep(2 * time.Millisecond)
	o.mu.Lock()
	o.running--
	o.mu.Unlock()
	return host.Result{}, nil
}

// mostAtOnce is the most commands that ran at once.
func (o *overlapping) mostAtOnce() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.most
}

// TestRunLockedSerialises: hardn's dnf commands, from two goroutines
// (the status pass and the CVE check), never run at once; another
// command is not held for them.
func TestRunLockedSerialises(t *testing.T) {
	o := &overlapping{System: hostfake.New(host.Options{})}
	ctx := context.Background()
	var wg sync.WaitGroup
	for _, argv := range [][]string{
		{"dnf", packages.DnfNoWait, "needs-restarting", "-r"},
		{"dnf", "-C", packages.DnfNoWait, "repolist", "-v"},
	} {
		wg.Go(func() {
			for range 20 {
				if _, err := packages.RunLocked(ctx, ctx, o, argv); err != nil {
					t.Errorf("%v: %v", argv, err)
				}
			}
		})
	}
	wg.Wait()
	if most := o.mostAtOnce(); most != 1 || o.runs.Load() != 40 {
		t.Errorf("%d dnf commands at once, %d runs; want 1 at once, 40 runs", most, o.runs.Load())
	}

	// rpm is not dnf: it runs while a dnf command holds the lock.
	unlock, err := packages.LockDnf(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	done := make(chan error, 1)
	go func() { _, err := packages.RunLocked(ctx, ctx, o, []string{"rpm", "-q", "kernel"}); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("rpm: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("rpm waited for hardn's dnf lock")
	}
}

// TestLockDnfCancelled: a waiter whose ctx ends gives up with ctx's error
// and runs nothing; a ctx done already takes nothing, the lock free or
// not; and the lock is free again once unlocked, twice over too.
func TestLockDnfCancelled(t *testing.T) {
	unlock, err := packages.LockDnf(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	o := &overlapping{System: hostfake.New(host.Options{})}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := packages.RunLocked(ctx, context.Background(), o, []string{"dnf", packages.DnfNoWait, "needs-restarting", "-r"})
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) || o.runs.Load() != 0 {
		t.Errorf("cancelled waiter: %v, %d runs; want context.Canceled, none", err, o.runs.Load())
	}
	unlock()
	unlock()

	if _, err := packages.LockDnf(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("done ctx, lock free: %v, want context.Canceled", err)
	}
	again, err := packages.LockDnf(context.Background())
	if err != nil {
		t.Fatalf("lock after unlock: %v", err)
	}
	again()
}

// TestIsDnf: dnf by its program's base name, a path to it too.
func TestIsDnf(t *testing.T) {
	for argv, want := range map[string]bool{"dnf": true, "/usr/bin/dnf": true, "dnf5": false, "rpm": false, "/usr/bin/dnf-3": false, "": false} {
		if got := packages.IsDnf([]string{argv, "-q"}); got != want {
			t.Errorf("IsDnf(%q): %t, want %t", argv, got, want)
		}
	}
	if packages.IsDnf(nil) {
		t.Error("IsDnf(nil): true")
	}
}

// TestDnfChanges: a dnf command that may change the packages (Execute,
// ExecuteRemove, RunChange) counts one change once it has run, failed
// or not; a read (PlanRemove's simulation, RunLocked), another tool's
// install and a dnf install that never started count none.
func TestDnfChanges(t *testing.T) {
	ctx := context.Background()
	counts := func(name string, want uint64, do func(*hostfake.System)) {
		t.Helper()
		h := hostfake.New(host.Options{})
		before := packages.DnfChanges()
		do(h)
		if got := packages.DnfChanges() - before; got != want {
			t.Errorf("%s: %d changes, want %d", name, got, want)
		}
	}
	counts("dnf install", 1, func(h *hostfake.System) {
		p := planFor(packages.Dnf)
		respond(h, hostfake.Response{}, p.Argv)
		respond(h, hostfake.Response{Stdout: "ufw-0.36.2-1.el10.noarch\n"}, rpmQ("ufw"))
		if _, err := packages.Execute(ctx, h, p); err != nil {
			t.Error(err)
		}
	})
	counts("dnf install fails", 1, func(h *hostfake.System) {
		p := planFor(packages.Dnf)
		respond(h, hostfake.Response{ExitCode: 1}, p.Argv)
		if _, err := packages.Execute(ctx, h, p); err == nil {
			t.Error("a failed install: no error")
		}
	})
	counts("apt install", 0, func(h *hostfake.System) {
		p := planFor(packages.Apt)
		respond(h, hostfake.Response{}, p.Argv)
		respond(h, dpkgThere, dpkg("ufw"))
		if _, err := packages.Execute(ctx, h, p); err != nil {
			t.Error(err)
		}
	})
	counts("dnf install, lock not taken", 0, func(h *hostfake.System) {
		unlock, err := packages.LockDnf(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		cctx, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
		defer cancel()
		if _, err := packages.Execute(cctx, h, planFor(packages.Dnf)); !errors.Is(err, context.DeadlineExceeded) || len(h.Runs()) != 0 {
			t.Errorf("%v, ran %q", err, runs(h))
		}
	})
	r := packages.Removal{Name: "dnf-automatic", Argv: []string{"dnf", "remove", "-y", "--noautoremove", packages.DnfNoWait, "dnf-automatic"},
		Undo: []string{"dnf", "install", "-y", "--setopt=install_weak_deps=False", packages.DnfNoWait, "dnf-automatic"}}
	counts("dnf remove", 1, func(h *hostfake.System) {
		respond(h, hostfake.Response{}, r.Argv)
		respond(h, rpmAbsent("dnf-automatic"), rpmQ("dnf-automatic"))
		if err := packages.ExecuteRemove(ctx, h, r); err != nil {
			t.Error(err)
		}
	})
	counts("a dnf read", 0, func(h *hostfake.System) {
		argv := []string{"dnf", "remove", "--assumeno", "--noautoremove", packages.DnfNoWait, "dnf-automatic"}
		respond(h, hostfake.Response{}, argv)
		if _, err := packages.RunLocked(ctx, ctx, h, argv); err != nil {
			t.Error(err)
		}
	})
	counts("RunChange of dnf", 1, func(h *hostfake.System) {
		respond(h, hostfake.Response{}, r.Undo)
		if _, err := packages.RunChange(ctx, ctx, h, r.Undo); err != nil {
			t.Error(err)
		}
	})
}
