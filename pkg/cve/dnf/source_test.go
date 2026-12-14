package dnf

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

// rpm's answer to the source query is not recorded on any host: these are
// in sourceQF's form, the kernel packages' versions rocky9-test-113's
// (rpm -qa 'kernel*', 2026-12-13).

func TestSourceName(t *testing.T) {
	for s, want := range map[string]string{
		"curl-7.76.1-31.el9.src.rpm":               "curl",
		"kernel-5.14.0-687.10.1.el9_8.0.1.src.rpm": "kernel",
		"dhcp-4.4.2-19.b1.el9.src.rpm":             "dhcp",
		"NetworkManager-1.54.3-2.el9_8.src.rpm":    "NetworkManager",
		"gcc-toolset-13-gcc-13.3.1-2.el9.src.rpm":  "gcc-toolset-13-gcc",
		"libstdc++-11-1.el9.src.rpm":               "libstdc++",
		"(none)":                                   "",
		"curl-7.76.1-31.el9.nosrc.rpm":             "",
		"curl-7.76.1-31.el9.rpm":                   "",
		"curl-7.76.1.src.rpm":                      "",
		"-7.76.1-31.el9.src.rpm":                   "",
		"cu rl-7.76.1-31.el9.src.rpm":              "",
		"curl-7.76.1-31.el9:1.src.rpm":             "",
		"":                                         "",
	} {
		if got := sourceName(s); got != want {
			t.Errorf("sourceName(%q) = %q, want %q", s, got, want)
		}
	}
}

func TestParseInstalled(t *testing.T) {
	good := map[string]Installed{
		"curl 0:7.76.1-31.el9.x86_64 curl-7.76.1-31.el9.src.rpm":                                  {"curl", EVR{0, "7.76.1", "31.el9"}, "x86_64", "curl"},
		"dhcp-common 12:4.4.2-19.b1.el9.noarch dhcp-4.4.2-19.b1.el9.src.rpm":                      {"dhcp-common", EVR{12, "4.4.2", "19.b1.el9"}, "noarch", "dhcp"},
		"kernel-core 0:5.14.0-687.10.1.el9_8.0.1.x86_64 kernel-5.14.0-687.10.1.el9_8.0.1.src.rpm": {"kernel-core", EVR{0, "5.14.0", "687.10.1.el9_8.0.1"}, "x86_64", "kernel"},
		"gpg-pubkey 0:abcd1234-5f6e7d8c.(none) (none)":                                            {},
		"odd 0:1-1.el9.x86_64 (none)":                                                             {"odd", EVR{0, "1", "1.el9"}, "x86_64", ""},
	}
	for l, want := range good {
		got, err := parseInstalled(l)
		if want.Name == "" {
			if err == nil {
				t.Errorf("%q: %+v, want refused", l, got)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("%q: %+v, %v; want %+v", l, got, err, want)
		}
	}
	for _, l := range []string{
		"curl 7.76.1-31.el9.x86_64 curl-7.76.1-31.el9.src.rpm",     // no epoch
		"curl 01:7.76.1-31.el9.x86_64 curl-7.76.1-31.el9.src.rpm",  // epoch's leading zero
		"curl 0:7.76.1.x86_64 curl-7.76.1-31.el9.src.rpm",          // no release
		"curl 0:7.76.1-31-el9.x86_64 curl-7.76.1-31.el9.src.rpm",   // two dashes
		"curl 0:7.76.1-31.el9.X86 curl-7.76.1-31.el9.src.rpm",      // arch not rpm's
		"curl 0:7.76.1-31.el9.x86_64",                              // two fields
		"curl 0:7.76.1-31.el9.x86_64 curl-7.76.1-31.el9.src.rpm x", // four
		"curl  0:7.76.1-31.el9.x86_64 curl-7.76.1-31.el9.src.rpm",  // two spaces
		"-q 0:1-1.x86_64 x-1-1.src.rpm",                            // not a name
	} {
		if got, err := parseInstalled(l); err == nil {
			t.Errorf("%q: %+v, want refused", l, got)
		}
	}
}

// sourcesHost answers rpm's source query of names with r.
func sourcesHost(names []string, r hostfake.Response) *hostfake.System {
	sys := hostfake.New(host.Options{})
	sys.Respond(r, "rpm", sourceArgs(names)...)
	return sys
}

// ReadSources: every installed instance by name, its source; a name rpm
// reports not installed (exit 1, its line) has no entry, nor does one it
// does not answer for; the query is one quiet run.
func TestReadSources(t *testing.T) {
	names := []string{"curl", "gone", "kernel-core", "libcurl", "quiet"}
	out := "curl 0:7.76.1-31.el9.x86_64 curl-7.76.1-31.el9.src.rpm\n" +
		"package gone is not installed\n" +
		"kernel-core 0:5.14.0-687.10.1.el9_8.0.1.x86_64 kernel-5.14.0-687.10.1.el9_8.0.1.src.rpm\n" +
		"kernel-core 0:5.14.0-741.34.1.el9_9.x86_64 kernel-5.14.0-741.34.1.el9_9.src.rpm\n" +
		"libcurl 0:7.76.1-31.el9.x86_64 curl-7.76.1-31.el9.src.rpm\n"
	sys := sourcesHost(names, hostfake.Response{Stdout: out, ExitCode: 1})
	got, err := ReadSources(context.Background(), sys, names)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]Installed{
		"curl": {{"curl", EVR{0, "7.76.1", "31.el9"}, "x86_64", "curl"}},
		"kernel-core": {{"kernel-core", EVR{0, "5.14.0", "687.10.1.el9_8.0.1"}, "x86_64", "kernel"},
			{"kernel-core", EVR{0, "5.14.0", "741.34.1.el9_9"}, "x86_64", "kernel"}},
		"libcurl": {{"libcurl", EVR{0, "7.76.1", "31.el9"}, "x86_64", "curl"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	calls := sys.Calls()
	if len(calls) != 1 || calls[0].Quiet != maxSourceOutput || !slices.Equal(calls[0].Argv, append([]string{"rpm"}, sourceArgs(names)...)) {
		t.Errorf("calls %v", calls)
	}

	// The not-installed line on stderr is taken too.
	sys = sourcesHost(names[:2], hostfake.Response{Stdout: "curl 0:7.76.1-31.el9.x86_64 curl-7.76.1-31.el9.src.rpm\n", Stderr: "package gone is not installed\n", ExitCode: 1})
	if got, err := ReadSources(context.Background(), sys, names[:2]); err != nil || len(got) != 1 {
		t.Errorf("%+v, %v", got, err)
	}

	// No name: nothing run.
	sys = hostfake.New(host.Options{})
	if got, err := ReadSources(context.Background(), sys, nil); err != nil || len(got) != 0 || len(sys.Calls()) != 0 {
		t.Errorf("%+v, %v, %v", got, err, sys.Calls())
	}
}

// ReadSources refuses what it does not know, whole: nothing grouped.
func TestReadSourcesRefused(t *testing.T) {
	names := []string{"curl", "gone"}
	line := "curl 0:7.76.1-31.el9.x86_64 curl-7.76.1-31.el9.src.rpm\n"
	for name, r := range map[string]hostfake.Response{
		"exit 1, no not-installed line": {Stdout: line, ExitCode: 1},
		"exit 2, other failure":         {Stderr: "error: rpmdb: open failed\n", ExitCode: 2},
		"stderr":                        {Stdout: line, Stderr: "warning: something\n"},
		"a package not asked for":       {Stdout: line + "wget 0:1.21-1.el9.x86_64 wget-1.21-1.el9.src.rpm\n"},
		"not installed, not asked":      {Stdout: line + "package wget is not installed\n", ExitCode: 1},
		"a line not in the form":        {Stdout: line + "gone\n"},
		"no newline at the end":         {Stdout: line[:len(line)-1]},
	} {
		sys := sourcesHost(names, r)
		if got, err := ReadSources(context.Background(), sys, names); err == nil {
			t.Errorf("%s: %+v, want refused", name, got)
		}
	}
	for _, bad := range [][]string{{"-q"}, {"curl", "a b"}, {"*"}, {string(make([]byte, maxSourceName+1))}} {
		sys := hostfake.New(host.Options{})
		if _, err := ReadSources(context.Background(), sys, bad); !errors.Is(err, ErrSourceNames) || len(sys.Calls()) != 0 {
			t.Errorf("%q: %v, %v", bad, err, sys.Calls())
		}
	}
	many := make([]string, maxSourceNames+1)
	for i := range many {
		many[i] = "p"
	}
	if _, err := ReadSources(context.Background(), hostfake.New(host.Options{}), many); !errors.Is(err, ErrSourceNames) {
		t.Errorf("too many: %v", err)
	}
	// A System that cannot run quietly runs nothing.
	if _, err := ReadSources(context.Background(), notQuiet{hostfake.New(host.Options{})}, names); !errors.Is(err, host.ErrNotQuiet) {
		t.Errorf("not quiet: %v", err)
	}
}

// Names: every package r's and k's advisories name, sorted, each once.
func TestNames(t *testing.T) {
	p := func(name string) NEVRA { return NEVRA{Name: name, Version: "1", Release: "1", Arch: "x86_64"} }
	r := Result{Advisories: []Advisory{{Packages: []NEVRA{p("libcurl"), p("curl")}}, {Packages: []NEVRA{p("kernel-core"), p("curl")}}}}
	k := Kernels{Advisories: []KernelAdvisory{{Advisory: Advisory{Packages: []NEVRA{p("kernel-core"), p("kernel-modules")}}}}}
	if got := Names(r, k); !slices.Equal(got, []string{"curl", "kernel-core", "kernel-modules", "libcurl"}) {
		t.Errorf("%q", got)
	}
}
