package apt

import (
	"slices"
	"testing"

	"github.com/abbott/hardn/pkg/cve/deb"
	"github.com/abbott/hardn/pkg/cve/ubuntu"
)

// TestToolABI: the ABI a tool package's name carries, strictly; none for
// an unversioned tool or a name not of the form.
func TestToolABI(t *testing.T) {
	for name, want := range map[string]string{
		"linux-tools-7.0.0-43":               "7.0.0-43",
		"linux-tools-7.0.0-43-generic":       "7.0.0-43",
		"linux-cloud-tools-7.0.0-48-generic": "7.0.0-48",
		"linux-hwe-6.8-tools-6.8.0-50":       "6.8.0-50",
		"linux-tools-6.8.0-50-generic-64k":   "6.8.0-50",
		"linux-tools-common":                 "",
		"linux-tools-generic":                "",
		"linux-tools-host":                   "",
		"linux-perf":                         "",
		"bpftool":                            "",
		"linux-tools-7.0.0":                  "",
		"linux-tools-7.0.0-43-":              "",
		"linux-tools-7.0.0-43-Generic":       "",
		"linux-tools-7.0.0-43.43":            "",
		"xlinux-tools-7.0.0-43":              "",
	} {
		got, ok := toolABI(name)
		if got != want || ok != (want != "") {
			t.Errorf("toolABI(%q) = %q, %v; want %q", name, got, ok, want)
		}
	}
}

// TestRunningTools: tool packages of another ABI than the running one's
// are left out; unversioned tools, names not parsed and images stay; with
// the running ABI not established, all stay.
func TestRunningTools(t *testing.T) {
	kp := func(name string, class ubuntu.KernelClass) ubuntu.KernelPackage {
		return ubuntu.KernelPackage{Package: deb.Package{Name: name}, Class: class}
	}
	all := []ubuntu.KernelPackage{
		kp("bpftool", ubuntu.KernelTool), kp("linux-perf", ubuntu.KernelTool), kp("linux-tools-common", ubuntu.KernelTool),
		kp("linux-tools-7.0.0-43", ubuntu.KernelTool), kp("linux-tools-7.0.0-43-generic", ubuntu.KernelTool),
		kp("linux-tools-7.0.0-48", ubuntu.KernelTool), kp("linux-tools-7.0.0-48-lowlatency", ubuntu.KernelTool),
		kp("linux-tools-7.0.0-43-Odd", ubuntu.KernelTool), kp("linux-modules-7.0.0-43-generic", ubuntu.KernelImage),
	}
	names := func(ks []ubuntu.KernelPackage) []string {
		var out []string
		for _, k := range ks {
			out = append(out, k.Name)
		}
		return out
	}
	want := []string{"bpftool", "linux-perf", "linux-tools-common", "linux-tools-7.0.0-48", "linux-tools-7.0.0-48-lowlatency",
		"linux-tools-7.0.0-43-Odd", "linux-modules-7.0.0-43-generic"}
	if got := names(runningTools(all, "7.0.0-48")); !slices.Equal(got, want) {
		t.Errorf("running 7.0.0-48: %q\nwant %q", got, want)
	}
	if got := names(runningTools(all, "")); !slices.Equal(got, names(all)) {
		t.Errorf("ABI not established: %q", got)
	}
}
