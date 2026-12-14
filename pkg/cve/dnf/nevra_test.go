package dnf

import (
	"errors"
	"slices"
	"testing"

	"github.com/abbott/hardn/pkg/host/detect"
)

func TestParseNEVRA(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want NEVRA
	}{
		{"NetworkManager-1:1.54.3-5.el9_8.x86_64", NEVRA{"NetworkManager", 1, "1.54.3", "5.el9_8", "x86_64"}},
		{"dhcp-client-12:4.4.2-22.b1.el9.rocky.0.1.x86_64", NEVRA{"dhcp-client", 12, "4.4.2", "22.b1.el9.rocky.0.1", "x86_64"}},
		{"kernel-uek-core-6.12.0-207.111.5.4.el9uek.x86_64", NEVRA{"kernel-uek-core", 0, "6.12.0", "207.111.5.4.el9uek", "x86_64"}},
		{"ca-certificates-2025.2.80_v9.0.305-91.0.1.el9.noarch", NEVRA{"ca-certificates", 0, "2025.2.80_v9.0.305", "91.0.1.el9", "noarch"}},
		{"libstdc++-11.5.0-5.el9_5.aarch64", NEVRA{"libstdc++", 0, "11.5.0", "5.el9_5", "aarch64"}},
	} {
		got, err := ParseNEVRA(tc.in)
		if err != nil || got != tc.want || got.String() != tc.in {
			t.Errorf("%s: %+v, %v", tc.in, got, err)
		}
	}
	for _, in := range []string{
		"", "curl", "curl-7.76.1.x86_64", "curl-7.76.1-43", "curl-7.76.1-43.el9.",
		"NetworkManager-0:1.54.3-5.el9_8.x86_64",  // dnf prints no epoch 0
		"NetworkManager-01:1.54.3-5.el9_8.x86_64", // nor a leading zero
		"NetworkManager-x:1.54.3-5.el9_8.x86_64",
		"-1.0-1.x86_64", "curl-7.76.1-43.el9.X86_64", "curl-7.76 1-43.el9.x86_64",
		"curl-1:2:7.76.1-43.el9.x86_64",
	} {
		if _, err := ParseNEVRA(in); !errors.Is(err, detect.ErrUnrecognised) {
			t.Errorf("%q: %v, want refused", in, err)
		}
	}
}

func TestIsKernel(t *testing.T) {
	var yes, no []string
	// Kernels: any kernel or kernel-* outside the userspace set, flavours
	// and parts no fixture shows included.
	want := []string{"kernel", "kernel-core", "kernel-modules", "kernel-modules-core", "kernel-modules-extra",
		"kernel-uek", "kernel-uek-core", "kernel-uek-modules-core", "kernel-rt-core", "kernel-64k-debug-modules",
		"kernel-uek-container", "kernel-zfcpdump-core", "kernel-64k-core", "kernel-uki-virt", "kernel-debug"}
	for _, n := range append(slices.Clone(want),
		"kernel-headers", "kernel-tools", "kernel-tools-libs", "kernel-devel", "kernel-uek-devel",
		"kernel-tools-libs-devel", "kernel-devel-matched", "kernel-rt-devel-matched", "kernel-doc", "kernel-uek-doc",
		"kernel-abi-stablelists", "kernel-srpm-macros", "kernel-cross-headers",
		"kernel-debuginfo", "kernel-rt-debuginfo", "kernel-debuginfo-common-x86_64",
		"kernelshark", "python3-perf", "linux-firmware",
	) {
		if IsKernel(n) {
			yes = append(yes, n)
		} else {
			no = append(no, n)
		}
	}
	if !slices.Equal(yes, want) {
		t.Errorf("kernels %v; not %v", yes, no)
	}
}

func TestSortCVEs(t *testing.T) {
	got := sortCVEs([]string{"CVE-2026-18374", "CVE-2026-6368", "CVE-2022-23218", "CVE-2026-6368", "CVE-2026-111943"})
	want := []string{"CVE-2022-23218", "CVE-2026-6368", "CVE-2026-18374", "CVE-2026-111943"}
	if !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}
