package dnf

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/abbott/hardn/pkg/host/detect"
)

// recorded reads a file of "<a> <b> <result>" lines, rpm.vercmp's answers
// (testdata/README), and checks it has exactly want lines.
func recorded(t *testing.T, name string, want int) [][3]string {
	t.Helper()
	text := testdata(t, name)
	if !strings.HasSuffix(text, "\n") {
		t.Fatalf("%s: no newline at the end", name)
	}
	var out [][3]string
	for i, l := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		f := strings.Split(l, " ")
		if len(f) != 3 {
			t.Fatalf("%s line %d: %q", name, i+1, l)
		}
		out = append(out, [3]string{f[0], f[1], f[2]})
	}
	if len(out) != want {
		t.Fatalf("%s: %d lines, want %d", name, len(out), want)
	}
	return out
}

// rpm.vercmp in rpm 4.16 and 4.19's Lua parses each argument as an EVR
// (rpmverParse) and compares them (rpmverCmp): "1:1.0-1 2.0-1" is 1 and
// "0:1.0-1 1.0-1" is 0, which no comparison of the whole strings gives. So
// every recorded line is read as two EVRs; a line with no ":" or "-" is
// rpmvercmp on the two versions, checked through Vercmp as well.
func checkRecorded(t *testing.T, lines [][3]string) {
	t.Helper()
	for _, l := range lines {
		want, err := strconv.Atoi(l[2])
		if err != nil || want < -1 || want > 1 {
			t.Fatalf("%v: result %q", l, l[2])
		}
		a, err := ParseEVR(l[0])
		if err != nil {
			t.Errorf("%v: %v", l, err)
			continue
		}
		b, err := ParseEVR(l[1])
		if err != nil {
			t.Errorf("%v: %v", l, err)
			continue
		}
		if got, err := CompareEVR(a, b); err != nil || got != want {
			t.Errorf("CompareEVR(%q, %q) = %d, %v; rpm %d", l[0], l[1], got, err, want)
		}
		if got, err := CompareEVR(b, a); err != nil || got != -want {
			t.Errorf("CompareEVR(%q, %q) = %d, %v; rpm %d the other way", l[1], l[0], got, err, want)
		}
		if strings.ContainsAny(l[0]+l[1], ":-") {
			continue
		}
		if got, err := Vercmp(l[0], l[1]); err != nil || got != want {
			t.Errorf("Vercmp(%q, %q) = %d, %v; rpm %d", l[0], l[1], got, err, want)
		}
	}
}

func TestVercmpRecorded(t *testing.T) { checkRecorded(t, recorded(t, "rpm-vercmp", 44)) }
func TestEVRRecorded(t *testing.T)    { checkRecorded(t, recorded(t, "rpm-evr", 4)) }

func TestVercmpRefuses(t *testing.T) {
	for _, p := range [][2]string{{"", "1"}, {"1.0-1", "1.0"}, {"1.0 ", "1.0"}, {"1:0", "1"}, {"1.0", "1.é"}, {strings.Repeat("1", 129), "1"}} {
		if _, err := Vercmp(p[0], p[1]); !errors.Is(err, detect.ErrUnrecognised) {
			t.Errorf("Vercmp(%q, %q): %v", p[0], p[1], err)
		}
	}
	for _, s := range []string{"", ":1", "1:", "01:1.0", "a:1.0", "1.0-", "-1", "1.0-1-2", "1:2:3", "1.0/1"} {
		if _, err := ParseEVR(s); !errors.Is(err, detect.ErrUnrecognised) {
			t.Errorf("ParseEVR(%q): %v", s, err)
		}
	}
	// Equal versions, a release on one side only: not recorded, refused.
	if _, err := CompareEVR(EVR{Version: "1.0", Release: "1"}, EVR{Version: "1.0"}); !errors.Is(err, detect.ErrUnrecognised) {
		t.Errorf("one release: %v", err)
	}
	if _, err := CompareEVR(EVR{Epoch: -1, Version: "1"}, EVR{Version: "1"}); !errors.Is(err, detect.ErrUnrecognised) {
		t.Errorf("negative epoch: %v", err)
	}
}

func TestEVRParts(t *testing.T) {
	for s, want := range map[string]EVR{
		"1.0":                   {0, "1.0", ""},
		"0:1.0-1":               {0, "1.0", "1"},
		"2:8.2.2637-16.el9_0.3": {2, "8.2.2637", "16.el9_0.3"},
		"1.0^git1~rc":           {0, "1.0^git1~rc", ""},
	} {
		if got, err := ParseEVR(s); err != nil || got != want {
			t.Errorf("ParseEVR(%q) = %+v, %v", s, got, err)
		}
	}
	n, err := ParseNEVRA("kernel-core-5.14.0-687.26.1.el9_8.x86_64")
	if err != nil || n.EVR() != (EVR{0, "5.14.0", "687.26.1.el9_8"}) {
		t.Errorf("%+v, %v", n.EVR(), err)
	}
}
