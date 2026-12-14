package cve

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/cve/fetch"
	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

var storeNow = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

// listedResult is a Listed Result with one of everything.
func listedResult() Result {
	return Result{
		Format: Format, State: Listed, Family: FamilyDebian,
		Release: Release{Distro: "debian", Name: "Debian", Version: "13"},
		Groups: []Group{
			{Title: "linux", Installed: "6.12.116-1", Update: "6.12.121-1", Packages: []string{"linux-image-6.12.116+deb13-cloud-amd64"},
				CVEs: []string{"CVE-2026-99988"}, Reboot: RebootNeeded},
			{Title: "openssh", Installed: "1:10.0p1-7+deb13u1", Update: "1:10.0p1-7+deb13u4", Packages: []string{"openssh-client", "openssh-server"},
				CVEs: []string{"CVE-2026-3497"}, Other: []string{"TEMP-1138849-FDBA9E"}, Reboot: RebootNone, Held: true},
		},
		NotChecked: []NotChecked{{Name: "nginx", Reason: NotFromVendor}, {Name: "linux-image-x", Reason: NotInData, CVE: "CVE-2026-0302"},
			{Name: "lxc", Reason: NotCarried}},
		ListsRefreshed: storeNow.Add(-time.Hour), ValidUntil: storeNow.Add(6 * 24 * time.Hour),
		DataGenerated: storeNow.Add(-2 * time.Hour), Checked: storeNow,
	}
}

func storeHost() *hostfake.System {
	h := hostfake.New(host.Options{})
	h.AddDir("/var/lib/hardn", 0o700, 0, 0)
	return h
}

// TestSaveLoad: a Result saved is read back whole, as result.json in the
// fetcher's directory, 0600, root's; every state round-trips.
func TestSaveLoad(t *testing.T) {
	ctx := context.Background()
	for _, r := range []Result{
		listedResult(),
		{Format: Format, State: Failed, Fail: FailFetch, Error: "no cached data", Family: FamilyAlpine, Checked: storeNow},
		{Format: Format, State: NotCovered, Release: Release{Distro: "other", Pretty: "Arch Linux"}, Checked: storeNow},
		{Format: Format, State: NoData, Family: FamilyUbuntu, Checked: storeNow},
		{Format: Format, State: NoLists, Family: FamilyDNF, Checked: storeNow},
	} {
		h := storeHost()
		if err := Save(ctx, h, "", r); err != nil {
			t.Fatalf("%s: Save: %v", r.State, err)
		}
		e, ok := h.Entry(fetch.DefaultDir + "/" + ResultName)
		if !ok || e.Mode.Perm() != 0o600 || e.UID != 0 {
			t.Errorf("%s: written %v, %+v", r.State, ok, e)
		}
		got, ok := Load(ctx, h, "")
		if !ok || !reflect.DeepEqual(got, r) {
			t.Errorf("%s: Load %v\n got %+v\nwant %+v", r.State, ok, got, r)
		}
	}
}

// TestSaveRefuses: Save writes nothing for a Result that does not hold
// together, the zero one (Run's when off) first.
func TestSaveRefuses(t *testing.T) {
	bad := map[string]func(*Result){
		"zero":                  func(r *Result) { *r = Result{} },
		"no format":             func(r *Result) { r.Format = 0 },
		"no time":               func(r *Result) { r.Checked = time.Time{} },
		"failed with no fail":   func(r *Result) { r.State = Failed },
		"a group not listed":    func(r *Result) { r.State = NoData },
		"listed, no data time":  func(r *Result) { r.DataGenerated = time.Time{} },
		"a CVE id that is none": func(r *Result) { r.Groups[0].CVEs = []string{"CVE-26-1"} },
		"a reboot not known":    func(r *Result) { r.Groups[0].Reboot = "" },
		"a reason not known":    func(r *Result) { r.NotChecked[0].Reason = "" },
		"a control character":   func(r *Result) { r.Groups[0].Title = "linux\x1b[2J" },
		"a group, no package":   func(r *Result) { r.Groups[0].Packages = nil },
		"data in the future":    func(r *Result) { r.DataGenerated = storeNow.Add(48 * time.Hour) },
	}
	for name, change := range bad {
		r := listedResult()
		change(&r)
		h := storeHost()
		if err := Save(context.Background(), h, "", r); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
		if _, ok := h.Entry(fetch.DefaultDir + "/" + ResultName); ok {
			t.Errorf("%s: written", name)
		}
	}
	r := listedResult()
	r.NotChecked = nil
	for i := 0; i < MaxResult/40; i++ {
		r.NotChecked = append(r.NotChecked, NotChecked{Name: strings.Repeat("x", 40), Reason: Other, CVE: "CVE-2026-1"})
	}
	if err := Save(context.Background(), storeHost(), "", r); !errors.Is(err, errTooLarge) {
		t.Errorf("too large: %v", err)
	}
}

// TestLoadCorrupt: each corruption of result.json is no result.
func TestLoadCorrupt(t *testing.T) {
	ctx := context.Background()
	h := storeHost()
	if err := Save(ctx, h, "", listedResult()); err != nil {
		t.Fatal(err)
	}
	e, _ := h.Entry(fetch.DefaultDir + "/" + ResultName)
	good := string(e.Data)
	for name, data := range map[string]string{
		"empty":               "",
		"not JSON":            "listed\n",
		"cut short":           good[:len(good)/2],
		"two values":          good + good,
		"an unknown field":    strings.Replace(good, `"format":1,`, `"format":1,"extra":true,`, 1),
		"format 2":            strings.Replace(good, `"format":1,`, `"format":2,`, 1),
		"no format":           strings.Replace(good, `"format":1,`, ``, 1),
		"a state not known":   strings.Replace(good, `"state":"listed"`, `"state":"clean"`, 1),
		"a reboot not known":  strings.Replace(good, `"reboot":"needed"`, `"reboot":"maybe"`, 1),
		"a CVE id that's not": strings.Replace(good, `"CVE-2026-3497"`, `"CVE-2026-3497 "`, 1),
		"a number as a name":  strings.Replace(good, `"title":"linux"`, `"title":7`, 1),
	} {
		if data == good {
			t.Fatalf("%s: the corruption did not apply", name)
		}
		h.AddFile(fetch.DefaultDir+"/"+ResultName, []byte(data), 0o600, 0, 0)
		if r, ok := Load(ctx, h, ""); ok {
			t.Errorf("%s: loaded %+v", name, r)
		}
	}
	// A file too large is not read; one another user owns is not trusted.
	h.AddFile(fetch.DefaultDir+"/"+ResultName, []byte(good+strings.Repeat(" ", MaxResult)), 0o600, 0, 0)
	if _, ok := Load(ctx, h, ""); ok {
		t.Error("too large: loaded")
	}
	h.AddFile(fetch.DefaultDir+"/"+ResultName, []byte(good), 0o600, 1000, 1000)
	if _, ok := Load(ctx, h, ""); ok {
		t.Error("another user's: loaded")
	}
	if _, ok := Load(ctx, storeHost(), ""); ok {
		t.Error("missing: loaded")
	}
}

// TestSaveRun: a Result Save refuses leaves no older one in place: a
// failed Result of the same run takes it, FailHost; where that is refused
// too, result.json is removed.
func TestSaveRun(t *testing.T) {
	ctx := context.Background()
	older := listedResult()
	older.Checked = storeNow.Add(-24 * time.Hour)
	older.ListsRefreshed, older.DataGenerated = older.Checked, older.Checked
	path := fetch.DefaultDir + "/" + ResultName

	h := storeHost()
	if err := Save(ctx, h, "", older); err != nil {
		t.Fatal(err)
	}
	r := listedResult()
	r.Groups[0].CVEs = []string{"CVE-26-1"}
	if err := SaveRun(ctx, h, "", r); !errors.Is(err, ErrInvalid) {
		t.Errorf("SaveRun: %v", err)
	}
	got, ok := Load(ctx, h, "")
	if !ok || got.State != Failed || got.Fail != FailHost || got.Family != r.Family || got.Release != r.Release ||
		!got.Checked.Equal(r.Checked) || got.Error == "" || got.Groups != nil || got.NotChecked != nil {
		t.Errorf("in its place %v %+v", ok, got)
	}

	// Refused, and its failed Result too (no time checked): removed.
	h = storeHost()
	if err := Save(ctx, h, "", older); err != nil {
		t.Fatal(err)
	}
	r = listedResult()
	r.Checked = time.Time{}
	if err := SaveRun(ctx, h, "", r); !errors.Is(err, ErrInvalid) {
		t.Errorf("SaveRun: %v", err)
	}
	if _, ok := h.Entry(path); ok {
		t.Error("the older result stayed")
	}
	// Nothing there to remove is no further error.
	if err := SaveRun(ctx, storeHost(), "", r); err == nil || strings.Contains(err.Error(), "not exist") {
		t.Errorf("nothing to remove: %v", err)
	}

	// Saved: nil, and the Result as it is.
	h = storeHost()
	if err := SaveRun(ctx, h, "", listedResult()); err != nil {
		t.Fatal(err)
	}
	if got, ok := Load(ctx, h, ""); !ok || !reflect.DeepEqual(got, listedResult()) {
		t.Errorf("saved %v %+v", ok, got)
	}
}
