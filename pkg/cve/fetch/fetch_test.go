package fetch

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abbott/hardn/pkg/host"
	"github.com/abbott/hardn/pkg/host/hostfake"
)

// The fetch, on hostfake, a fake transport and a fake clock: no test makes a
// network request, and none reads this machine's clock.

var testNow = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

const (
	luURL   = "https://secdb.alpinelinux.org/last-update"
	mainURL = "https://secdb.alpinelinux.org/v3.23/main.json"
	commURL = "https://secdb.alpinelinux.org/v3.23/community.json"
	debURL  = "https://security-tracker.debian.org/tracker/debsecan/release/1/trixie"
)

// reply is one answer of the fake network.
type reply struct {
	status   int
	body     []byte
	header   http.Header
	err      error
	noLength bool // the length unknown, as a chunked answer's
	block    bool // no answer until the request's context is done
}

// fakeNet stands for the vendors: it records every request and answers
// each URL's in order, the last repeating.
type fakeNet struct {
	mu        sync.Mutex
	replies   map[string][]reply
	reqs      []*http.Request
	onRequest func(*http.Request)
}

func newNet() *fakeNet { return &fakeNet{replies: map[string][]reply{}} }

func (n *fakeNet) on(url string, r ...reply) { n.replies[url] = r }

func (n *fakeNet) RoundTrip(req *http.Request) (*http.Response, error) {
	n.mu.Lock()
	n.reqs = append(n.reqs, req)
	hook := n.onRequest
	rs := n.replies[req.URL.String()]
	var r reply
	switch len(rs) {
	case 0:
		r = reply{status: http.StatusNotFound}
	case 1:
		r = rs[0]
	default:
		r, n.replies[req.URL.String()] = rs[0], rs[1:]
	}
	n.mu.Unlock()
	if hook != nil {
		hook(req)
	}
	if r.block {
		<-req.Context().Done()
		return nil, req.Context().Err()
	}
	if r.err != nil {
		return nil, r.err
	}
	h := http.Header{}
	for k, v := range r.header {
		h[k] = v
	}
	length := int64(len(r.body))
	if r.noLength {
		length = -1
	}
	return &http.Response{StatusCode: r.status, Header: h, Body: io.NopCloser(bytes.NewReader(r.body)),
		ContentLength: length, Request: req}, nil
}

func (n *fakeNet) requests() []*http.Request {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]*http.Request(nil), n.reqs...)
}

func (n *fakeNet) urls() []string {
	var out []string
	for _, r := range n.requests() {
		out = append(out, r.URL.String())
	}
	return out
}

func (n *fakeNet) reset() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.reqs = nil
}

func ok(body []byte, h http.Header) reply { return reply{status: http.StatusOK, body: body, header: h} }

var notMod = reply{status: http.StatusNotModified}

// hdr is an answer's validators, each where not "".
func hdr(etag, lastModified string) http.Header {
	h := http.Header{}
	if etag != "" {
		h.Set("ETag", etag)
	}
	if lastModified != "" {
		h.Set("Last-Modified", lastModified)
	}
	return h
}

func httpTime(t time.Time) string { return t.UTC().Format(http.TimeFormat) }

func epoch(t time.Time) []byte { return fmt.Appendf(nil, "%d\n", t.Unix()) }

// env is one host and its network, at a clock the test moves.
type env struct {
	t    *testing.T
	host *hostfake.System
	net  *fakeNet
	f    *Fetcher
	now  time.Time
}

func newEnv(t *testing.T) *env {
	e := &env{t: t, host: hostfake.New(host.Options{}), net: newNet(), now: testNow}
	e.host.AddDir("/var/lib/hardn", 0o700, 0, 0)
	e.f = &Fetcher{Version: "v0.9.0", System: e.host, Transport: e.net, Now: func() time.Time { return e.now }}
	return e
}

func (e *env) fetch(src Source, fl Floors) (State, error) {
	return e.f.Fetch(context.Background(), true, src, fl)
}

// file is the cached file name's content, and whether it is there.
func (e *env) file(name string) (string, bool) {
	en, ok := e.host.Entry(DefaultDir + "/" + name)
	return string(en.Data), ok
}

func (e *env) state() State {
	e.t.Helper()
	s, err := e.f.ReadState(context.Background(), true)
	if err != nil {
		e.t.Fatalf("ReadState: %v", err)
	}
	return s
}

func alpine(t *testing.T) Source {
	s, err := AlpineSource("3.23")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func debian(t *testing.T) Source {
	s, err := DebianSource("trixie")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// secdbCount stands for the secdb parser: the file's packages, where its
// distroversion is the branch's.
func secdbCount(distroversion string) func([]byte) (int, error) {
	return func(b []byte) (int, error) {
		var v struct {
			Distroversion string            `json:"distroversion"`
			Packages      []json.RawMessage `json:"packages"`
		}
		if err := json.Unmarshal(b, &v); err != nil {
			return 0, err
		}
		if v.Distroversion != distroversion {
			return 0, fmt.Errorf("distroversion %q", v.Distroversion)
		}
		return len(v.Packages), nil
	}
}

// debCount stands for the debsecan parser: the feed's CVE lines, read
// through Decompressed.
func debCount(b []byte) (int, error) {
	z, err := zlib.NewReader(bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	sc := bufio.NewScanner(Decompressed(z))
	n := 0
	for first := true; sc.Scan(); first = false {
		switch {
		case first && sc.Text() != "VERSION 1":
			return 0, errors.New("no VERSION 1")
		case !first && strings.HasPrefix(sc.Text(), "CVE-"):
			n++
		}
	}
	return n, sc.Err()
}

func alpineFloors() Floors {
	return Floors{SecdbMain: {Count: secdbCount("v3.23"), Min: 2}, SecdbCommunity: {Count: secdbCount("v3.23"), Min: 2}}
}

func debFloors() Floors { return Floors{Debsecan: {Count: debCount, Min: 3}} }

// secdbJSON is a secdb file of n packages for distroversion.
func secdbJSON(distroversion string, n int) []byte {
	var pkgs []string
	for i := range n {
		pkgs = append(pkgs, fmt.Sprintf(`{"pkg":{"name":"p%d","secfixes":{"1.0-r%d":["CVE-2026-%04d"]}}}`, i, i, i))
	}
	return fmt.Appendf(nil, `{"reponame":"main","distroversion":%q,"packages":[%s]}`, distroversion, strings.Join(pkgs, ","))
}

// debFeed is a debsecan feed of n CVE lines, zlib.
func debFeed(n int) []byte {
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	fmt.Fprintln(w, "VERSION 1")
	for i := range n {
		fmt.Fprintf(w, "CVE-2026-%04d,,a description\n", i)
	}
	_ = w.Close()
	return b.Bytes()
}

func testdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestOff: checkCVEs off, no entry point makes a request or touches the
// host, even with a cache and data there.
func TestOff(t *testing.T) {
	e := newEnv(t)
	e.net.on(luURL, ok(epoch(testNow), nil))
	ctx := context.Background()
	if _, err := e.f.Fetch(ctx, false, alpine(t), alpineFloors()); !errors.Is(err, ErrOff) {
		t.Errorf("Fetch: %v", err)
	}
	if _, _, err := e.f.Cached(ctx, false, alpine(t), SecdbMain); !errors.Is(err, ErrOff) {
		t.Errorf("Cached: %v", err)
	}
	if _, err := e.f.ReadState(ctx, false); !errors.Is(err, ErrOff) {
		t.Errorf("ReadState: %v", err)
	}
	if n := len(e.net.requests()); n != 0 {
		t.Errorf("%d requests", n)
	}
	if c := e.host.Calls(); len(c) != 0 {
		t.Errorf("host calls: %v", c)
	}
}

// TestFirstFetch: Alpine's three files, last-update first, each a GET with
// a User-Agent and nothing else; each cached under its name with its
// record, dated by last-update's epoch.
func TestFirstFetch(t *testing.T) {
	e := newEnv(t)
	gen := testNow.Add(-2 * time.Hour)
	main := testdata(t, "secdb-v3.23-main.json")
	comm := secdbJSON("v3.23", 4)
	e.net.on(luURL, ok(epoch(gen), hdr(`"lu1"`, httpTime(gen))))
	e.net.on(mainURL, ok(main, hdr(`"m1"`, httpTime(gen))))
	e.net.on(commURL, ok(comm, hdr(`"c1"`, httpTime(gen))))
	st, err := e.fetch(alpine(t), alpineFloors())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := e.net.urls(), []string{luURL, mainURL, commURL}; !reflect.DeepEqual(got, want) {
		t.Errorf("asked %v, want %v", got, want)
	}
	for _, r := range e.net.requests() {
		if r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Body != http.NoBody && r.Body != nil {
			t.Errorf("%s: %s, query %q", r.URL, r.Method, r.URL.RawQuery)
		}
		if want := (http.Header{"User-Agent": {"hardn/0.9.0"}}); !reflect.DeepEqual(r.Header, want) {
			t.Errorf("%s: headers %v, want %v", r.URL, r.Header, want)
		}
	}
	if !reflect.DeepEqual(st, e.state()) || !st.Attempted.Equal(testNow) {
		t.Errorf("returned %+v, saved %+v", st, e.state())
	}
	for _, c := range []struct {
		file    File
		name    string
		body    []byte
		entries int
		etag    string
	}{
		{SecdbLastUpdate, "secdb-v3.23-last-update", epoch(gen), 1, `"lu1"`},
		{SecdbMain, "secdb-v3.23-main.json", main, 3, `"m1"`},
		{SecdbCommunity, "secdb-v3.23-community.json", comm, 4, `"c1"`},
	} {
		rec := st.Files[c.name]
		if rec.Failed || rec.Entries != c.entries || !rec.Generated.Equal(gen.Truncate(time.Second)) || !rec.Fetched.Equal(testNow) ||
			rec.ETag != c.etag || rec.LastModified != httpTime(gen) || rec.SHA256 != digest(c.body) {
			t.Errorf("%s: %+v", c.name, rec)
		}
		if got, _ := e.file(c.name); got != string(c.body) {
			t.Errorf("%s cached %q", c.name, got)
		}
		data, crec, err := e.f.Cached(context.Background(), true, alpine(t), c.file)
		if err != nil || !bytes.Equal(data, c.body) || crec != rec {
			t.Errorf("Cached %s: %v, %+v", c.name, err, crec)
		}
	}
	if en, _ := e.host.Entry(DefaultDir); en.Mode.Perm() != 0o700 || en.UID != 0 {
		t.Errorf("%s: mode %v, uid %d", DefaultDir, en.Mode, en.UID)
	}
}

// TestConditional: a cached file's validators are sent back, each where the
// vendor sent it, none where it sent none; a 304 keeps the file and its
// age, and on Alpine a newer last-update dates an unchanged file.
func TestConditional(t *testing.T) {
	e := newEnv(t)
	gen := testNow.Add(-2 * time.Hour)
	e.net.on(luURL, ok(epoch(gen), hdr(`"lu1"`, httpTime(gen))))
	e.net.on(mainURL, ok(secdbJSON("v3.23", 3), hdr(`"m1"`, "")))
	e.net.on(commURL, ok(secdbJSON("v3.23", 4), nil))
	if _, err := e.fetch(alpine(t), alpineFloors()); err != nil {
		t.Fatal(err)
	}
	before := e.state()

	e.now = e.now.Add(Every)
	e.net.reset()
	newComm := secdbJSON("v3.23", 5)
	e.net.on(luURL, notMod)
	e.net.on(mainURL, notMod)
	e.net.on(commURL, ok(newComm, nil))
	st, err := e.fetch(alpine(t), alpineFloors())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]http.Header{
		luURL:   {"User-Agent": {"hardn/0.9.0"}, "If-None-Match": {`"lu1"`}, "If-Modified-Since": {httpTime(gen)}},
		mainURL: {"User-Agent": {"hardn/0.9.0"}, "If-None-Match": {`"m1"`}},
		commURL: {"User-Agent": {"hardn/0.9.0"}},
	}
	for _, r := range e.net.requests() {
		if !reflect.DeepEqual(r.Header, want[r.URL.String()]) {
			t.Errorf("%s: headers %v, want %v", r.URL, r.Header, want[r.URL.String()])
		}
	}
	m, m0 := st.Files["secdb-v3.23-main.json"], before.Files["secdb-v3.23-main.json"]
	if m.Failed || m.SHA256 != m0.SHA256 || !m.Generated.Equal(m0.Generated) || !m.Fetched.Equal(e.now) || m.ETag != `"m1"` {
		t.Errorf("main.json after a 304: %+v, was %+v", m, m0)
	}
	if c := st.Files["secdb-v3.23-community.json"]; c.SHA256 != digest(newComm) || c.Entries != 5 {
		t.Errorf("community.json: %+v", c)
	}

	// last-update newer, main.json unchanged: its data is as of the new
	// epoch.
	e.now = e.now.Add(Every)
	gen2 := e.now.Add(-time.Hour)
	e.net.on(luURL, ok(epoch(gen2), hdr(`"lu2"`, "")))
	e.net.on(commURL, notMod) // sent no validator: not a 304 it may take
	st, err = e.fetch(alpine(t), alpineFloors())
	if err != nil {
		t.Fatal(err)
	}
	if m := st.Files["secdb-v3.23-main.json"]; m.Failed || !m.Generated.Equal(gen2) {
		t.Errorf("main.json dated %v, want %v", m.Generated, gen2)
	}
	if c := st.Files["secdb-v3.23-community.json"]; !c.Failed || c.Reason != BadStatus || c.SHA256 != digest(newComm) {
		t.Errorf("community.json, a 304 to no validator: %+v", c)
	}
}

// TestDebianLastModifiedOnly: debsecan sends Last-Modified and no ETag
// (2026-12-13): its time is the data's age, If-Modified-Since alone is sent
// back, and a 304 keeps the file and its age.
func TestDebianLastModifiedOnly(t *testing.T) {
	e := newEnv(t)
	lm := testNow.Add(-5 * time.Hour)
	feed := testdata(t, "debsecan-trixie-head.zlib")
	e.net.on(debURL, ok(feed, hdr("", httpTime(lm))))
	st, err := e.fetch(debian(t), debFloors())
	if err != nil {
		t.Fatal(err)
	}
	rec := st.Files["debsecan-trixie"]
	if rec.Failed || rec.ETag != "" || rec.LastModified != httpTime(lm) || !rec.Generated.Equal(lm) || rec.Entries != 11 {
		t.Fatalf("record: %+v", rec)
	}
	e.now = e.now.Add(Every + time.Minute)
	e.net.reset()
	e.net.on(debURL, notMod)
	st, err = e.fetch(debian(t), debFloors())
	if err != nil {
		t.Fatal(err)
	}
	if h := e.net.requests()[0].Header; !reflect.DeepEqual(h, http.Header{"User-Agent": {"hardn/0.9.0"}, "If-Modified-Since": {httpTime(lm)}}) {
		t.Errorf("headers %v", h)
	}
	if after := st.Files["debsecan-trixie"]; after.Failed || !after.Generated.Equal(lm) || after.SHA256 != rec.SHA256 || !after.Fetched.Equal(e.now) {
		t.Errorf("after a 304: %+v", after)
	}
}

// seedDebian is a host with a good debsecan feed of 11 entries cached,
// Last-Modified lm, and the clock past a day later.
func seedDebian(t *testing.T, lm time.Time) (*env, FileState, []byte) {
	t.Helper()
	e := newEnv(t)
	feed := testdata(t, "debsecan-trixie-head.zlib")
	e.net.on(debURL, ok(feed, hdr(`"d1"`, httpTime(lm))))
	st, err := e.fetch(debian(t), debFloors())
	if err != nil || st.Files["debsecan-trixie"].Failed {
		t.Fatalf("seed: %v, %+v", err, st)
	}
	e.now = e.now.Add(Every)
	e.net.reset()
	return e, st.Files["debsecan-trixie"], feed
}

// keptOld checks that the cached file and its record are old's, marked
// failed for reason, and that Cached still gives them.
func keptOld(t *testing.T, e *env, name string, old FileState, oldData []byte, reason Reason) {
	t.Helper()
	rec := e.state().Files[name]
	want := old
	want.Failed, want.Reason = true, reason
	if rec != want {
		t.Errorf("record %+v, want %+v", rec, want)
	}
	if got, _ := e.file(name); got != string(oldData) {
		t.Error("the cached file changed")
	}
	src, file, err := fileOf(name, old.URL)
	if err != nil {
		t.Fatal(err)
	}
	if data, crec, err := e.f.Cached(context.Background(), true, src, file); err != nil || !bytes.Equal(data, oldData) || crec != want {
		t.Errorf("Cached: %v, %+v", err, crec)
	}
}

// TestFloors: a served file that fails a floor is refused and the cached
// one kept: one the parser refuses, one under the minimum, one under half
// the cached entries, one generated before the cached one, one with no or
// a far-future time; each marked with its reason.
func TestFloors(t *testing.T) {
	lm := testNow.Add(-5 * time.Hour)
	for _, c := range []struct {
		name  string
		reply reply
		want  Reason
	}{
		{"not the feed", ok([]byte("<html>maintenance</html>"), hdr(`"d2"`, httpTime(lm.Add(time.Hour)))), Unreadable},
		{"under the minimum", ok(debFeed(2), hdr(`"d2"`, httpTime(lm.Add(time.Hour)))), TooFew},
		{"under half the cached", ok(debFeed(5), hdr(`"d2"`, httpTime(lm.Add(time.Hour)))), Shrunk},
		{"older", ok(debFeed(11), hdr(`"d2"`, httpTime(lm.Add(-time.Hour)))), Older},
		{"no Last-Modified", ok(debFeed(11), hdr(`"d2"`, "")), NoTime},
		{"Last-Modified not a date", ok(debFeed(11), hdr(`"d2"`, "yesterday")), NoTime},
		{"Last-Modified far ahead", ok(debFeed(11), hdr(`"d2"`, httpTime(testNow.Add(Every+MaxSkew+time.Hour)))), NoTime},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, old, oldData := seedDebian(t, lm)
			e.net.on(debURL, c.reply)
			if _, err := e.fetch(debian(t), debFloors()); err != nil {
				t.Fatal(err)
			}
			keptOld(t, e, "debsecan-trixie", old, oldData, c.want)
		})
	}
	t.Run("half the cached and newer passes", func(t *testing.T) {
		e, _, _ := seedDebian(t, lm)
		e.net.on(debURL, ok(debFeed(6), hdr("", httpTime(lm.Add(time.Hour)))))
		st, err := e.fetch(debian(t), debFloors())
		if rec := st.Files["debsecan-trixie"]; err != nil || rec.Failed || rec.Entries != 6 || rec.ETag != "" {
			t.Errorf("%v, %+v", err, rec)
		}
	})
}

// TestAlpineFloors: a last-update older than the cached one refuses the
// branch's files unasked; one that is not an epoch, the same; a file of
// another branch is the parser's to refuse.
func TestAlpineFloors(t *testing.T) {
	gen := testNow.Add(-2 * time.Hour)
	seed := func(t *testing.T) (*env, State) {
		e := newEnv(t)
		e.net.on(luURL, ok(epoch(gen), nil))
		e.net.on(mainURL, ok(secdbJSON("v3.23", 3), nil))
		e.net.on(commURL, ok(secdbJSON("v3.23", 4), nil))
		st, err := e.fetch(alpine(t), alpineFloors())
		if err != nil {
			t.Fatal(err)
		}
		e.now = e.now.Add(Every)
		e.net.reset()
		return e, st
	}
	for _, c := range []struct {
		name string
		lu   reply
		want Reason
	}{
		{"older", ok(epoch(gen.Add(-time.Second)), nil), Older},
		{"not an epoch", ok([]byte("soon\n"), nil), Unreadable},
		{"before 2020", ok([]byte("1577836799\n"), nil), NoTime},
		{"too large", ok(bytes.Repeat([]byte("1"), MaxLastUpdate+1), nil), TooLarge},
		{"no answer", reply{err: errors.New("connection refused")}, NoAnswer},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, old := seed(t)
			e.net.on(luURL, c.lu)
			e.net.on(mainURL, ok(secdbJSON("v3.23", 9), nil))
			if _, err := e.fetch(alpine(t), alpineFloors()); err != nil {
				t.Fatal(err)
			}
			if got := e.net.urls(); !reflect.DeepEqual(got, []string{luURL}) {
				t.Errorf("asked %v", got)
			}
			for _, f := range alpine(t).Files() {
				name := alpine(t).Name(f)
				data, _ := e.file(name)
				keptOld(t, e, name, old.Files[name], []byte(data), c.want)
				if data == "" {
					t.Errorf("%s: no file", name)
				}
			}
		})
	}
	t.Run("another branch's file", func(t *testing.T) {
		e, old := seed(t)
		data, _ := e.file("secdb-v3.23-main.json")
		e.net.on(luURL, ok(epoch(gen.Add(time.Hour)), nil))
		e.net.on(mainURL, ok(secdbJSON("v3.22", 300), nil))
		e.net.on(commURL, ok(secdbJSON("v3.23", 4), nil))
		if _, err := e.fetch(alpine(t), alpineFloors()); err != nil {
			t.Fatal(err)
		}
		keptOld(t, e, "secdb-v3.23-main.json", old.Files["secdb-v3.23-main.json"], []byte(data), Unreadable)
		if c := e.state().Files["secdb-v3.23-community.json"]; c.Failed || !c.Generated.Equal(gen.Add(time.Hour)) {
			t.Errorf("community.json: %+v", c)
		}
	})
}

// TestFailureKeepsOldFile: no answer, a status, a 404, a file too large
// (its length said or not), a redirect refused: the cached file and its
// record stay, marked failed.
func TestFailureKeepsOldFile(t *testing.T) {
	lm := testNow.Add(-5 * time.Hour)
	big := bytes.Repeat([]byte("x"), MaxCompressed+1)
	for _, c := range []struct {
		name  string
		reply reply
		want  Reason
	}{
		{"no answer", reply{err: errors.New("no route to host")}, NoAnswer},
		{"500", reply{status: http.StatusInternalServerError}, BadStatus},
		{"404", reply{status: http.StatusNotFound}, NotServed},
		{"410", reply{status: http.StatusGone}, NotServed},
		{"too large", ok(big, hdr("", httpTime(lm.Add(time.Hour)))), TooLarge},
		{"too large, no length", reply{status: http.StatusOK, body: big, noLength: true, header: hdr("", httpTime(lm.Add(time.Hour)))}, TooLarge},
		{"redirected off the host", reply{status: http.StatusFound, header: http.Header{"Location": {"https://mirror.example.net/trixie"}}}, Redirected},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, old, oldData := seedDebian(t, lm)
			e.net.on(debURL, c.reply)
			if _, err := e.fetch(debian(t), debFloors()); err != nil {
				t.Fatal(err)
			}
			keptOld(t, e, "debsecan-trixie", old, oldData, c.want)
		})
	}
}

// TestRedirect: a redirect is followed only to a URL allowed takes, on the
// request's host: off the host, to another host of the list, to http, or
// with a port, a query, a user or a fragment, it is refused and the target
// never asked.
func TestRedirect(t *testing.T) {
	for _, c := range []struct {
		name, location string
		follow         bool
	}{
		{"off the host", "https://secdb.example.net/last-update", false},
		{"another host of the list", "https://security-tracker.debian.org/last-update", false},
		{"to http", "http://secdb.alpinelinux.org/last-update", false},
		{"to another port", "https://secdb.alpinelinux.org:8443/last-update", false},
		{"with a query", "https://secdb.alpinelinux.org/last-update?mirror=1", false},
		{"with an empty query", "https://secdb.alpinelinux.org/last-update?", false},
		{"with a user", "https://user@secdb.alpinelinux.org/last-update", false},
		{"with a fragment", "https://secdb.alpinelinux.org/v3.23/last-update#top", false},
		{"the same host", "https://secdb.alpinelinux.org/v3.23/last-update", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			gen := testNow.Add(-time.Hour)
			e.net.on(luURL, reply{status: http.StatusMovedPermanently, header: http.Header{"Location": {c.location}}})
			e.net.on(c.location, ok(epoch(gen), nil))
			e.net.on(mainURL, ok(secdbJSON("v3.23", 3), nil))
			e.net.on(commURL, ok(secdbJSON("v3.23", 3), nil))
			st, err := e.fetch(alpine(t), alpineFloors())
			if err != nil {
				t.Fatal(err)
			}
			lu := st.Files["secdb-v3.23-last-update"]
			if c.follow {
				if lu.Failed || !lu.Generated.Equal(gen.Truncate(time.Second)) {
					t.Errorf("not followed: %+v", lu)
				}
				return
			}
			if !lu.Failed || lu.Reason != Redirected || lu.Cached() {
				t.Errorf("last-update: %+v", lu)
			}
			if got := e.net.urls(); !reflect.DeepEqual(got, []string{luURL}) {
				t.Errorf("asked %v", got)
			}
			if _, _, err := e.f.Cached(context.Background(), true, alpine(t), SecdbMain); !errors.Is(err, ErrNoData) {
				t.Errorf("Cached: %v", err)
			}
		})
	}
}

// TestNotAllowed: a URL not on the list, or not plain HTTPS to it, is
// refused before any request; a release that is not one never makes a
// Source.
func TestNotAllowed(t *testing.T) {
	n := newNet()
	for _, u := range []string{
		"https://example.com/last-update",
		"http://secdb.alpinelinux.org/last-update",
		"https://secdb.alpinelinux.org:443/last-update",
		"https://secdb.alpinelinux.org/last-update?x=1",
		"https://secdb.alpinelinux.org/last-update?",
		"https://secdb.alpinelinux.org/last-update#top",
		"https://user@secdb.alpinelinux.org/last-update",
		"https://SECDB.alpinelinux.org/last-update",
		"secdb.alpinelinux.org/last-update",
		"",
	} {
		if _, err := get(context.Background(), client(n), "hardn/0.9.0", u, 10, validators{}); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("%q: %v", u, err)
		}
	}
	if len(n.requests()) != 0 {
		t.Errorf("asked %v", n.urls())
	}
	for _, b := range []string{"", "edge", "v3.23", "3", "3.23.1", "03.23", "3.23/../x", "3.23\n"} {
		if _, err := AlpineSource(b); !errors.Is(err, ErrSource) || !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("branch %q: %v", b, err)
		}
	}
	for _, s := range []string{"", "Trixie", "trixie-security", "../trixie", "trixie/1", "sid2", "ab"} {
		if _, err := DebianSource(s); !errors.Is(err, ErrSource) {
			t.Errorf("suite %q: %v", s, err)
		}
		if _, err := UbuntuSource(s); !errors.Is(err, ErrSource) {
			t.Errorf("series %q: %v", s, err)
		}
	}
	e := newEnv(t)
	if _, err := e.fetch(Source{}, Floors{}); !errors.Is(err, ErrSource) {
		t.Errorf("no source: %v", err)
	}
	for name, fl := range map[string]Floors{
		"none":                 {},
		"one missing":          {SecdbMain: alpineFloors()[SecdbMain]},
		"no count":             {SecdbMain: {Min: 1}, SecdbCommunity: {Count: secdbCount("v3.23"), Min: 1}},
		"no minimum":           {SecdbMain: {Count: secdbCount("v3.23")}, SecdbCommunity: {Count: secdbCount("v3.23"), Min: 1}},
		"another source's":     {SecdbMain: alpineFloors()[SecdbMain], SecdbCommunity: alpineFloors()[SecdbCommunity], Debsecan: debFloors()[Debsecan]},
		"last-update's own":    {SecdbMain: alpineFloors()[SecdbMain], SecdbCommunity: alpineFloors()[SecdbCommunity], SecdbLastUpdate: {Count: debCount, Min: 1}},
		"the other source's":   debFloors(),
		"a nil count, min one": {SecdbMain: {Min: 1}, SecdbCommunity: {Min: 1}},
	} {
		if _, err := e.fetch(alpine(t), fl); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("floors %s: %v", name, err)
		}
	}
	if len(e.net.requests()) != 0 || len(e.host.Calls()) != 0 {
		t.Errorf("asked %v, host %v", e.net.urls(), e.host.Calls())
	}
}

// TestOnceADay: within Every of the last attempt, answered or failed, no
// request is made; at Every, the fetch is made.
func TestOnceADay(t *testing.T) {
	e := newEnv(t)
	e.net.on(debURL, reply{err: errors.New("no route to host")})
	if _, err := e.fetch(debian(t), debFloors()); err != nil {
		t.Fatal(err)
	}
	e.net.reset()
	e.now = testNow.Add(Every - time.Second)
	if _, err := e.fetch(debian(t), debFloors()); !errors.Is(err, ErrNotDue) || len(e.net.requests()) != 0 {
		t.Errorf("within a day: %v, asked %v", err, e.net.urls())
	}
	e.now = testNow.Add(Every)
	e.net.on(debURL, ok(debFeed(4), hdr("", httpTime(testNow))))
	if st, err := e.fetch(debian(t), debFloors()); err != nil || len(e.net.requests()) != 1 || st.Files["debsecan-trixie"].Failed {
		t.Errorf("a day later: %v, asked %v", err, e.net.urls())
	}
}

// TestAttemptFirst: the attempt is in state.json when the first request
// goes out; where it cannot be written, no request is made.
func TestAttemptFirst(t *testing.T) {
	e := newEnv(t)
	var seen []time.Time
	e.net.onRequest = func(*http.Request) {
		en, ok := e.host.Entry(DefaultDir + "/" + StateName)
		if !ok {
			seen = append(seen, time.Time{})
			return
		}
		s, err := decodeState(en.Data, e.now)
		if err != nil {
			t.Errorf("state.json at the request: %v", err)
		}
		seen = append(seen, s.Attempted)
	}
	e.net.on(debURL, ok(debFeed(4), hdr("", httpTime(testNow))))
	if _, err := e.fetch(debian(t), debFloors()); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || !seen[0].Equal(testNow) {
		t.Errorf("attempt at the request: %v", seen)
	}

	u := newEnv(t)
	u.host.AddDir("/var/lib/hardn", 0o777, 0, 0) // writable by anyone: refused
	if _, err := u.fetch(debian(t), debFloors()); err == nil || len(u.net.requests()) != 0 {
		t.Errorf("unwritable: %v, asked %v", err, u.net.urls())
	}
}

// TestCancel: a fetch ended by ctx leaves the file it was on alone, the
// attempt written; the 60 s bound is a failure, recorded.
func TestCancel(t *testing.T) {
	e, old, oldData := seedDebian(t, testNow.Add(-5*time.Hour))
	ctx, cancel := context.WithCancel(context.Background())
	e.net.onRequest = func(*http.Request) { cancel() }
	e.net.on(debURL, reply{block: true})
	if _, err := e.f.Fetch(ctx, true, debian(t), debFloors()); !errors.Is(err, context.Canceled) {
		t.Errorf("Fetch: %v", err)
	}
	st := e.state()
	if !st.Attempted.Equal(e.now) || st.Files["debsecan-trixie"] != old {
		t.Errorf("after a cancel: %+v", st)
	}

	e.now = e.now.Add(Every)
	e.net.onRequest = nil
	e.f.Timeout = 10 * time.Millisecond
	if _, err := e.fetch(debian(t), debFloors()); err != nil {
		t.Fatal(err)
	}
	keptOld(t, e, "debsecan-trixie", old, oldData, NoAnswer)
}

// TestBusy: a second fetch while one runs returns at once.
func TestBusy(t *testing.T) {
	e := newEnv(t)
	in, release := make(chan struct{}), make(chan struct{})
	e.net.onRequest = func(*http.Request) {
		close(in)
		<-release
	}
	e.net.on(debURL, ok(debFeed(4), hdr("", httpTime(testNow))))
	done := make(chan error)
	go func() {
		_, err := e.fetch(debian(t), debFloors())
		done <- err
	}()
	<-in
	if _, err := e.fetch(debian(t), debFloors()); !errors.Is(err, ErrBusy) {
		t.Errorf("second: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Errorf("first: %v", err)
	}
}

// TestCachedMismatch: a cached file that does not match its record is no
// data, and the next fetch sends no validator for it.
func TestCachedMismatch(t *testing.T) {
	e, old, _ := seedDebian(t, testNow.Add(-5*time.Hour))
	e.host.AddFile(DefaultDir+"/debsecan-trixie", debFeed(40), 0o600, 0, 0)
	if _, _, err := e.f.Cached(context.Background(), true, debian(t), Debsecan); !errors.Is(err, ErrNoData) {
		t.Errorf("Cached: %v", err)
	}
	if _, _, err := e.f.Cached(context.Background(), true, debian(t), OVAL); !errors.Is(err, ErrSource) {
		t.Errorf("Cached of another source's file: %v", err)
	}
	e.net.on(debURL, notMod)
	st, err := e.fetch(debian(t), debFloors())
	if err != nil {
		t.Fatal(err)
	}
	if h := e.net.requests()[0].Header; h.Get("If-None-Match") != "" || h.Get("If-Modified-Since") != "" {
		t.Errorf("validators sent for a file that does not match: %v", h)
	}
	if rec := st.Files["debsecan-trixie"]; !rec.Failed || rec.Reason != BadStatus || rec.SHA256 != old.SHA256 {
		t.Errorf("record: %+v", rec)
	}
}

// setState replaces state.json with s, as a past hardn wrote it.
func (e *env) setState(s State) {
	e.t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		e.t.Fatal(err)
	}
	e.host.AddFile(DefaultDir+"/"+StateName, b, 0o600, 0, 0)
}

// TestClockSteppedBack: a clock stepped back within MaxSkew keeps the
// cache readable and the fetch not due; one stepped back further makes the
// fetch due, the records kept, so that the validators are sent and the
// floors hold.
func TestClockSteppedBack(t *testing.T) {
	e, old, oldData := seedDebian(t, testNow.Add(-5*time.Hour))
	e.now = testNow.Add(-2 * time.Hour)
	if data, rec, err := e.f.Cached(context.Background(), true, debian(t), Debsecan); err != nil || !bytes.Equal(data, oldData) || rec != old {
		t.Errorf("Cached, the clock 2 h back: %v, %+v", err, rec)
	}
	if _, err := e.fetch(debian(t), debFloors()); !errors.Is(err, ErrNotDue) || len(e.net.requests()) != 0 {
		t.Errorf("Fetch, the clock 2 h back: %v, asked %v", err, e.net.urls())
	}

	e.now = testNow.Add(time.Hour)
	st := e.state()
	st.Attempted = e.now.Add(MaxSkew + time.Hour)
	e.setState(st)
	e.net.on(debURL, ok(debFeed(5), hdr(`"d2"`, httpTime(testNow))))
	if _, err := e.fetch(debian(t), debFloors()); err != nil {
		t.Fatal(err)
	}
	if h := e.net.requests(); len(h) != 1 || h[0].Header.Get("If-None-Match") != `"d1"` {
		t.Errorf("asked %v", e.net.urls())
	}
	keptOld(t, e, "debsecan-trixie", old, oldData, Shrunk)
}

// TestOneBadRecord: one record that is not valid is dropped alone: the
// branch's other files stay readable, and their validators are sent.
func TestOneBadRecord(t *testing.T) {
	e := newEnv(t)
	gen := testNow.Add(-2 * time.Hour)
	main := secdbJSON("v3.23", 3)
	e.net.on(luURL, ok(epoch(gen), hdr(`"lu1"`, "")))
	e.net.on(mainURL, ok(main, hdr(`"m1"`, "")))
	e.net.on(commURL, ok(secdbJSON("v3.23", 4), hdr(`"c1"`, "")))
	if _, err := e.fetch(alpine(t), alpineFloors()); err != nil {
		t.Fatal(err)
	}
	st := e.state()
	c := st.Files["secdb-v3.23-community.json"]
	c.SHA256 = "abc"
	st.Files["secdb-v3.23-community.json"] = c
	e.setState(st)
	if data, rec, err := e.f.Cached(context.Background(), true, alpine(t), SecdbMain); err != nil || !bytes.Equal(data, main) || rec.ETag != `"m1"` {
		t.Errorf("Cached main.json: %v, %+v", err, rec)
	}
	if _, _, err := e.f.Cached(context.Background(), true, alpine(t), SecdbCommunity); !errors.Is(err, ErrNoData) {
		t.Errorf("Cached community.json: %v", err)
	}
	e.now = e.now.Add(Every)
	e.net.reset()
	e.net.on(luURL, notMod)
	e.net.on(mainURL, notMod)
	if _, err := e.fetch(alpine(t), alpineFloors()); err != nil {
		t.Fatal(err)
	}
	for _, r := range e.net.requests() {
		want := map[string]string{luURL: `"lu1"`, mainURL: `"m1"`, commURL: ""}[r.URL.String()]
		if got := r.Header.Get("If-None-Match"); got != want {
			t.Errorf("%s: If-None-Match %q, want %q", r.URL, got, want)
		}
	}
}

// failingState is a host on which the nth writes of state.json fail.
type failingState struct {
	*hostfake.System
	fail map[int]bool
	n    int
}

func (s *failingState) WriteFileAtomic(ctx context.Context, name string, data []byte, perm fs.FileMode, uid, gid int) error {
	if name == DefaultDir+"/"+StateName {
		s.n++
		if s.fail[s.n] {
			return errors.New("no space left on device")
		}
	}
	return s.System.WriteFileAtomic(ctx, name, data, perm, uid, gid)
}

// TestRecordBeforeRename: a new file's record is written, as pending,
// before the file: whichever write of state.json fails, the cached file
// matches a record, and Cached gives the old data or the new with its own
// record, never ErrNoData. The next fetch takes the record the file is.
func TestRecordBeforeRename(t *testing.T) {
	lm := testNow.Add(-5 * time.Hour)
	newFeed := debFeed(12)
	for _, c := range []struct {
		name  string
		write int // state.json's writes: the attempt, the pending record, the record
		isNew bool
	}{
		{"the pending record", 2, false},
		{"the record after the rename", 3, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, old, oldData := seedDebian(t, lm)
			e.f.System = &failingState{System: e.host, fail: map[int]bool{c.write: true}}
			e.net.on(debURL, ok(newFeed, hdr(`"d2"`, httpTime(lm.Add(time.Hour)))))
			if _, err := e.fetch(debian(t), debFloors()); err == nil {
				t.Error("Fetch: no error")
			}
			want, wantData := old, oldData
			if c.isNew {
				want = FileState{URL: debURL, Fetched: e.now, Generated: lm.Add(time.Hour), LastModified: httpTime(lm.Add(time.Hour)),
					ETag: `"d2"`, Entries: 12, SHA256: digest(newFeed)}
				wantData = newFeed
			}
			if got, _ := e.file("debsecan-trixie"); got != string(wantData) {
				t.Errorf("the cached file is not the one expected")
			}
			data, rec, err := e.f.Cached(context.Background(), true, debian(t), Debsecan)
			if err != nil || !bytes.Equal(data, wantData) || rec != want {
				t.Errorf("Cached: %v, %+v, want %+v", err, rec, want)
			}

			e.f.System = e.host
			e.now = e.now.Add(Every)
			e.net.reset()
			e.net.on(debURL, notMod)
			st, err := e.fetch(debian(t), debFloors())
			if err != nil {
				t.Fatal(err)
			}
			if h := e.net.requests()[0].Header.Get("If-None-Match"); h != want.ETag {
				t.Errorf("If-None-Match %q, want %q", h, want.ETag)
			}
			if rec := st.Files["debsecan-trixie"]; rec.Failed || rec.Pending != nil || rec.SHA256 != want.SHA256 || rec.Entries != want.Entries {
				t.Errorf("after: %+v", rec)
			}
		})
	}
}

// TestSecdbLastModified: secdb's files are dated by last-update, so a
// changed one served with a Last-Modified before the cached one's is
// refused (Older); one with no Last-Modified, or a later one, is taken.
func TestSecdbLastModified(t *testing.T) {
	gen := testNow.Add(-2 * time.Hour)
	for _, c := range []struct {
		name string
		lm   string
		want Reason
	}{
		{"before the cached", httpTime(gen.Add(-time.Hour)), Older},
		{"none", "", ""},
		{"not a date", "yesterday", ""},
		{"after the cached", httpTime(gen.Add(time.Hour)), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			e.net.on(luURL, ok(epoch(gen), nil))
			e.net.on(mainURL, ok(secdbJSON("v3.23", 3), hdr("", httpTime(gen))))
			e.net.on(commURL, ok(secdbJSON("v3.23", 4), nil))
			seed, err := e.fetch(alpine(t), alpineFloors())
			if err != nil {
				t.Fatal(err)
			}
			oldData, _ := e.file("secdb-v3.23-main.json")
			e.now = e.now.Add(Every)
			newMain := secdbJSON("v3.23", 9)
			e.net.on(luURL, ok(epoch(gen.Add(2*time.Hour)), nil))
			e.net.on(mainURL, ok(newMain, hdr("", c.lm)))
			if _, err := e.fetch(alpine(t), alpineFloors()); err != nil {
				t.Fatal(err)
			}
			if c.want != "" {
				keptOld(t, e, "secdb-v3.23-main.json", seed.Files["secdb-v3.23-main.json"], []byte(oldData), c.want)
				return
			}
			if rec := e.state().Files["secdb-v3.23-main.json"]; rec.Failed || rec.SHA256 != digest(newMain) {
				t.Errorf("record: %+v", rec)
			}
		})
	}
}

// TestEpochFloor: a last-update before 2020 is no time; 2020's first
// second is one.
func TestEpochFloor(t *testing.T) {
	r := run{now: testNow}
	for _, c := range []struct {
		body string
		want Reason
	}{
		{"1577836799\n", NoTime},
		{"1500000000\n", NoTime},
		{"1577836800\n", ""},
	} {
		if _, gen, reason := r.check(SecdbLastUpdate, answer{body: []byte(c.body)}); reason != c.want || (reason == "") == gen.IsZero() {
			t.Errorf("%q: %v, %q", c.body, gen, reason)
		}
	}
	e := newEnv(t)
	e.net.on(luURL, ok([]byte("1500000000\n"), nil))
	st, err := e.fetch(alpine(t), alpineFloors())
	if err != nil {
		t.Fatal(err)
	}
	if lu := st.Files["secdb-v3.23-last-update"]; !lu.Failed || lu.Reason != NoTime || lu.Cached() {
		t.Errorf("last-update of 2017: %+v", lu)
	}
	if got := e.net.urls(); !reflect.DeepEqual(got, []string{luURL}) {
		t.Errorf("asked %v", got)
	}
}

// TestStateStrict: a state.json that is not one valid object is no state;
// within it, a record that is not exactly valid is dropped and the others
// kept, and an attempt missing or past now by more than MaxSkew is none.
func TestStateStrict(t *testing.T) {
	good := FileState{URL: debURL, Fetched: testNow, Generated: testNow, Entries: 3, SHA256: digest([]byte("x"))}
	lu := FileState{URL: luURL, Fetched: testNow, Generated: testNow, Entries: 1, SHA256: digest([]byte("y"))}
	enc := func(s State) string {
		b, _ := json.Marshal(s)
		return string(b)
	}
	with := func(f func(*FileState)) string {
		g := good
		f(&g)
		return enc(State{Attempted: testNow, Files: map[string]FileState{"debsecan-trixie": g, "secdb-v3.23-last-update": lu}})
	}
	if s, err := decodeState([]byte(with(func(*FileState) {})), testNow); err != nil || len(s.Files) != 2 {
		t.Fatalf("good: %v, %+v", err, s)
	}
	for name, data := range map[string]string{
		"empty":         "",
		"unknown field": `{"attempted":"2026-12-13T12:00:00Z","extra":1}`,
		"two values":    `{"attempted":"2026-12-13T12:00:00Z"}{}`,
		"not an object": `[]`,
	} {
		if _, err := decodeState([]byte(data), testNow); err == nil {
			t.Errorf("%s: read as valid", name)
		}
	}
	// Each bad record is dropped alone: the good one beside it is kept.
	for name, data := range map[string]string{
		"name not the URL":   with(func(f *FileState) { f.URL = "https://security-tracker.debian.org/tracker/debsecan/release/1/forky" }),
		"URL off the list":   with(func(f *FileState) { f.URL = "https://example.com/trixie" }),
		"digest":             with(func(f *FileState) { f.SHA256 = "abc" }),
		"digest upper":       with(func(f *FileState) { f.SHA256 = strings.ToUpper(good.SHA256) }),
		"failed, no reason":  with(func(f *FileState) { f.Failed = true }),
		"reason, no fail":    with(func(f *FileState) { f.Reason = Older }),
		"unknown reason":     with(func(f *FileState) { f.Failed, f.Reason = true, "odd" }),
		"no entries":         with(func(f *FileState) { f.Entries = 0 }),
		"no generation":      with(func(f *FileState) { f.Generated = time.Time{} }),
		"fetched far ahead":  with(func(f *FileState) { f.Fetched = testNow.Add(MaxSkew + time.Second) }),
		"generated ahead":    with(func(f *FileState) { f.Generated = testNow.Add(MaxSkew + time.Second) }),
		"validator":          with(func(f *FileState) { f.ETag = "a\x01b" }),
		"no file, entries":   with(func(f *FileState) { f.SHA256 = "" }),
		"unknown field":      strings.Replace(with(func(*FileState) {}), `"url":"`+debURL+`"`, `"url":"`+debURL+`","extra":1`, 1),
		"not an object":      strings.Replace(with(func(*FileState) {}), `"debsecan-trixie":{`, `"debsecan-trixie":[],"x":{`, 1),
		"a pending, nested":  with(func(f *FileState) { f.Pending = &FileState{URL: debURL, Pending: &good} }),
		"a pending, no file": with(func(f *FileState) { p := good; p.SHA256 = ""; f.Pending = &p }),
	} {
		s, err := decodeState([]byte(data), testNow)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if s.Files["secdb-v3.23-last-update"] != lu || !s.Attempted.Equal(testNow) {
			t.Errorf("%s: the good record or the attempt lost: %+v", name, s)
		}
		if strings.HasPrefix(name, "a pending") {
			if got := s.Files["debsecan-trixie"]; got.Pending != nil || got.SHA256 != good.SHA256 {
				t.Errorf("%s: %+v", name, got)
			}
		} else if _, ok := s.Files["debsecan-trixie"]; ok {
			t.Errorf("%s: read as valid", name)
		}
	}
	// A clock stepped back: an attempt and a fetch up to MaxSkew ahead are
	// kept; an attempt further ahead, missing or not a time is none, the
	// records kept.
	ahead := testNow.Add(MaxSkew)
	s, err := decodeState([]byte(enc(State{Attempted: ahead, Files: map[string]FileState{"debsecan-trixie": {URL: debURL, Fetched: ahead, Generated: ahead, Entries: 3, SHA256: good.SHA256}}})), testNow)
	if err != nil || !s.Attempted.Equal(ahead) || len(s.Files) != 1 {
		t.Errorf("up to MaxSkew ahead: %v, %+v", err, s)
	}
	for name, data := range map[string]string{
		"attempt far ahead": enc(State{Attempted: testNow.Add(MaxSkew + time.Second), Files: map[string]FileState{"debsecan-trixie": good}}),
		"no attempt":        enc(State{Files: map[string]FileState{"debsecan-trixie": good}}),
		"attempt not time":  strings.Replace(enc(State{Attempted: testNow, Files: map[string]FileState{"debsecan-trixie": good}}), `"2026-12-13T12:00:00Z"`, `"soon"`, 1),
	} {
		s, err := decodeState([]byte(data), testNow)
		if err != nil || !s.Attempted.IsZero() || s.Files["debsecan-trixie"] != good {
			t.Errorf("%s: %v, %+v", name, err, s)
		}
	}
	e := newEnv(t)
	e.host.AddFile(DefaultDir+"/"+StateName, []byte(`{"attempted":"2026-12-13T12:00:00Z","extra":1}`), 0o600, 0, 0)
	if _, err := e.f.ReadState(context.Background(), true); !errors.Is(err, ErrNoData) {
		t.Errorf("ReadState: %v", err)
	}
}

// TestParseEpoch: last-update as served, and what is refused.
func TestParseEpoch(t *testing.T) {
	if got, ok := parseEpoch(testdata(t, "secdb-last-update")); !ok || !got.Equal(time.Unix(1797212297, 0)) {
		t.Errorf("the file of 2026-12-13: %v, %v", got, ok)
	}
	for _, s := range []string{"", "\n", "0\n", "01797212297\n", "-1\n", "+1797212297", "1797212297\n\n", "1797212297 \n", "17972x2297", "1797212297000\n", "1e9\n"} {
		if _, ok := parseEpoch([]byte(s)); ok {
			t.Errorf("%q: read", s)
		}
	}
}

// TestDecompressed: the counted reader reads up to its cap and fails past
// it, never ending early as though the file were whole.
func TestDecompressed(t *testing.T) {
	for _, c := range []struct {
		n    int
		want error
	}{{9, nil}, {10, nil}, {11, ErrTooLarge}, {4096, ErrTooLarge}} {
		r := newCounted(bytes.NewReader(bytes.Repeat([]byte("a"), c.n)), 10)
		got, err := io.ReadAll(r)
		if !errors.Is(err, c.want) || len(got) > 10 || r.N() != int64(min(c.n, 10)) {
			t.Errorf("%d bytes: read %d, N %d, %v", c.n, len(got), r.N(), err)
		}
		if c.want != nil {
			if _, err := r.Read(make([]byte, 1)); !errors.Is(err, ErrTooLarge) {
				t.Errorf("%d bytes: read again: %v", c.n, err)
			}
		}
	}
	if n, err := debCount(testdata(t, "debsecan-trixie-head.zlib")); err != nil || n != 11 {
		t.Errorf("the feed's head: %d, %v", n, err)
	}
	// Jammy's pkg OVAL, 186338715 bytes decompressed (2026-12-13), parses
	// under the cap; pkg/cve/ubuntu asserts the same of its own constant.
	if MaxDecompressed != 256<<20 || MaxDecompressed <= 186338715 {
		t.Errorf("MaxDecompressed %d", MaxDecompressed)
	}
}

// TestSources: each source's URLs and cache names, and fileOf reading them
// back.
func TestSources(t *testing.T) {
	ub, err := UbuntuSource("resolute")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		src        Source
		file       File
		url, name  string
		limit      int64
		otherFiles File
	}{
		{alpine(t), SecdbLastUpdate, luURL, "secdb-v3.23-last-update", MaxLastUpdate, Debsecan},
		{alpine(t), SecdbMain, mainURL, "secdb-v3.23-main.json", MaxSecdb, OVAL},
		{alpine(t), SecdbCommunity, commURL, "secdb-v3.23-community.json", MaxSecdb, Debsecan},
		{debian(t), Debsecan, debURL, "debsecan-trixie", MaxCompressed, SecdbMain},
		{ub, OVAL, "https://security-metadata.canonical.com/oval/com.ubuntu.resolute.pkg.oval.xml.bz2", "com.ubuntu.resolute.pkg.oval.xml.bz2", MaxCompressed, Debsecan},
	} {
		if c.src.URL(c.file) != c.url || c.src.Name(c.file) != c.name || capOf(c.file) != c.limit {
			t.Errorf("%s: %s, %s", c.name, c.src.URL(c.file), c.src.Name(c.file))
		}
		if _, err := allowed(c.url); err != nil {
			t.Errorf("%s: %v", c.url, err)
		}
		if s, f, err := fileOf(c.name, c.url); err != nil || s != c.src || f != c.file {
			t.Errorf("fileOf %s: %v", c.name, err)
		}
		if c.src.URL(c.otherFiles) != "" || c.src.Name(c.otherFiles) != "" {
			t.Errorf("%s: another source's file named", c.name)
		}
	}
	if MaxSecdb != 1<<20 || MaxCompressed != 8<<20 || Timeout != 60*time.Second || Every != 24*time.Hour {
		t.Error("a cap or a bound moved")
	}
	tr, ok := Transport().(*http.Transport)
	if !ok || tr.TLSClientConfig.MinVersion < 0x0303 || !tr.DisableKeepAlives || tr.Proxy == nil || !tr.DisableCompression {
		t.Errorf("transport: %+v", tr)
	}
	if client(tr).Jar != nil {
		t.Error("a cookie jar")
	}
}
