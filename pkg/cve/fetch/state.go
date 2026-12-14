package fetch

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// StateName is the fetch's record in the cache directory, and MaxState the
// largest one read.
const (
	StateName = "state.json"
	MaxState  = 64 << 10
)

// MaxSkew is how far past now a generation time may be: a host's clock a
// little behind the vendor's. A later one is refused (NoTime), so that a
// bad date can never make every later file read as older. state.json's
// attempt and fetch times are taken up to MaxSkew past now too: a clock
// stepped back keeps the records.
const MaxSkew = 24 * time.Hour

// minEpoch is the earliest last-update taken: one before it is NoTime.
var minEpoch = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

// Reason is why a file's last fetch failed. "" is none.
type Reason string

// The reasons. A failed file keeps the cached one, if any, and its record.
const (
	NoAnswer   Reason = "no-answer"  // no connection, no answer within Timeout, or an answer cut short
	Redirected Reason = "redirected" // a redirect off the request's host, or to a URL not allowed (ErrNotAllowed)
	NotServed  Reason = "not-served" // 404 or 410: the vendor no longer serves the release's file
	BadStatus  Reason = "status"     // any other status, or a 304 to a request with no validator
	TooLarge   Reason = "too-large"  // larger than the file's cap
	Unreadable Reason = "unreadable" // the source's parser refused it (Floor.Count), or last-update is not an epoch
	TooFew     Reason = "too-few"    // fewer entries than the source's minimum (Floor.Min)
	Shrunk     Reason = "shrunk"     // under half the cached file's entries
	Older      Reason = "older"      // generated before the cached file, or a secdb file last modified before it
	NoTime     Reason = "no-time"    // no generation time, one past now by more than MaxSkew, or a last-update before 2020
	NotSaved   Reason = "not-saved"  // the file could not be written to the cache
)

var reasons = map[Reason]bool{NoAnswer: true, Redirected: true, NotServed: true, BadStatus: true, TooLarge: true,
	Unreadable: true, TooFew: true, Shrunk: true, Older: true, NoTime: true, NotSaved: true}

// State is state.json: the last attempt, and each cached file's record.
type State struct {
	// Attempted is when the last fetch began, written before its first
	// request (Every counts from it). Read back, it is zero, and a fetch
	// due, where it is missing, not a time, or past now by more than
	// MaxSkew.
	Attempted time.Time `json:"attempted"`
	// Files are the records of the source's files, by cache name
	// (Source.Name).
	Files map[string]FileState `json:"files,omitempty"`
}

// FileState is one file's record. Where SHA256 is set, a cached file is
// there, and URL, Fetched, Generated, the validators and Entries are that
// file's, whatever a later failed fetch got.
type FileState struct {
	URL string `json:"url"`
	// Fetched is when the vendor last served this file, or answered 304 to
	// it: hardn's time, never its age.
	Fetched time.Time `json:"fetched,omitzero"`
	// Generated is the data's own generation time, its age: secdb's
	// last-update epoch, else the file's Last-Modified. A 304 keeps it
	// (but on secdb, where a newer last-update dates it).
	Generated time.Time `json:"generated,omitzero"`
	// LastModified and ETag are the validators the vendor sent with it,
	// sent back on the next request; "" where it sent none.
	LastModified string `json:"lastModified,omitempty"`
	ETag         string `json:"etag,omitempty"`
	// Entries is the file's entry count (Floor.Count; 1 for last-update).
	Entries int `json:"entries,omitempty"`
	// SHA256 is the cached file's digest, hex: Cached refuses a file that
	// does not match it.
	SHA256 string `json:"sha256,omitempty"`
	// Failed: the last fetch of this file failed, for Reason.
	Failed bool   `json:"failed,omitempty"`
	Reason Reason `json:"reason,omitempty"`
	// Pending is the record of a new file about to be renamed over this
	// one's, written before the rename: until the record after it is
	// written, the cached file is either. Cached reports the record the
	// file matches; ReadState reports this one as written.
	Pending *FileState `json:"pending,omitempty"`
}

// Cached reports whether the record has a cached file.
func (s FileState) Cached() bool { return s.SHA256 != "" }

// decodeState reads data strictly, one record at a time: one JSON object,
// no unknown field and nothing after it, or nothing is trusted (an error).
// An attempt missing, not a time, or past now by more than MaxSkew is read
// as none, so that a fetch is due. A file kept is one a Source makes,
// under its own name, with a record that holds together; another is
// dropped, the rest kept. A pending record that does not hold together is
// dropped from its file's.
func decodeState(data []byte, now time.Time) (State, error) {
	var raw struct {
		Attempted json.RawMessage            `json:"attempted"`
		Files     map[string]json.RawMessage `json:"files"`
	}
	if err := decodeStrict(data, &raw); err != nil {
		return State{}, fmt.Errorf("not valid: %w", err)
	}
	var s State
	var at time.Time
	if raw.Attempted != nil && json.Unmarshal(raw.Attempted, &at) == nil && !at.After(now.Add(MaxSkew)) {
		s.Attempted = at
	}
	for name, r := range raw.Files {
		var f FileState
		if decodeStrict(r, &f) != nil || f.check(name, now) != nil {
			continue
		}
		if f.Pending != nil && f.Pending.checkPending(name, f.URL, now) != nil {
			f.Pending = nil
		}
		if s.Files == nil {
			s.Files = map[string]FileState{}
		}
		s.Files[name] = f
	}
	return s, nil
}

// decodeStrict decodes data into v: one JSON value, no unknown field and
// nothing after it.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("more than one value")
	}
	return nil
}

// checkPending checks a pending record: a file's, at its record's URL,
// not failed and with no pending of its own.
func (f FileState) checkPending(name, url string, now time.Time) error {
	if f.URL != url || !f.Cached() || f.Failed || f.Pending != nil {
		return errors.New("its pending record")
	}
	return f.check(name, now)
}

func (f FileState) check(name string, now time.Time) error {
	if _, _, err := fileOf(name, f.URL); err != nil {
		return err
	}
	switch {
	case f.Fetched.After(now.Add(MaxSkew)):
		return errors.New("fetched in the future")
	case f.Generated.After(now.Add(MaxSkew)):
		return errors.New("generated in the future")
	case f.Entries < 0:
		return errors.New("entries below zero")
	case f.LastModified != "" && !validHeader(f.LastModified), f.ETag != "" && !validHeader(f.ETag):
		return errors.New("a validator")
	case f.Failed != (f.Reason != ""), f.Reason != "" && !reasons[f.Reason]:
		return errors.New("its reason")
	}
	if f.SHA256 == "" {
		if f.Entries != 0 || f.LastModified != "" || f.ETag != "" {
			return errors.New("a record with no file")
		}
		return nil
	}
	if b, err := hex.DecodeString(f.SHA256); err != nil || len(b) != 32 || hex.EncodeToString(b) != f.SHA256 {
		return errors.New("its digest")
	}
	if f.Fetched.IsZero() || f.Generated.IsZero() || f.Entries < 1 {
		return errors.New("a file with no time or no entries")
	}
	return nil
}
