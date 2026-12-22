package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"reflect"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// The edit of hardn.yml (the maintainer's decision of 2026-10-22, amending
// refactor plan §3.19 for every slice: "edit only the keys that changed,
// keeping the rest of the file and its comments"; next/s2-config-edit,
// _internal/docs/engineering/engine/config-edit.md). Edit compares the configuration the file
// gives, its bytes decoded as the loaders decode them, with the one to
// save, setting by setting, and changes in the file's bytes the values
// that differ alone: every other byte stays as it was. It then reads the
// result back and refuses it unless it gives exactly the configuration to
// save.

var (
	// ErrNotEditable: hardn.yml is written in a form Edit does not change
	// in place (EditError says which, and where).
	ErrNotEditable = errors.New("hardn.yml cannot be edited in place")
	// ErrEditUnsafe: the edited bytes would not read back as the
	// configuration to save, so nothing is written.
	ErrEditUnsafe = errors.New("the edited hardn.yml would not read back as the configuration to save")
	// ErrChanged: the file's bytes are not the ones the configuration was
	// read from or last saved (LoadedFrom): an edit would undo what changed
	// them.
	ErrChanged = errors.New("hardn.yml changed since it was read")
)

// EditError is Edit's refusal: the setting it is about (Key, "" for the
// file), what about the file stops the edit, in a few words naming
// neither (Why, proposed: config-edit.md §5), the settings the save
// changes (Keys, in the configuration's order), and ErrNotEditable or
// ErrEditUnsafe, wrapping the cause if any (Err).
type EditError struct {
	Key, Why string
	Keys     []string
	Err      error
}

func (e *EditError) Error() string {
	at := "hardn.yml"
	if e.Key != "" {
		at = e.Key + " in hardn.yml"
	}
	return fmt.Sprintf("config: %s %s (saving %s): %v", at, e.Why, strings.Join(e.Keys, ", "), e.Err)
}

// Unwrap returns ErrNotEditable or ErrEditUnsafe, with its cause.
func (e *EditError) Unwrap() error { return e.Err }

var bom = []byte("\xef\xbb\xbf")

// Edit returns original, hardn.yml's bytes as read, with the settings
// whose values differ in the configuration to save (to) edited in place,
// and every other byte as it was: key order, blank lines, indentation,
// quoting, the comments of the file's head, above and beside each key,
// inside a list, and after it, but those of a list item it replaces or
// removes. With settings named (their keys
// in hardn.yml, as "nameservers"), only those are compared and written,
// the others staying as the file gives them, so that a value the caller
// changed only in memory (a flag's) is not saved; with none, every
// setting. A setting differs when its value in to is not the one the file
// gives it, its default included, so a default is never written: a
// setting the file does not have is added, at the end of its mapping, only
// when to's value is not its default. A scalar is replaced in its own
// quoting; a list in brackets stays in brackets; a block list keeps the
// items to keeps, each with its lines and comments, and its new items take
// its dash, indent and quoting (a removed or replaced item's comments go
// with it; the comment lines before its first item stay; an item kept in
// its place whose fields alone change is edited as a mapping, its comments
// kept, a removed field's line going with its comment); a list the file
// has as nothing or [] takes the file's list style; a mapping is edited at
// the key that changed. Nothing changed: a copy of original.
//
// Edit refuses, writing nothing, with an EditError: a file not UTF-8, with
// a line break other than LF and CRLF, of more than one document or with a
// document end (...), not a mapping, with an explicit key (?), or merging
// keys (<<) into a mapping it edits (ErrNotEditable); a changed setting
// with an anchor or alias, with a comment inside its brackets, or whose
// value it cannot find the end of or write on one line (ErrNotEditable);
// and bytes that would not decode to exactly the configuration to save,
// every setting compared, with every other key as before, unknown keys and
// logsconfig included (ErrEditUnsafe). Bytes that do not decode are
// ErrInvalidFile; a nil to, ErrNotLoaded; a name that is no setting,
// fs.ErrInvalid. A UTF-8 byte order mark, a leading --- and a directive
// are kept.
func Edit(original []byte, to *Config, settings ...string) ([]byte, error) {
	return edit(original, to, false, settings)
}

// EditKeys is Edit of the settings named, at least one (fs.ErrInvalid for
// none), which also writes a named setting the file gives no value (left
// out, or null), its default too: Edit never writes a default, and the
// question that turns the release check on writes its answer either way
// (_internal/docs/engineering/engine/design-release-ask.md, decision 7).
func EditKeys(original []byte, to *Config, settings ...string) ([]byte, error) {
	if len(settings) == 0 {
		return nil, fmt.Errorf("config: edit: no setting named: %w", fs.ErrInvalid)
	}
	return edit(original, to, true, settings)
}

// edit is Edit; with write, EditKeys.
func edit(original []byte, to *Config, write bool, settings []string) ([]byte, error) {
	if to == nil {
		return nil, fmt.Errorf("config: edit: no configuration: %w", ErrNotLoaded)
	}
	from := DefaultConfig()
	if err := yaml.Unmarshal(original, from); err != nil {
		return nil, fmt.Errorf("config: %w: %w", ErrInvalidFile, err)
	}
	was, err := tree(from)
	if err != nil {
		return nil, err
	}
	want, err := tree(to)
	if err != nil {
		return nil, err
	}
	if len(settings) > 0 {
		if want, err = only(was, want, settings); err != nil {
			return nil, err
		}
	}
	if slices.Contains(settings, rootLoginKey) && from.oldRootSpelling() {
		// sshd's old spelling reads as the new one. It is the file's
		// value all the same: a save of the key writes the new one over
		// it, so that its warning stops.
		was = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: slices.Clone(was.Content)}
		for i := 0; i+1 < len(was.Content); i += 2 {
			if was.Content[i].Value == rootLoginKey {
				was.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: withoutPassword}
			}
		}
	}
	// A configuration that gives permitRootLogin no value takes no line
	// out of the file, but one Take left it out of: the file's value stays.
	for i := 0; i+1 < len(want.Content); i += 2 {
		if v := want.Content[i+1]; want.Content[i].Value == rootLoginKey && null(v) && !to.loaded.rootGone {
			if w := valueOf(was, rootLoginKey); w != nil {
				want.Content[i+1] = w
			}
		}
	}
	if write {
		// A named setting the file gives no value has no value before
		// the edit, so that it differs from any, its default too.
		set := setOf(original)
		was = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: slices.Clone(was.Content)}
		for i := 0; i+1 < len(was.Content); {
			if _, ok := set[was.Content[i].Value]; !ok && slices.Contains(settings, was.Content[i].Value) {
				was.Content = slices.Delete(was.Content, i, i+2)
				continue
			}
			i += 2
		}
	}
	var keys []string
	for i := 0; i+1 < len(want.Content); i += 2 {
		if !same(valueOf(was, want.Content[i].Value), want.Content[i+1]) {
			keys = append(keys, want.Content[i].Value)
		}
	}
	if len(keys) == 0 {
		return slices.Clone(original), nil
	}
	head, src := []byte(nil), original
	if bytes.HasPrefix(src, bom) {
		head, src = bom, src[len(bom):]
	}
	e, err := newEditor(src, keys)
	if err != nil {
		return nil, err
	}
	if err := e.document(was, want); err != nil {
		return nil, err
	}
	body, err := e.apply()
	if err != nil {
		return nil, err
	}
	out := append(slices.Clone(head), body...)
	if err := check(original, out, want, keys); err != nil {
		return nil, err
	}
	return out, nil
}

// tree is c as a YAML mapping, setting by setting, in the configuration's
// order (canonical: permitRootLogin as its string, or null where the
// configuration gives it no value), and with a setting yaml.v3 leaves out when empty
// (omitempty, confirmTimeout) given its empty value, at the end.
func tree(c *Config) (*yaml.Node, error) {
	n, err := c.canonical()
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	out := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: n.Content}
	if !c.hasRootLine() && !c.PermitRootLogin {
		// No permitRootLogin line (decision 3): no value, which differs
		// from a "no" given, so that SetRootLogin's "no" is written.
		for i := 0; i+1 < len(out.Content); i += 2 {
			if out.Content[i].Value == rootLoginKey {
				out.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null"}
			}
		}
	}
	t := reflect.TypeFor[plain]()
	for i := range t.NumField() {
		f := t.Field(i)
		name, opts, _ := strings.Cut(f.Tag.Get("yaml"), ",")
		if !f.IsExported() || name == "" || !strings.Contains(opts, "omitempty") || valueOf(out, name) != nil {
			continue
		}
		var z yaml.Node
		if err := z.Encode(reflect.Zero(f.Type).Interface()); err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		out.Content = append(out.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: name}, &z)
	}
	return out, nil
}

// only is was, the configuration the file gives, with the values of the
// settings named taken from want: the configuration a save of those
// settings alone writes. A name that is no setting is fs.ErrInvalid.
func only(was, want *yaml.Node, settings []string) (*yaml.Node, error) {
	for _, name := range settings {
		if valueOf(want, name) == nil {
			return nil, fmt.Errorf("config: edit: %q is not a setting of hardn.yml: %w", name, fs.ErrInvalid)
		}
	}
	out := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for i := 0; i+1 < len(want.Content); i += 2 {
		k, v := want.Content[i], want.Content[i+1]
		if !slices.Contains(settings, k.Value) {
			v = valueOf(was, k.Value)
		}
		out.Content = append(out.Content, k, v)
	}
	return out, nil
}

// valueOf is the value of key name in mapping m; nil when it has none.
func valueOf(m *yaml.Node, name string) *yaml.Node {
	for i := 0; m != nil && i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == name {
			return m.Content[i+1]
		}
	}
	return nil
}

// null reports whether n is a setting given no value (tree).
func null(n *yaml.Node) bool { return n != nil && n.Kind == yaml.ScalarNode && n.Tag == "!!null" }

// same reports whether a and b, canonical values, encode alike.
func same(a, b *yaml.Node) bool {
	if a == nil || b == nil {
		return a == b
	}
	x, err1 := yaml.Marshal(a)
	y, err2 := yaml.Marshal(b)
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

// check refuses out, the edit of original, unless it is one document that
// decodes to exactly want, every setting compared, and every key of
// original but the settings changed (keys), unknown keys and logsconfig
// included, decodes as before, with no key added but those, and none gone
// but one of them that want gives no value.
func check(original, out []byte, want *yaml.Node, keys []string) error {
	unsafe := func(key string, cause error) error {
		err := ErrEditUnsafe
		if cause != nil {
			err = fmt.Errorf("%w: %w", ErrEditUnsafe, cause)
		}
		return &EditError{Key: key, Why: "cannot be edited safely", Keys: keys, Err: err}
	}
	if n, err := documents(out); err != nil || n > 1 {
		return unsafe("", err)
	}
	got := DefaultConfig()
	if err := yaml.Unmarshal(out, got); err != nil {
		return unsafe("", err)
	}
	have, err := tree(got)
	if err != nil {
		return unsafe("", err)
	}
	for i := 0; i+1 < len(want.Content); i += 2 {
		if name := want.Content[i].Value; !same(valueOf(have, name), want.Content[i+1]) {
			return unsafe(name, nil)
		}
	}
	before, err := keysOf(original)
	if err != nil {
		return unsafe("", err)
	}
	after, err := keysOf(out)
	if err != nil {
		return unsafe("", err)
	}
	for k, v := range after {
		if w, ok := before[k]; !slices.Contains(keys, k) && (!ok || !reflect.DeepEqual(v, w)) {
			return unsafe(k, nil)
		}
	}
	for k := range before {
		if _, ok := after[k]; !ok && !(slices.Contains(keys, k) && null(valueOf(want, k))) {
			return unsafe(k, nil)
		}
	}
	return nil
}

// keysOf is data's top-level mapping as yaml.v3 decodes it into any, by
// key; empty for no mapping.
func keysOf(data []byte) (map[string]any, error) {
	var v any
	if err := yaml.Unmarshal(data, &v); err != nil {
		return nil, err
	}
	out := map[string]any{}
	switch m := v.(type) {
	case nil:
	case map[string]any:
		out = m
	case map[any]any:
		for k, x := range m {
			out[fmt.Sprint(k)] = x
		}
	default:
		return nil, errors.New("not a mapping")
	}
	return out, nil
}

// documents counts the YAML documents in data.
func documents(data []byte) (int, error) {
	d := yaml.NewDecoder(bytes.NewReader(data))
	for n := 0; ; n++ {
		var doc yaml.Node
		if err := d.Decode(&doc); errors.Is(err, io.EOF) {
			return n, nil
		} else if err != nil {
			return n + 1, err
		}
	}
}
