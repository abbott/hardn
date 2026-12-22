package config

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/abbott/hardn/pkg/host"
)

// RootLogin is the value of the permitRootLogin key: what Run All sets
// sshd's PermitRootLogin to, by sshd's own values
// (_internal/docs/engineering/engine/design-root-login-key.md, adopted 2026-11-29; refactor plan
// §3.17, approved 2026-10-17). A bool cannot say prohibit-password or
// forced-commands-only, so the string came in beside it; the bool stays a
// form of its own, not deprecated (the maintainer, 2026-11-07: hardn
// writes it). "yes" leaves root login as it is.
type RootLogin string

const (
	RootLoginNo                 RootLogin = "no"
	RootLoginProhibitPassword   RootLogin = "prohibit-password"    // keys only
	RootLoginForcedCommandsOnly RootLogin = "forced-commands-only" // a key with a forced command only
	RootLoginYes                RootLogin = "yes"
)

// rootLoginKey is the key in hardn.yml.
const rootLoginKey = "permitRootLogin"

// RootLoginKey is the key's name in hardn.yml.
const RootLoginKey = rootLoginKey

// withoutPassword is sshd's old spelling of prohibit-password, read as it
// with a Deprecation (decision 8 (a)).
const withoutPassword = "without-password"

// RootLogins are the key's four values, strictest first, "yes" last.
func RootLogins() []RootLogin {
	return []RootLogin{RootLoginNo, RootLoginProhibitPassword, RootLoginForcedCommandsOnly, RootLoginYes}
}

// Valid reports whether r is one of the four values.
func (r RootLogin) Valid() bool { return slices.Contains(RootLogins(), r) }

// Deprecation is a value read in a form that is going away. It still works;
// the caller shows it as a warning (brief §4: add the new form, and
// deprecate the old one with a warning).
type Deprecation struct {
	Key   string // permitRootLogin, disableRootSSH, disableRoot, enableUnattendedUpgrades, username, sshKeys, adminNoPassword
	Line  int    // the value's line in the file, 1-based
	Found string // the value as written, such as false
	Use   string // what to write instead, which means the same, such as "no"; for a key renamed or replaced, the new key's name
	// Renamed: Key is an old name of the key Use (renamed), read as Use. Shadowed: the file sets Use too, which
	// wins, so Key's value is not read.
	Renamed, Shadowed bool
	// Replaced: Key is deprecated for the key Use, which takes other
	// values: Key's value is read as Use's Value (disableRootSSH: true as
	// permitRootLogin: "no").
	Replaced bool
	Value    string
	// List: Key is deprecated for the list Use, which holds entries
	// (username, sshKeys and adminNoPassword for users): Key's value is read
	// as one entry, or with Shadowed not read.
	List bool
}

// String is the warning to show for d.
func (d Deprecation) String() string {
	switch {
	case d.List && !d.Shadowed:
		return fmt.Sprintf("%s (line %d) is deprecated; write %s, a list", d.Key, d.Line, d.Use)
	case (d.Replaced || d.List) && d.Shadowed:
		return fmt.Sprintf("%s (line %d) is deprecated; %s, which this file sets too, is used", d.Key, d.Line, d.Use)
	case d.Replaced:
		return fmt.Sprintf("%s (line %d) is deprecated; write %s: %q, which means the same", d.Key, d.Line, d.Use, d.Value)
	case d.Renamed && d.Shadowed:
		return fmt.Sprintf("%s (line %d) is now %s, which this file sets too; %s is used", d.Key, d.Line, d.Use, d.Use)
	case d.Renamed:
		return fmt.Sprintf("%s (line %d) is now %s", d.Key, d.Line, d.Use)
	}
	return fmt.Sprintf("%s: %s (line %d) is deprecated; write %q, which means the same", d.Key, d.Found, d.Line, d.Use)
}

// renamed is hardn.yml's keys read by an old name too: each old name is
// read as its new one, with a Deprecation, where the file does not set the
// new name itself. disableRoot is v0.3.2's name for disableRootSSH
// (refactor plan §3.11, approved 2026-11-04); until then it was ignored
// without a word (V24). Its Deprecation is said only where the file sets
// disableRootSSH too: alone it is readDisableRoot's, which names
// permitRootLogin, as disableRootSSH is deprecated itself.
// enableUnattendedUpgrades was too wide for the key
// column. merge: the names are read through a merge key ("<<") too, as the
// decoder read the old name when it was a field; disableRoot never was.
var renamed = []struct {
	old, new string
	field    func(*Config) *bool
	merge    bool
}{
	{disableRootKey, disableRootSSHKey, func(c *Config) *bool { return &c.DisableRootSSH }, false},
	{"enableUnattendedUpgrades", autoUpdatesKey, func(c *Config) *bool { return &c.EnableAutoUpdates }, true},
}

const (
	disableRootKey    = "disableRoot"
	disableRootSSHKey = "disableRootSSH"
	autoUpdatesKey    = "enableAutoUpdates"
)

// readRenamed reads m's old names (renamed), hardn.yml's top-level mapping,
// as their new ones, the last value of either winning as the decoder's
// did; a value that is not a bool is the error a bool field gives.
func (c *Config) readRenamed(m *yaml.Node) []string {
	var errs []string
	for _, r := range renamed {
		old := lookup(m, r.old, r.merge, map[*yaml.Node]bool{})
		shadowed := lookup(m, r.new, r.merge, map[*yaml.Node]bool{}) != nil
		if old == nil {
			continue
		}
		v := old
		for v.Kind == yaml.AliasNode && v.Alias != nil {
			v = v.Alias
		}
		if !shadowed && !(v.Kind == yaml.ScalarNode && v.ShortTag() == "!!null") {
			var b bool
			if err := v.Decode(&b); err != nil {
				var te *yaml.TypeError
				if errors.As(err, &te) {
					errs = append(errs, te.Errors...)
				} else {
					errs = append(errs, err.Error())
				}
				continue
			}
			*r.field(c) = b
		}
		if r.old == disableRootKey && !shadowed {
			continue // readDisableRoot's: disableRootSSH is deprecated too
		}
		c.loaded.deprecations = append(c.loaded.deprecations, Deprecation{Key: r.old, Line: old.Line, Found: old.Value,
			Use: r.new, Renamed: true, Shadowed: shadowed})
	}
	return errs
}

// readDisableRoot is disableRootSSH, deprecated
// (_internal/docs/engineering/engine/design-root-login-key.md, decision 2 (a)), once the fields,
// disableRoot (readRenamed) and permitRootLogin (readRootLogin) are read
// from m, hardn.yml's top-level mapping. True, it is read as
// permitRootLogin: "no" where the file has no permitRootLogin line, with a
// Deprecation to rename it; where the file has the line, that key is used
// and the Deprecation says so. False says nothing. The Deprecation names
// the key the file wrote: disableRootSSH, or v0.3.2's disableRoot where
// that alone set it.
func (c *Config) readDisableRoot(m *yaml.Node) {
	if !c.DisableRootSSH {
		return
	}
	key, at := disableRootSSHKey, lookup(m, disableRootSSHKey, true, map[*yaml.Node]bool{})
	if at == nil {
		key, at = disableRootKey, lookup(m, disableRootKey, false, map[*yaml.Node]bool{})
	}
	if at == nil {
		return // not the file's
	}
	c.loaded.deprecations = append(c.loaded.deprecations, Deprecation{Key: key, Line: at.Line, Found: at.Value,
		Use: rootLoginKey, Value: string(RootLoginNo), Replaced: true, Shadowed: c.loaded.rootLine})
	c.loaded.rootOld = !c.loaded.rootLine
}

// lookup is key's value node in m, a mapping: the last of a repeated key;
// with merge, as readSet reads a merge key: m's own key wins, a null too,
// then the first mapping merged that has it. nil for none. in holds the
// mappings being read, so that one that merges itself ends.
func lookup(m *yaml.Node, key string, merge bool, in map[*yaml.Node]bool) *yaml.Node {
	if m.Kind == yaml.AliasNode && m.Alias != nil {
		m = m.Alias
	}
	if m.Kind != yaml.MappingNode || in[m] {
		return nil
	}
	in[m] = true
	defer delete(in, m)
	var v, merged *yaml.Node
	for i := 0; i+1 < len(m.Content); i += 2 {
		switch k := m.Content[i]; {
		case k.Kind != yaml.ScalarNode:
		case k.Value == key:
			v = m.Content[i+1]
		case merge && isMerge(k):
			merged = m.Content[i+1]
		}
	}
	switch {
	case v != nil || merged == nil:
		return v
	case merged.Kind == yaml.SequenceNode:
		for _, n := range merged.Content {
			if v := lookup(n, key, merge, in); v != nil {
				return v
			}
		}
		return nil
	}
	return lookup(merged, key, merge, in)
}

// loaded is what the YAML said beyond Config's fields, and where it was.
type loaded struct {
	rootLogin RootLogin // permitRootLogin's string value; "" for the bool or no value
	// rootLine: permitRootLogin was given a value, by the file's line or
	// SetRootLogin. rootOld: the file has no such line, and its
	// disableRootSSH: true is read as "no" (readDisableRoot).
	rootLine, rootOld bool
	// rootGone: Take took permitRootLogin's line away, so an edit removes it.
	rootGone     bool
	deprecations []Deprecation
	retired      []string // the keys of retired the file sets (readRetired)
	// set is the file's top-level keys that have a value, by key, each with
	// its value as a word where it is one (readSet); nil for no file.
	set    map[string]string
	path   string // the absolute path LoadConfig read or created; "" for none
	sum    string // the SHA-256 of the bytes read there or last saved (LoadedFrom); "" for none
	dryRun bool   // dryRun as the file gave it, its default false included: what SaveConfig writes (dryrun.go)
	// What set the session's mode, and the value it set (ResolveDryRun).
	source   DryRunSource
	resolved bool
}

// ErrNotLoaded: the Config was not loaded from a file whose absolute path
// is known, so Save has nowhere to write (§3.19: the loaded path).
var ErrNotLoaded = errors.New("the configuration was not loaded from a file")

// setPath records name, made absolute, as where c was loaded from; a name
// that cannot be made absolute records none, so Save refuses.
func (c *Config) setPath(name string) {
	c.loaded.path = ""
	if p, err := filepath.Abs(name); err == nil {
		c.loaded.path = p
	}
}

// Path is the absolute path the configuration was loaded from (LoadConfig:
// the file it read, or the default file it created), "" for none. Save
// writes there.
func (c *Config) Path() string { return c.loaded.path }

// plain has Config's fields and none of its methods: the default decoding
// and encoding.
type plain Config

// UnmarshalYAML reads hardn.yml as yaml.v3 decodes Config's fields, except
// permitRootLogin. That key takes "no", "prohibit-password",
// "forced-commands-only" or "yes", and
// the bool (true or false, or one of YAML 1.1's spellings of it that a bool
// field accepts, such as on, off, Yes), which reads as "yes" or "no" with
// no warning: SaveConfig writes it so (MarshalYAML), and a Deprecation for
// it warned of hardn's own file (the maintainer, 2026-11-07).
// "without-password", sshd's old spelling, reads as "prohibit-password"
// with a Deprecation. Any other
// value is the error the bool field gave. PermitRootLogin is true exactly for "yes". Run All
// applies the value where the file has the line (RootLoginAsked).
func (c *Config) UnmarshalYAML(n *yaml.Node) error {
	c.loaded = loaded{}
	var errs []string
	node, values := n, []*yaml.Node(nil)
	if n.Kind == yaml.MappingNode {
		node = &yaml.Node{}
		*node = *n
		node.Content = nil
		c.readRetired(n)
		c.loaded.set = readSet(n)
		for i := 0; i+1 < len(n.Content); i += 2 {
			if k := n.Content[i]; k.Kind == yaml.ScalarNode && k.Value == rootLoginKey {
				if len(values) > 0 { // as the decoder reports a repeated field
					errs = append(errs, fmt.Sprintf("line %d: field %s already set in type config.Config", k.Line, rootLoginKey))
				}
				values = append(values, n.Content[i+1])
				continue
			}
			node.Content = append(node.Content, n.Content[i], n.Content[i+1])
		}
	}
	if err := node.Decode((*plain)(c)); err != nil {
		var te *yaml.TypeError
		if !errors.As(err, &te) {
			return err
		}
		for _, e := range te.Errors { // the decoder names the type it decodes into
			errs = append(errs, strings.ReplaceAll(e, "config.plain", "config.Config"))
		}
	}
	c.loaded.dryRun = c.DryRun
	if n.Kind == yaml.MappingNode {
		errs = append(errs, c.readRenamed(n)...)
	}
	if len(values) > 0 {
		var te *yaml.TypeError
		if err := c.readRootLogin(values[0]); errors.As(err, &te) {
			errs = append(errs, te.Errors...)
		} else if err != nil {
			return err
		}
	}
	if n.Kind == yaml.MappingNode && len(errs) == 0 {
		c.readDisableRoot(n)
		c.readOldUser(n)
	}
	if len(errs) > 0 {
		return &yaml.TypeError{Errors: errs}
	}
	return nil
}

// readRootLogin reads permitRootLogin's value node.
func (c *Config) readRootLogin(v *yaml.Node) error {
	for v.Kind == yaml.AliasNode && v.Alias != nil {
		v = v.Alias
	}
	switch {
	case v.Kind == yaml.ScalarNode && v.ShortTag() == "!!null":
		return nil // a bool field kept its value for a null
	case v.Kind == yaml.ScalarNode && v.ShortTag() == "!!str" && v.Value == withoutPassword:
		c.loaded.deprecations = append(c.loaded.deprecations, Deprecation{Key: rootLoginKey, Line: v.Line, Found: v.Value,
			Use: string(RootLoginProhibitPassword)})
		c.loaded.rootLogin, c.loaded.rootLine, c.PermitRootLogin = RootLoginProhibitPassword, true, false
		return nil
	case v.Kind == yaml.ScalarNode && v.ShortTag() == "!!str" && RootLogin(v.Value).Valid():
		c.loaded.rootLogin, c.loaded.rootLine = RootLogin(v.Value), true
		c.PermitRootLogin = c.loaded.rootLogin == RootLoginYes
		return nil
	}
	var b bool
	if err := v.Decode(&b); err != nil {
		return err
	}
	c.PermitRootLogin, c.loaded.rootLine = b, true
	return nil
}

// oldRootSpelling reports whether the file c was read from says
// permitRootLogin: without-password.
func (c *Config) oldRootSpelling() bool {
	return slices.ContainsFunc(c.loaded.deprecations, func(d Deprecation) bool { return d.Key == rootLoginKey && d.Found == withoutPassword })
}

// hasRootLine reports whether permitRootLogin was given a value: by the
// file c was read from or last saved to, the one hardn created too, or by
// SetRootLogin.
func (c *Config) hasRootLine() bool {
	_, ok := c.loaded.set[rootLoginKey]
	return ok || c.loaded.rootLine
}

// RootLoginAsked is what hardn.yml asks sshd's PermitRootLogin to be, as
// Run All reads it (_internal/docs/engineering/engine/design-root-login-key.md, decisions 2 and
// 3): permitRootLogin's value where the file has the line, or SetRootLogin
// gave one; "no" where it has none and disableRootSSH is true (deprecated).
// ok is false where neither asks: no line, nothing asked. "yes" asks that
// root login be left as it is.
func (c *Config) RootLoginAsked() (r RootLogin, ok bool) {
	if c == nil || (!c.hasRootLine() && !c.loaded.rootOld) {
		return "", false
	}
	return c.RootLogin(), true
}

// RootLogin is permitRootLogin's value: the string it was given, or "yes"
// or "no" from PermitRootLogin when it was given the bool, nothing, or
// PermitRootLogin has changed since.
func (c *Config) RootLogin() RootLogin {
	if r := c.loaded.rootLogin; r != "" && (r == RootLoginYes) == c.PermitRootLogin {
		return r
	}
	if c.PermitRootLogin {
		return RootLoginYes
	}
	return RootLoginNo
}

// SetRootLogin sets permitRootLogin, and PermitRootLogin to match.
func (c *Config) SetRootLogin(r RootLogin) error {
	if !r.Valid() {
		return fmt.Errorf("config: %s %q: not no, prohibit-password, forced-commands-only or yes", rootLoginKey, r)
	}
	c.loaded.rootLogin, c.loaded.rootLine, c.loaded.rootGone, c.PermitRootLogin = r, true, false, r == RootLoginYes
	return nil
}

// Deprecations lists the deprecated forms the configuration was read in,
// for the caller to show as warnings.
func (c *Config) Deprecations() []Deprecation { return slices.Clone(c.loaded.deprecations) }

// MarshalYAML encodes c as yaml.v3 encodes its fields, so the legacy
// SaveConfig writes what it wrote before, permitRootLogin as a bool, with
// one exception: a prohibit-password or forced-commands-only value, which
// the bool cannot carry, is
// written as that string rather than lost as false. The canonical string
// is written by Save only, when it changes the value (§3.19; Edit).
func (c Config) MarshalYAML() (any, error) {
	if r := c.RootLogin(); r == RootLoginNo || r == RootLoginYes {
		return (*plain)(&c), nil
	}
	return c.canonical()
}

// canonical is c as a YAML mapping with permitRootLogin as its string.
func (c *Config) canonical() (*yaml.Node, error) {
	var n yaml.Node
	if err := n.Encode((*plain)(c)); err != nil {
		return nil, err
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == rootLoginKey {
			v := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: string(c.RootLogin())}
			if r := c.RootLogin(); r == RootLoginNo || r == RootLoginYes {
				v.Style = yaml.DoubleQuotedStyle // YAML 1.1 reads a bare yes or no as a bool
			}
			n.Content[i+1] = v
		}
	}
	return &n, nil
}

// Save writes c to the file it was loaded from, c.Path() (refactor plan
// §3.19: one save function, to the loaded path, atomically; amended by the
// maintainer on 2026-10-22: "edit only the keys that changed, keeping the
// rest of the file and its comments"), and refuses a Config that was not
// loaded from one (ErrNotLoaded): the path is the loader's, so no caller
// can save elsewhere. It reads the file, not through a symlink
// (host.ErrSymlink), and refuses bytes that are not the ones c was read
// from or last saved (ErrChanged: the edit would undo what changed them).
// What it writes is Edit's: the settings c changes, edited in place, the
// rest of the file as it was; with settings named, those alone (Edit).
// Edit refuses what would not read back as the configuration to save
// (ErrNotEditable, ErrEditUnsafe), and with nothing changed nothing is
// written. host.WriteFileAtomicKeep keeps the file's mode and owner. Once
// written, c records the bytes written as its own (LoadedFrom).
func Save(ctx context.Context, sys host.System, c *Config, settings ...string) error {
	return save(ctx, sys, c, Edit, settings)
}

// SaveKeys is Save with EditKeys' edit: the settings named are written
// where the file gives them no value, their defaults too.
func SaveKeys(ctx context.Context, sys host.System, c *Config, settings ...string) error {
	return save(ctx, sys, c, EditKeys, settings)
}

func save(ctx context.Context, sys host.System, c *Config, edit func([]byte, *Config, ...string) ([]byte, error), settings []string) error {
	path := c.loaded.path
	if path == "" {
		return fmt.Errorf("config: %w", ErrNotLoaded)
	}
	data, _, err := sys.ReadFileNoFollow(ctx, path)
	if err != nil {
		return fmt.Errorf("config: saving %s: %w", path, err)
	}
	if !c.LoadedFrom(data) {
		return fmt.Errorf("config: saving %s: %w", path, ErrChanged)
	}
	out, err := edit(data, c, settings...)
	if err != nil {
		return fmt.Errorf("config: saving %s: %w", path, err)
	}
	if bytes.Equal(out, data) {
		return nil
	}
	if err := host.WriteFileAtomicKeep(ctx, sys, path, out, 0o644, -1, -1); err != nil {
		return fmt.Errorf("config: saving %s: %w", path, err)
	}
	c.loaded.sum = sum(out)
	c.loaded.set = setOf(out)
	return nil
}
