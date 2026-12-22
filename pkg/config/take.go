package config

import (
	"fmt"
	"io/fs"
	"maps"
	"reflect"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Parse reads data, hardn.yml's bytes, as Read reads the file: the defaults,
// then the file's keys. The configuration it returns was loaded from no file
// (Path is "", so that Save refuses it). Bytes that do not decode are
// ErrInvalidFile.
func Parse(data []byte) (*Config, error) {
	c := DefaultConfig()
	if err := yaml.Unmarshal(data, c); err != nil {
		return nil, fmt.Errorf("config: %w: %w", ErrInvalidFile, err)
	}
	return c, nil
}

// Changed are the settings, by their keys in hardn.yml and in the
// configuration's order, whose values a and b do not share.
func Changed(a, b *Config) ([]string, error) {
	was, err := tree(a)
	if err != nil {
		return nil, err
	}
	now, err := tree(b)
	if err != nil {
		return nil, err
	}
	var keys []string
	for i := 0; i+1 < len(now.Content); i += 2 {
		if k := now.Content[i].Value; !same(valueOf(was, k), now.Content[i+1]) {
			keys = append(keys, k)
		}
	}
	return keys, nil
}

// Take gives c from's values of the settings named, and leaves every other
// setting, and what c was loaded from, as they are. Where from has no
// permitRootLogin line, c has none either, and a save of it takes the file's
// out: no line asks nothing of sshd, and "no" does (RootLoginAsked). A name
// that is no setting is fs.ErrInvalid, and then nothing is taken.
func (c *Config) Take(from *Config, settings ...string) error {
	fields := map[string]int{}
	t := reflect.TypeFor[plain]()
	for i := range t.NumField() {
		if name, _, _ := strings.Cut(t.Field(i).Tag.Get("yaml"), ","); t.Field(i).IsExported() && name != "" {
			fields[name] = i
		}
	}
	for _, name := range settings {
		if _, ok := fields[name]; !ok {
			return fmt.Errorf("config: %q is not a setting of hardn.yml: %w", name, fs.ErrInvalid)
		}
	}
	dst, val := reflect.ValueOf((*plain)(c)).Elem(), reflect.ValueOf((*plain)(from)).Elem()
	for _, name := range settings {
		dst.Field(fields[name]).Set(val.Field(fields[name]))
	}
	if slices.Contains(settings, rootLoginKey) { // its string is beside the field (RootLogin)
		c.loaded.rootLogin, c.loaded.rootLine = from.loaded.rootLogin, from.hasRootLine()
		if c.loaded.rootGone = !c.loaded.rootLine; c.loaded.rootGone {
			c.loaded.set = maps.Clone(c.loaded.set) // a copy of the configuration shares it
			delete(c.loaded.set, rootLoginKey)
			c.loaded.rootOld = c.DisableRootSSH
		}
	}
	return nil
}
