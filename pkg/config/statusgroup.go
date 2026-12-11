package config

import (
	"errors"
	"fmt"
)

// StatusGroupKey is the key's name in hardn.yml.
const StatusGroupKey = "statusGroup"

// ErrStatusGroup: statusGroup names no plain group name.
var ErrStatusGroup = errors.New("hardn.yml's statusGroup is not valid")

// StatusGroupAsked is the group hardn.yml names to read hardn status
// --save's file, "" where it names none: root's group alone. A name that
// is no plain account name (PlainUser) is ErrStatusGroup, never used.
// Whether the host has the group is for the caller to ask.
func (c *Config) StatusGroupAsked() (string, error) {
	if c == nil || c.StatusGroup == "" {
		return "", nil
	}
	if !PlainUser(c.StatusGroup) {
		return "", fmt.Errorf("config: %w: %q is no plain group name", ErrStatusGroup, c.StatusGroup)
	}
	return c.StatusGroup, nil
}
