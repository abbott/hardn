package sshd

import (
	"slices"
	"strings"
)

// The four keywords that say who sshd lets in by name or group
// (sshd_config(5)): sshd checks DenyUsers, AllowUsers, DenyGroups and
// AllowGroups, in that order, and every allow list that is set must pass.
var accessKeywords = []string{"allowusers", "denyusers", "allowgroups", "denygroups"}

// Access is where sshd's files set AllowUsers, DenyUsers, AllowGroups and
// DenyGroups, read from the files themselves, not from sshd -T
// (_internal/docs/engineering/engine/design-allowed-users.md, R2): a probe with sshd -T -C misses
// a Match block whose list equals the global one, and no Match Group block
// is probed (match.go).
type Access struct {
	// Own are the entries of the AllowUsers lines of HardnDropIn outside a
	// Match block, in order, each once: hardn's own list, which sshd adds
	// to every other file's.
	Own []string
	// OwnDeny are the entries of HardnDropIn's DenyUsers lines outside a
	// Match block, in order: a line Move old settings carried there.
	OwnDeny []string
	// Elsewhere are the lines of the four keywords hardn's one AllowUsers
	// line does not decide alone, in the order sshd reads them: every line
	// in sshd_config or another drop-in, every line under a Match block
	// whatever its file (there the list replaces the global one), and
	// HardnDropIn's own AllowGroups and DenyGroups lines.
	Elsewhere []Line
}

// ReadAccess reads Access from main (sshd_config) and drops, as ReadOrder
// lists their lines. It reads nothing and runs nothing.
func ReadAccess(main []byte, drops []File) Access {
	var a Access
	for _, l := range ReadOrder(main, drops) {
		if !slices.Contains(accessKeywords, l.Keyword) {
			continue
		}
		own := l.File == HardnDropIn && l.Match == nil
		switch {
		case own && l.Keyword == "allowusers":
			for _, e := range l.Args {
				if !slices.Contains(a.Own, e) {
					a.Own = append(a.Own, e)
				}
			}
		case own && l.Keyword == "denyusers":
			a.OwnDeny = append(a.OwnDeny, l.Args...)
		default:
			a.Elsewhere = append(a.Elsewhere, l)
		}
	}
	return a
}

// AccessWord is an access keyword as sshd_config(5) writes it: AllowUsers
// for "allowusers"; the keyword itself for any other.
func AccessWord(keyword string) string {
	for _, w := range []string{"AllowUsers", "DenyUsers", "AllowGroups", "DenyGroups"} {
		if strings.EqualFold(w, keyword) {
			return w
		}
	}
	return keyword
}

// OtherIncludes are the Include lines of main (sshd_config) and drops
// other than IncludeLine in main: files ReadOrder, and so ReadAccess, does
// not follow, in which a list or a Match block may be set unseen. The
// drop-ins are the ones sshd's IncludeLine reads.
func OtherIncludes(main []byte, drops []File) []Origin {
	var out []Origin
	scan := func(file string, data []byte, stock bool) {
		for i, l := range strings.Split(string(data), "\n") {
			t := strings.TrimSpace(l)
			word := t
			if j := strings.IndexAny(t, " \t="); j >= 0 {
				word = t[:j]
			}
			if strings.EqualFold(word, "include") && !(stock && t == IncludeLine) {
				out = append(out, Origin{File: file, Line: i + 1, Text: t})
			}
		}
	}
	scan(MainConfig, main, true)
	for _, d := range sshdOrder(drops) {
		scan(d.Path, d.Data, false)
	}
	return out
}
