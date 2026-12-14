// Package deb reads what the CVE check needs from a Debian or Ubuntu host:
// dpkg's status database (the installed packages, with their source
// packages and holds), the output of "apt-cache policy" and "apt-cache
// show", and a comparator of Debian versions (deb-version(7)), written in
// Go so that no dpkg process runs per pair
// (_internal/docs/engineering/engine/design-cve.md §4, unit U5).
//
// Every reader is strict: a form it does not know is an error, never a
// guess, so that a parse failure cannot read as a host with nothing to
// fix. Only ReadStatus touches the host, through host.System; the other
// readers are pure functions over output a caller has already read.
package deb

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"
)

// validName is a package name as dpkg allows it: two or more of lower-case
// letters, digits, "+", "-" and ".", starting with a letter or digit.
var validName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)

// field is one "Name: value" of a paragraph. value is the first line's,
// without its surrounding blanks; multi is set where continuation lines
// follow it.
type field struct {
	name, value string
	multi       bool
}

// paragraph is a deb822 paragraph and the line, from 1, it starts at.
type paragraph struct {
	line   int
	fields []field
}

// get returns the value of the field name, matched without regard to case
// as dpkg does. A field with continuation lines is an error: the fields
// read here are one line each.
func (p paragraph) get(name string) (string, bool, error) {
	for _, f := range p.fields {
		if strings.EqualFold(f.name, name) {
			if f.multi {
				return "", false, fmt.Errorf("%s spans lines", name)
			}
			return f.value, true, nil
		}
	}
	return "", false, nil
}

// validFieldName is a deb822 field name: printable ASCII but ":", not
// starting with "#" or "-".
func validFieldName(s string) bool {
	if s == "" || s[0] == '#' || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 33 || s[i] > 126 || s[i] == ':' {
			return false
		}
	}
	return true
}

// paragraphs splits data into deb822 paragraphs, as dpkg writes its status
// file and apt-cache prints show: "Name: value" lines, a line starting
// with a space or a tab continuing the field before it, one or more empty
// lines between paragraphs. data must end with a newline (a file cut
// inside a line does not), and holds no line of another form: no comment,
// no line of blanks alone, no carriage return, no field twice in a
// paragraph. Each is an error naming the line.
func paragraphs(data []byte) ([]paragraph, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if data[len(data)-1] != '\n' {
		return nil, fmt.Errorf("the last line has no newline: cut short")
	}
	if i := bytes.IndexByte(data, '\r'); i >= 0 {
		return nil, fmt.Errorf("line %d: a carriage return", bytes.Count(data[:i], []byte("\n"))+1)
	}
	var out []paragraph
	var cur *paragraph
	lines := strings.Split(string(data[:len(data)-1]), "\n")
	for i, l := range lines {
		n := i + 1
		switch {
		case l == "":
			cur = nil
		case strings.Trim(l, " \t") == "":
			return nil, fmt.Errorf("line %d: blanks alone", n)
		case l[0] == ' ' || l[0] == '\t':
			if cur == nil {
				return nil, fmt.Errorf("line %d: a continuation with no field before it", n)
			}
			cur.fields[len(cur.fields)-1].multi = true
		default:
			name, value, ok := strings.Cut(l, ":")
			if !ok || !validFieldName(name) {
				return nil, fmt.Errorf("line %d: not a field", n)
			}
			if cur == nil {
				out = append(out, paragraph{line: n})
				cur = &out[len(out)-1]
			}
			for _, f := range cur.fields {
				if strings.EqualFold(f.name, name) {
					return nil, fmt.Errorf("line %d: %s twice in the paragraph at line %d", n, name, cur.line)
				}
			}
			cur.fields = append(cur.fields, field{name: name, value: strings.Trim(value, " \t")})
		}
	}
	return out, nil
}

// parseSource reads a Source field's value: "name", whose version is the
// binary's own, or "name (version)". Any other form is an error.
func parseSource(v, version string) (name, sourceVersion string, err error) {
	name, rest, paren := strings.Cut(v, " (")
	if !validName.MatchString(name) {
		return "", "", fmt.Errorf("Source %q: not a package name", v)
	}
	if !paren {
		return name, version, nil
	}
	sv, ok := strings.CutSuffix(rest, ")")
	if !ok || sv == "" || strings.ContainsAny(sv, " \t()") {
		return "", "", fmt.Errorf("Source %q: not \"name (version)\"", v)
	}
	return name, sv, nil
}

// MissingError is the error of ParsePolicyFor and ParseShowFor where a
// package asked for is not in the output: apt left out a package it does
// not know, or the output was cut. The package is Unknown to the CVE
// check, never "not affected".
type MissingError struct {
	// Command is "apt-cache policy" or "apt-cache show".
	Command string
	// Package is the package as asked.
	Package string
}

func (e *MissingError) Error() string {
	return fmt.Sprintf("deb: %s: %s: not in the output", e.Command, e.Package)
}
