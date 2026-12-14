package deb

import (
	"fmt"
	"strings"
)

// Show is one paragraph of "apt-cache show <pkg>[=<version>]...": the
// fields the CVE check reads, the candidate's source version among them,
// so that a source version is compared with a source version, a binNMU's
// "+bN" included (_internal/docs/engineering/engine/design-cve.md §4).
type Show struct {
	Package, Version string
	// Arch is the Architecture field, "" where the paragraph has none.
	Arch string
	// Source and SourceVersion as in Package: from "Source: name
	// (version)", "Source: name" with Version, or Package and Version
	// where there is no Source field.
	Source, SourceVersion string
}

// ParseShow parses the output of "apt-cache show", standard output alone,
// in the deb822 form ParseStatus reads: every paragraph needs a valid
// Package and a Version; a Source field is "name" or "name (version)";
// the other fields are skipped, continuation lines included. Any other
// form is an error naming the line. A package asked and not in the output
// is not noticed here: ParseShowFor does.
func ParseShow(out []byte) ([]Show, error) {
	ps, err := paragraphs(out)
	if err != nil {
		return nil, fmt.Errorf("deb: apt-cache show: %w", err)
	}
	var shows []Show
	for _, p := range ps {
		s, err := showParagraph(p)
		if err != nil {
			return nil, fmt.Errorf("deb: apt-cache show: the paragraph at line %d: %w", p.line, err)
		}
		shows = append(shows, s)
	}
	return shows, nil
}

// ParseShowFor is ParseShow for output asked of want, each as given to
// apt-cache show: "name", "name:arch" or either with "=version". Each
// needs at least one paragraph whose Package is the name and, where given,
// whose Architecture and Version are the arch and version. One with none
// is a *MissingError naming it, empty output included, so that a package
// apt left out is never read as one with nothing to fix. Paragraphs not
// asked for are kept.
func ParseShowFor(out []byte, want []string) ([]Show, error) {
	shows, err := ParseShow(out)
	if err != nil {
		return nil, err
	}
	for _, w := range want {
		name, version, hasVersion := strings.Cut(w, "=")
		name, arch, hasArch := strings.Cut(name, ":")
		found := false
		for _, s := range shows {
			if s.Package == name && (!hasArch || s.Arch == arch) && (!hasVersion || s.Version == version) {
				found = true
				break
			}
		}
		if !found {
			return nil, &MissingError{Command: "apt-cache show", Package: w}
		}
	}
	return shows, nil
}

func showParagraph(p paragraph) (Show, error) {
	var s Show
	name, ok, err := p.get("Package")
	switch {
	case err != nil:
		return s, err
	case !ok:
		return s, fmt.Errorf("no Package")
	case !validName.MatchString(name):
		return s, fmt.Errorf("Package %q: not a package name", name)
	}
	version, ok, err := p.get("Version")
	switch {
	case err != nil:
		return s, err
	case !ok || version == "":
		return s, fmt.Errorf("%s: no Version", name)
	}
	arch, ok, err := p.get("Architecture")
	switch {
	case err != nil:
		return s, err
	case ok && !validArch.MatchString(arch):
		return s, fmt.Errorf("%s: Architecture %q: not an architecture", name, arch)
	}
	s = Show{Package: name, Version: version, Arch: arch, Source: name, SourceVersion: version}
	src, ok, err := p.get("Source")
	if err != nil {
		return s, err
	}
	if ok {
		if s.Source, s.SourceVersion, err = parseSource(src, version); err != nil {
			return s, fmt.Errorf("%s: %w", name, err)
		}
	}
	return s, nil
}
