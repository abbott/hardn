package deb

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strings"

	"github.com/abbott/hardn/pkg/host"
)

// StatusFile is dpkg's database of packages: one deb822 paragraph a
// package, as dpkg writes it (deb13-vm, ubuntu26-vm and ubu2204-test-123,
// read 2026-12-13). MaxStatus is the largest read: 0.7 MB on ubuntu26-vm.
const (
	StatusFile = "/var/lib/dpkg/status"
	MaxStatus  = 64 << 20
)

// maxStatus is MaxStatus, which a test lowers.
var maxStatus int64 = MaxStatus

// State is a package's state, the third word of its Status field
// (dpkg-query(1)). Only Installed is installed; a package in any other
// state is kept in Status.Other.
type State uint8

// The states. The zero value is none.
const (
	NotInstalled    State = iota + 1
	ConfigFiles           // removed; only its configuration files are left
	HalfInstalled         // its unpacking started and did not finish
	Unpacked              // unpacked, not configured
	HalfConfigured        // its configuration started and did not finish
	TriggersAwaited       // configured, awaiting another package's triggers
	TriggersPending       // configured, its own triggers not yet run
	Installed
)

var stateWords = [...]string{
	NotInstalled:    "not-installed",
	ConfigFiles:     "config-files",
	HalfInstalled:   "half-installed",
	Unpacked:        "unpacked",
	HalfConfigured:  "half-configured",
	TriggersAwaited: "triggers-awaited",
	TriggersPending: "triggers-pending",
	Installed:       "installed",
}

// String is dpkg's word for s.
func (s State) String() string {
	if s > 0 && int(s) < len(stateWords) {
		return stateWords[s]
	}
	return fmt.Sprintf("State(%d)", s)
}

// OnDisk reports whether a package in state s may have files of its
// Version on disk beyond its configuration: every state but NotInstalled
// and ConfigFiles. These are not installed, and a CVE in them is a CVE on
// the host all the same: a caller counts them before reading the host as
// clean.
func (s State) OnDisk() bool { return s >= HalfInstalled && s <= Installed }

// wants and flags are the Status field's first and second words.
var (
	wants = map[string]bool{"unknown": true, "install": true, "hold": true, "deinstall": true, "purge": true}
	flags = map[string]bool{"ok": true, "reinstreq": true}
)

// validArch is an Architecture value: "all", "amd64", "arm64", "i386".
var validArch = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// Package is one paragraph of StatusFile. A NotInstalled paragraph with
// neither Version nor Architecture, a selection with nothing on disk, is
// kept with Source set to Name and Arch, Version and SourceVersion empty;
// it is never in Status.OnDisk.
type Package struct {
	// Name is the binary package's name, Arch its architecture ("all",
	// "amd64"). A Multi-Arch: same library installed for two
	// architectures is two Packages, one for each.
	Name, Arch string
	// Version is the binary's version, as written: Compare decides whether
	// it is one hardn compares. "" only for NotInstalled.
	Version string
	// Source and SourceVersion are the source package's name and version:
	// from "Source: name (version)"; from "Source: name" with Version; the
	// binary's own name and Version where there is no Source field.
	Source, SourceVersion string
	State                 State
	// Hold is set where the Status field's first word is "hold": apt
	// upgrades the package only when named.
	Hold bool
	// ReinstReq is set where the second word is "reinstreq": dpkg marks
	// the package broken, to be installed again.
	ReinstReq bool
}

// Status is StatusFile parsed, each list in the file's order.
type Status struct {
	// Installed holds the packages whose state is Installed. A CVE scan
	// reads OnDisk instead: a package half-installed, unpacked or awaiting
	// triggers has files on disk too, and is not in Installed.
	Installed []Package
	// Other holds the packages in every other state: removed with their
	// configuration files kept, half-installed, unpacked, half-configured,
	// awaiting or pending triggers, or not installed. None is installed;
	// see State.OnDisk.
	Other []Package
}

// OnDisk returns every package whose files of its Version may be on disk:
// Installed, then the packages of Other whose State.OnDisk is set
// (half-installed, unpacked, half-configured, triggers-awaited,
// triggers-pending), each in the file's order. Every one has a Version and
// an Arch. It is the list a CVE scan walks.
func (s Status) OnDisk() []Package {
	out := append([]Package(nil), s.Installed...)
	for _, p := range s.Other {
		if p.State.OnDisk() {
			out = append(out, p)
		}
	}
	return out
}

// Count returns how many packages are in state s.
func (s Status) Count(st State) int {
	if st == Installed {
		return len(s.Installed)
	}
	n := 0
	for _, p := range s.Other {
		if p.State == st {
			n++
		}
	}
	return n
}

// ParseStatus parses StatusFile's content. Strict, so that a damaged or
// cut file never reads as fewer packages: every paragraph needs a valid
// Package, a Status of three known words, and, in any state but
// NotInstalled, a Version and a valid Architecture; a Source field is
// "name" or "name (version)"; one name and architecture appears once; the
// file ends with a newline, and dpkg itself is installed. Anything else is
// an error naming the paragraph's line, and nothing is returned.
func ParseStatus(data []byte) (Status, error) {
	ps, err := paragraphs(data)
	if err != nil {
		return Status{}, fmt.Errorf("deb: %s: %w", StatusFile, err)
	}
	var st Status
	seen := map[[2]string]bool{}
	for _, p := range ps {
		pkg, err := statusPackage(p)
		if err != nil {
			return Status{}, fmt.Errorf("deb: %s: the paragraph at line %d: %w", StatusFile, p.line, err)
		}
		key := [2]string{pkg.Name, pkg.Arch}
		if seen[key] {
			return Status{}, fmt.Errorf("deb: %s: the paragraph at line %d: %s for %q twice", StatusFile, p.line, pkg.Name, pkg.Arch)
		}
		seen[key] = true
		if pkg.State == Installed {
			st.Installed = append(st.Installed, pkg)
		} else {
			st.Other = append(st.Other, pkg)
		}
	}
	dpkg := false
	for _, p := range st.Installed {
		dpkg = dpkg || p.Name == "dpkg"
	}
	if !dpkg {
		return Status{}, fmt.Errorf("deb: %s: dpkg is not installed in it: not a whole status file", StatusFile)
	}
	return st, nil
}

// statusPackage reads one paragraph of StatusFile.
func statusPackage(p paragraph) (Package, error) {
	var pkg Package
	name, ok, err := p.get("Package")
	switch {
	case err != nil:
		return pkg, err
	case !ok:
		return pkg, fmt.Errorf("no Package")
	case !validName.MatchString(name):
		return pkg, fmt.Errorf("Package %q: not a package name", name)
	}
	pkg.Name = name
	status, ok, err := p.get("Status")
	switch {
	case err != nil:
		return pkg, err
	case !ok:
		return pkg, fmt.Errorf("%s: no Status", name)
	}
	words := strings.Split(status, " ")
	if len(words) != 3 || !wants[words[0]] || !flags[words[1]] {
		return pkg, fmt.Errorf("%s: Status %q: not one dpkg writes", name, status)
	}
	for s := NotInstalled; s <= Installed; s++ {
		if stateWords[s] == words[2] {
			pkg.State = s
		}
	}
	if pkg.State == 0 {
		return pkg, fmt.Errorf("%s: Status %q: not one dpkg writes", name, status)
	}
	pkg.Hold, pkg.ReinstReq = words[0] == "hold", words[1] == "reinstreq"

	version, hasVersion, err := p.get("Version")
	if err != nil {
		return pkg, err
	}
	arch, hasArch, err := p.get("Architecture")
	if err != nil {
		return pkg, err
	}
	if pkg.State == NotInstalled && !hasVersion && !hasArch {
		// A selection with nothing installed, which dpkg may keep with no
		// version [unverified: no host recorded has one].
		pkg.Source = pkg.Name
		return pkg, nil
	}
	switch {
	case !hasVersion || version == "":
		return pkg, fmt.Errorf("%s: no Version", name)
	case !hasArch:
		return pkg, fmt.Errorf("%s: no Architecture", name)
	case !validArch.MatchString(arch):
		return pkg, fmt.Errorf("%s: Architecture %q: not an architecture", name, arch)
	}
	pkg.Version, pkg.Arch = version, arch
	pkg.Source, pkg.SourceVersion = name, version
	if src, ok, err := p.get("Source"); err != nil {
		return pkg, err
	} else if ok {
		if pkg.Source, pkg.SourceVersion, err = parseSource(src, version); err != nil {
			return pkg, fmt.Errorf("%s: %w", name, err)
		}
	}
	return pkg, nil
}

// ReadStatus reads and parses StatusFile through sys. It changes nothing
// and adds nothing to the run log. The file is opened as ReadAtNoFollow
// opens it, a symlink at its name refused, and read at the size it had
// when opened; one over MaxStatus, or that reads short, is an error. A
// missing file wraps fs.ErrNotExist.
func ReadStatus(ctx context.Context, sys host.System) (Status, error) {
	var data []byte
	err := sys.ReadAtNoFollow(ctx, StatusFile, func(r io.ReaderAt, fi fs.FileInfo) error {
		size := fi.Size()
		if size > maxStatus {
			return fmt.Errorf("%s: %d bytes, over %d", StatusFile, size, maxStatus)
		}
		data = make([]byte, size)
		if n, err := r.ReadAt(data, 0); int64(n) < size {
			return fmt.Errorf("%s: read %d of %d bytes: %w", StatusFile, n, size, err)
		}
		return nil
	})
	if err != nil {
		return Status{}, fmt.Errorf("deb: %w", err)
	}
	return ParseStatus(data)
}
