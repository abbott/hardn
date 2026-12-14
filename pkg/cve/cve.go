// Package cve is the CVE check's orchestrator
// (_internal/docs/engineering/engine/design-cve.md §4): it picks the host's
// family from detect's facts, fetches and reads the family's vulnerability
// data (pkg/cve/fetch), runs the family's check and its kernel unit
// (pkg/cve/apt, pkg/cve/ubuntu, pkg/cve/apk, pkg/cve/dnf), and joins what
// they return into one neutral Result, saved as result.json beside the
// fetcher's files. View turns a Result, or none, into the typed decision a
// screen draws.
//
// It returns typed values only, never words: what each state, reason and
// age reads as is the screens'.
//
// A hidden CVE is the failure it is built against. A Result reads as clean
// only on positive evidence: State Listed, with no group and nothing not
// checked, on package lists and data within their ages (View). Whatever a
// family package reports as not established is carried as a NotChecked
// entry with a typed Reason, never dropped; a family that fails is a State
// with a typed Fail, never Listed.
package cve

import "time"

// Format is result.json's format number. A file of another is no result.
const Format = 1

// State is what the check established.
type State string

// The states. The zero value is no result: a Result nobody filled in is
// never saved and never reads as checked.
const (
	// Listed: the check ran. Groups is the list, empty where no update
	// fixes a CVE; NotChecked holds what was not established.
	Listed State = "listed"
	// NoLists: the host has no package lists (apt, apk or dnf never
	// fetched them, or an unregistered RHEL has no repository): nothing
	// was listed.
	NoLists State = "no-lists"
	// Failed: the check did not run to the end; Fail says why and Error
	// holds the detail, for the log.
	Failed State = "failed"
	// NoData: the vendor no longer serves this release's data, or the
	// release is past its end of support.
	NoData State = "no-data"
	// NotCovered: a release the check has no reader for (Proxmox VE,
	// CentOS Stream, a distribution hardn does not know), or an Alpine
	// edge or mixed-branch host.
	NotCovered State = "not-covered"
)

// Fail is why a Result is Failed.
type Fail string

// The failures.
const (
	// FailRelease: the host's release, or the name the vendor's data is
	// filed under, was not established.
	FailRelease Fail = "release"
	// FailFetch: there is no cached data, and the fetch failed or was not
	// made.
	FailFetch Fail = "fetch"
	// FailData: the cached data did not parse.
	FailData Fail = "data"
	// FailHost: a read on the host failed or was not in a form the family
	// reader knows.
	FailHost Fail = "host"
	// FailTimeout: the whole check passed RunTimeout.
	FailTimeout Fail = "timeout"
	// FailCancelled: the check was cancelled (hardn's main menu ended).
	// cmd/hardn does not save such a Result.
	FailCancelled Fail = "cancelled"
)

// Family is the reader that checked the host.
type Family string

// The families. "" is none: a release not covered, or not established.
const (
	FamilyDebian Family = "debian" // apt, the debsecan feed
	FamilyUbuntu Family = "ubuntu" // apt, the pkg OVAL file
	FamilyAlpine Family = "alpine" // apk, secdb
	FamilyDNF    Family = "dnf"    // dnf's own updateinfo: no data is fetched
)

// Release is the host's release, in detect's pieces, for the screen to
// name it.
type Release struct {
	// Distro is detect's id ("debian", "ol"); "" where not established.
	Distro string `json:"distro,omitempty"`
	// Name is detect's name for it ("Rocky Linux"); "" for a distribution
	// hardn does not name.
	Name string `json:"name,omitempty"`
	// Version is the support matrix's key ("13", "3.23", "9"); "" where
	// not established.
	Version string `json:"version,omitempty"`
	// Pretty is os-release's PRETTY_NAME, at most maxPretty bytes of
	// printable text, where Name is "": a distribution hardn does not
	// name.
	Pretty string `json:"pretty,omitempty"`
}

// Reboot is what a group's fix needs besides the update.
type Reboot string

// The reboots.
const (
	// RebootNone: the update alone fixes it.
	RebootNone Reboot = "none"
	// RebootAfterUpdate: the fix is a new kernel package, then a reboot.
	RebootAfterUpdate Reboot = "after-update"
	// RebootNeeded: the fixed kernel is installed and not running: a
	// reboot fixes it.
	RebootNeeded Reboot = "needed"
)

// Group is one set of packages an available update fixes CVEs of.
type Group struct {
	// Title is the source package on apt and dnf, the origin on apk. On
	// dnf, a package whose source rpm does not name is its own group.
	Title string `json:"title"`
	// Installed is the lowest installed version of Packages; "" where not
	// known (a dnf package rpm did not answer for).
	Installed string `json:"installed,omitempty"`
	// Update is the version that fixes them, the highest of Packages'
	// candidates (on dnf, of the fixing packages its advisories name).
	Update string `json:"update"`
	// Packages are the installed binary packages the update fixes, sorted.
	Packages []string `json:"packages"`
	// CVEs are the CVE ids, sorted, each once. Empty where the group fixes
	// only ids of other kinds (Other).
	CVEs []string `json:"cves,omitempty"`
	// Other are the fixed ids that are not CVE ids (Debian's TEMP-,
	// secdb's XSA-), sorted, each once: never counted as CVEs.
	Other []string `json:"other,omitempty"`
	// Reboot is what the fix needs besides the update.
	Reboot Reboot `json:"reboot"`
	// Held: a package of the group is held (dpkg's hold), so the update
	// does not install it.
	Held bool `json:"held,omitempty"`
}

// Reason is why a NotChecked entry was not established.
type Reason string

// The reasons.
const (
	// NotFromVendor: the installed version or the candidate is not from
	// the distribution's own repositories, or a repository the
	// distribution's data does not cover is enabled.
	NotFromVendor Reason = "not-from-vendor"
	// ProFix: the fix is only in the vendor's paid support (Ubuntu Pro's
	// ESM).
	ProFix Reason = "pro-fix"
	// VersionNotRead: an installed or candidate version was not read or
	// not compared.
	VersionNotRead Reason = "version-not-read"
	// KernelNotRecognised: the running kernel, its flavour or its package
	// is not one the kernel unit maps, or (apt) no kernel image is
	// installed on a host detect did not find to be a container, or (dnf)
	// the kernel's state was not established.
	KernelNotRecognised Reason = "kernel-not-recognised"
	// NotInData: the candidate is above every fix the data names and still
	// affected: whether it fixes the CVE is not known.
	NotInData Reason = "not-in-data"
	// NotCarried: (Ubuntu) the installed version is affected and the vendor
	// has published a fix that no update the host's repositories carry
	// reaches.
	NotCarried Reason = "not-carried"
	// Incomplete: the package is on disk and not fully installed.
	Incomplete Reason = "incomplete"
	// Other: anything else not established (the data's own Unknown, a
	// name not passed to the package tool, a repository with no cached
	// lists, apk's arch not known).
	Other Reason = "other"
)

// NotChecked is one thing whose CVEs were not established.
type NotChecked struct {
	// Name is a package, a source package, a repository (its URL with no
	// userinfo), "kernel", or apk.ArchFile where apk's arch is not known.
	Name string `json:"name"`
	// Reason is why.
	Reason Reason `json:"reason"`
	// CVE is the one CVE concerned, where the family names one.
	CVE string `json:"cve,omitempty"`
}

// Result is one run of the check: result.json.
type Result struct {
	// Format is Format.
	Format int `json:"format"`
	// State is what was established.
	State State `json:"state"`
	// Fail is why, where State is Failed.
	Fail Fail `json:"fail,omitempty"`
	// Error is the failure's detail, for hardn's log only: never shown.
	// On a Listed dnf result, why the kernel was not checked, or why the
	// groups are by binary package rather than source package.
	Error string `json:"error,omitempty"`
	// Family is the reader that ran; "" where none did.
	Family Family `json:"family,omitempty"`
	// Release is the host's release.
	Release Release `json:"release"`
	// Groups is the list, by Title; only for Listed.
	Groups []Group `json:"groups,omitempty"`
	// NotChecked is what was not established; only for Listed.
	NotChecked []NotChecked `json:"notChecked,omitempty"`
	// ListsRefreshed is when the package lists were last refreshed (apt:
	// lists/partial's mtime; apk: the oldest cached index; dnf: the oldest
	// repository's check); zero where the host has none to refresh (apk
	// with local repositories only).
	ListsRefreshed time.Time `json:"listsRefreshed,omitzero"`
	// ValidUntil is the earliest Valid-Until of the package lists, where
	// any has one (apt).
	ValidUntil time.Time `json:"validUntil,omitzero"`
	// DataGenerated is when the vulnerability data was generated, the
	// oldest of its files; zero on dnf, whose advisories come with the
	// package lists.
	DataGenerated time.Time `json:"dataGenerated,omitzero"`
	// Checked is when the check ran.
	Checked time.Time `json:"checked"`
}

// CVEs is the number of distinct CVE ids Groups lists.
func (r Result) CVEs() int {
	seen := map[string]bool{}
	for _, g := range r.Groups {
		for _, c := range g.CVEs {
			seen[c] = true
		}
	}
	return len(seen)
}

// NotCheckedNames is the number of distinct names NotChecked holds: a
// package with several CVEs not established counts once.
func (r Result) NotCheckedNames() int {
	seen := map[string]bool{}
	for _, n := range r.NotChecked {
		seen[n.Name] = true
	}
	return len(seen)
}
