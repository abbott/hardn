package updates

import (
	"slices"
	"strings"

	"github.com/abbott/hardn/pkg/host/detect"
)

// Class is what a host's automatic updates install, by the origins
// unattended-upgrade allows: the Updates row of the Auto Updates screen
// (_internal/docs/engineering/engine/gallery-updates-row.md §4). The wider class is the greater.
type Class int

const (
	ClassNone     Class = iota // no origin allowed
	ClassSecurity              // security updates only
	ClassPoint                 // security updates and Debian's point releases
	ClassAll                   // every update
	ClassCustom                // an origin hardn does not recognise
)

// originKeys are the keys of an Origins-Pattern token, short or long, as
// unattended-upgrade reads them (match_whitelist_string), by short key.
var originKeys = map[string]string{
	"o": "o", "origin": "o",
	"a": "a", "archive": "a", "suite": "a",
	"n": "n", "codename": "n",
	"l": "l", "label": "l",
	"c": "c", "component": "c",
	"site": "site",
}

// Classify is what the origins allow, the widest entry's class; any entry
// not recognised is ClassCustom. Allowed-Origins entries are converted as
// unattended-upgrade converts them (allowedPattern); ${distro_id} and
// ${distro_codename} are substituted. Debian's entries are recognised on
// Debian and Proxmox VE, Ubuntu's on Ubuntu; Proxmox VE's own origin, an
// entry with o exactly Proxmox (coversProxmox), is ClassAll on Proxmox VE.
// version is the OS VERSION_ID: Debian testing and sid have none, so their
// release entry is ClassCustom, not point releases. Raspberry Pi OS's
// origins are not recorded, so each of its entries is ClassCustom. An
// empty entry matches nothing and is skipped.
func Classify(allowed, patterns []string, p detect.Platform, codename, version string) Class {
	entries := slices.Clone(patterns)
	for _, a := range allowed {
		if strings.TrimSpace(a) == "" {
			continue
		}
		pat, ok := allowedPattern(a)
		if !ok {
			return ClassCustom
		}
		entries = append(entries, pat)
	}
	c := ClassNone
	for _, e := range entries {
		c = max(c, classOf(e, p, codename, version))
	}
	return c
}

// classOf is one entry's class.
func classOf(entry string, p detect.Platform, codename, version string) Class {
	if strings.TrimSpace(entry) == "" {
		return ClassNone
	}
	if codename == "" || p.Variant == detect.VariantRaspiOS {
		return ClassCustom
	}
	id := map[detect.Distro]string{detect.DistroDebian: "Debian", detect.DistroProxmox: "Debian", detect.DistroUbuntu: "Ubuntu"}[p.Distro]
	if id != "" {
		entry = strings.ReplaceAll(entry, "${distro_id}", id)
	}
	entry = strings.ReplaceAll(entry, "${distro_codename}", codename)
	k, ok := tokens(entry)
	switch {
	case !ok:
		return ClassCustom
	case p.Distro == detect.DistroProxmox && k["o"] == "Proxmox" && coversProxmox(entry, codename):
		return ClassAll
	case p.Distro == detect.DistroDebian, p.Distro == detect.DistroProxmox:
		return debianClass(k, codename, p.Distro == detect.DistroProxmox || version != "")
	case p.Distro == detect.DistroUbuntu:
		return ubuntuClass(k, codename)
	}
	return ClassCustom
}

// tokens are an entry's key=value tokens by short key, c and site left
// out (they only narrow an entry); ok is false for a token not modelled:
// a key unattended-upgrade does not read, a key twice, an empty value, a
// wildcard, an escape or a variable left, or nothing left to match.
func tokens(entry string) (map[string]string, bool) {
	k := map[string]string{}
	for _, tok := range strings.Split(entry, ",") {
		key, val, ok := strings.Cut(tok, "=")
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		short, known := originKeys[key]
		if _, twice := k[short]; !ok || !known || twice || val == "" || strings.ContainsAny(val, `=*?[]\$`) {
			return nil, false
		}
		k[short] = val
	}
	delete(k, "c")
	delete(k, "site")
	return k, len(k) > 0
}

// only is whether k has no key but keys.
func only(k map[string]string, keys ...string) bool {
	n := 0
	for _, key := range keys {
		if _, ok := k[key]; ok {
			n++
		}
	}
	return n == len(k)
}

// debianClass is a Debian entry's class: Debian-Security on the codename
// or <codename>-security, or <codename>-security, security; the release
// (label Debian) and <codename>-updates (decision 3 (a)), point releases;
// the release only on a stable release (testing and sid get no point
// releases). Anything else (backports, proposed-updates, an archive) is
// ClassCustom.
func debianClass(k map[string]string, cn string, stable bool) Class {
	n, hasN := k["n"]
	l, hasL := k["l"]
	switch {
	case k["o"] != "Debian" || !only(k, "o", "n", "l"):
	case l == "Debian-Security" && (!hasN || n == cn || n == cn+"-security"):
		return ClassSecurity
	case !hasL && n == cn+"-security":
		return ClassSecurity
	case l == "Debian" && n == cn && stable:
		return ClassPoint
	case (!hasL || l == "Debian") && n == cn+"-updates":
		return ClassPoint
	}
	return ClassCustom
}

// ubuntuClass is an Ubuntu entry's class, by origin and archive (Ubuntu's
// pockets share one codename): the release pocket, which gets no updates
// after release, <codename>-security and ESM's security pockets, security;
// <codename>-updates, every update. Anything else (backports, proposed) is
// ClassCustom.
func ubuntuClass(k map[string]string, cn string) Class {
	if !only(k, "o", "a") {
		return ClassCustom
	}
	switch k["o"] + ":" + k["a"] {
	case "Ubuntu:" + cn, "Ubuntu:" + cn + "-security", "UbuntuESMApps:" + cn + "-apps-security", "UbuntuESM:" + cn + "-infra-security":
		return ClassSecurity
	case "Ubuntu:" + cn + "-updates":
		return ClassAll
	}
	return ClassCustom
}
