# hardn (next release)

> **Draft: every line is proposed until the maintainer approves the words.** At the release candidate this file becomes `docs/releases/v<x.y.z>.md`, the release's whole body, and this note is cut.

## Added

- **`hardn status --save`** also writes the JSON to `/var/lib/hardn-status/status.json` on your host, so a program can read it over SSH without root. Root and the group hardn.yml's new `statusGroup` names can read it; no one else. Run it from cron: hardn starts no timer.

## Changed

- **The Firewall row says "deny incoming"** where it said "deny policy", and "reject incoming", "allow incoming", "drop incoming" and "accept incoming" likewise. It is the firewall's own default for incoming connections, not a policy of hardn's. `hardn check`, `hardn status`, the JSON and the Markdown report say the same.
- **"Set deny policy" is now "Deny incoming"** on the Firewall screen.
- **The Firewall page explains ufw's three defaults:** incoming, outgoing and routed, and which of them hardn sets.
- **U.S. spelling** in the help, the screens, messages and the docs: "color", "journaled", "Canceled". The JSON's codes and values keep their spelling, such as `cancelled` and `unjournalled`.
- **"Security measures" is now "Hardening measures"**, at `docs/measures.md` (was `docs/methods.md`).

## Fixed

- **System Details and `hardn status` no longer slow down on a host with a long login history.** hardn reads `/var/log/wtmp` from its end, where `lslogins` read all of it: several seconds for a large file. Last Login says the same as before.
