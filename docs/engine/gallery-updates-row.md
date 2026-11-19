# The Updates row

`next/updates-row`: the Auto Updates screen (main menu 5) gets an "Updates" row on every family, saying what the host's automatic updates install. Rocky, Alma and RHEL have it already (`dnfRows`, `pkg/screens/updates/rows.go`). The words are the maintainer's (2026-11-18): short, a comma list as on the main menu, no note.

Adopted 2026-11-18, in the maintainer's words: "Adopt all". Every recommended answer of §3 is adopted: 1 (a), 2 (a), 3 (a), 4 (a) and 5 (c).
Status: mock. `pkg/screens/updates`, `pkg/engine` and `pkg/ui` are unchanged.

## 1. What to run

```
go run ./internal/tools/uigallery updates-row [-ascii] [-width 60] [mock | all]
go run ./internal/tools/uigallery updates-row -list
```

The mocks are `internal/tools/uigallery/updatesrow.go`; the goldens `internal/tools/uigallery/testdata/golden/updates-row/`. Each is the real screen (`screen.Updates`), its status row through the main menu's mapping; the section's rows are written in the gallery. `TestUpdatesRowAsScreen` holds each mock, without the new row and with the record's date ignored, to hardn's screen on the play host of the same shape; rocky10 and pve9 to the screen's own goldens (pve9 in part: its status row and Proxmox VE row, as the golden's node has no unattended-upgrades).

## 2. The mocks

| Mock | Updates | What it shows |
| --- | --- | --- |
| `debian13` | Security, point releases | Turned on by hardn, Debian's stock origins: the maintainer's screenshot |
| `ubuntu2604` | Security only | On by the package, Ubuntu's stock origins |
| `ubuntu-updates` | All updates | The same with the `-updates` pocket allowed |
| `pve9` | Security, point releases | A node whose administrator installed unattended-upgrades; Proxmox VE's own row after it. As installed, a node has none: no row |
| `alpine323` | All updates | Turned on by hardn: apk-cron runs `apk -U upgrade` |
| `rocky10` | Security only | dnf-automatic's rows, unchanged, for comparison |
| `custom` | Custom | `debian13` with an origin hardn doesn't recognise (backports, a third-party repository) |
| `not-read` | Can't read | apt-config dump fails: Upgrades, Package Lists and Updates say so |

The row is there whenever the package is installed, whatever the timers say, as dnf's is. Its value is plain.

```
  [+] Auto Updates         + unattended-upgrades

  Update Configuration -----------------------------------------

   -  unattended-upgrades  Installed
   -  Upgrades             Daily by 52hardn-auto-upgrades
   -  Package Lists        Daily by 52hardn-auto-upgrades
   -  Upgrade Timer        On apt-daily-upgrade.timer
   -  Lists Timer          On apt-daily.timer
   -  Updates              Security, point releases
   -  Turned on by         hardn record of 2026-11-05
```

At 60 columns the section stacks, each value under its key, as it does today. "Security, point releases" is 24 cells: the row fits down to 30 columns (`-width 60`, `50`, `40`, `30`).

## 3. Decisions for the maintainer

1. **Where the row sits on Debian, Ubuntu and Proxmox VE.** *Gates the real unit's row order (`aptRows`) and its goldens.* (a) *Recommended, drawn:* after Lists Timer, before Proxmox VE and Turned on by. One rule on every family, "after the timers", as dnf's after Install Timer. (b) Right after unattended-upgrades: what the package installs beside it, the APT::Periodic and timer rows after. (c) Last before Turned on by: on Proxmox VE, its own "Updates by hand" row then comes between the timers and this one.
2. **Where the row sits on Alpine.** *Gates `apkRows`' order.* (a) *Recommended, drawn:* after crond, before Old Script and Other Jobs: crond is Alpine's timer, so the same rule as 1 (a). (b) After Daily Script, the script that runs `apk -U upgrade`.
3. **Debian's `-updates` suite.** *Gates the real unit's sorting table (§4).* `origin=Debian,codename=${distro_codename}-updates` is in Debian's stock 50unattended-upgrades, commented out. The suite carries updates that can't wait for the next point release, which then go into it. (a) *Recommended:* read as point releases: the value stays "Security, point releases"; it is the same updates, earlier. Changes: `-updates` sorted as point releases. (b) Custom: hardn names only the stock list. Changes: sorter unchanged; the line counts as Custom when uncommented. Not drawn. Not verified (§5).
4. **No origin allowed.** *Gates `aptRows` and its tests.* unattended-upgrades installed with no Origins-Pattern or Allowed-Origins entry installs nothing. The status row already says "no origins allowed", and Enable refuses (`UPDATES_NO_ORIGINS`). (a) *Recommended:* no row: the status row says it. Changes: `aptRows` draws no Updates row with no entry. (b) A row reading "None": a second line for one fact. Changes: one more value for the row. Not drawn.
5. **Proxmox VE's own origin.** *Gates the sorting table (§4) and the pve9 tests.* The entry `coversProxmox` counts (`pkg/engine/controls/updates/apt.go:265-290`), whose absence raises `CodeProxmoxNotUpgraded`: an administrator who adds it has Proxmox's packages updated too. (a) Custom. Changes: the entry sorts as unrecognised. (b) Neutral: the value stays "Security, point releases" and the existing Proxmox VE row speaks for Proxmox's packages. Changes: the sorter skips the entry. (c) *Recommended:* "All updates": Proxmox's repository ships every update to its packages, so by the widest-class rule the host now installs all updates. Changes: the entry sorts as all updates. Not drawn.

## 4. For the real unit

- **The read.** `apt-config dump APT::Periodic Unattended-Upgrade::Origins-Pattern Unattended-Upgrade::Allowed-Origins` is run already (`dumpArgs`, `pkg/engine/controls/updates/apt.go:32-38`; `read.go:111`, which only counts the entries, `Reading.Origins`). Sort each entry, as unattended-upgrade reads it: an Allowed-Origins entry as `o=<origin>,a=<archive>` (`allowedPattern`); the six keys short or long (`o`/`origin`, `a`/`archive`/`suite`, `n`/`codename`, `l`/`label`, `c`/`component`, `site`). `c=` and `site=` only narrow an entry and leave its class unchanged. Substitute `${distro_id}` and `${distro_codename}` first, then tokenise by `coversProxmox`'s token rules (`apt.go:265-290`).
  - **Security:** Debian `label=Debian-Security`, on the codename or `<codename>-security`; Ubuntu `<codename>-security`; Ubuntu's release pocket, `<codename>`, which gets no updates after release; Ubuntu's ESM security origins, `UbuntuESMApps:<codename>-apps-security` and `UbuntuESM:<codename>-infra-security`.
  - **Point releases:** Debian `origin=Debian,codename=<codename>,label=Debian`.
  - **All updates:** Ubuntu `<codename>-updates`.
  - **Proxmox VE's repository:** decision 5.
  - **Unrecognised:** anything else, a wildcard, a token not modelled: the value is Custom.
- **The value.** The widest class wins: security alone "Security only"; with point releases "Security, point releases"; with all updates "All updates"; any unrecognised entry "Custom". Debian's classes on Debian and Proxmox VE, Ubuntu's on Ubuntu, by detect's distribution.
- **Alpine:** "All updates" while apk-cron is installed; no row without it.
- **The rest:** the package not installed, no row, even when the dump fails; the dump failing is Can't read (`ValueUnknown`), after Package Lists, only when the package is installed or its state is unknown. The whole reading cut short (`h.err`, drawn as one Can't read row, `pkg/screens/updates/rows.go:116-122`) adds no Updates row. Proxmox VE, the row before its own. No note on any.
- **docs/platforms.md**, a section "Debian and Ubuntu": "Auto Updates keeps the distribution's own origins: on Debian, security updates and point releases, which carry Debian's minor security fixes; on Ubuntu, security updates only."
- **Tests owed:** the sorter on the fixtures (`pkg/engine/controls/updates/testdata`: debian13, ubuntu2604, pve9), then each with `-updates`, `-backports`, `-proposed`, a third-party origin, a wildcard, an empty entry, `${distro_codename}` written and expanded, both Allowed-Origins forms, a `c=main` entry, a `site=` entry; `aptRows` and `apkRows` for each value, a failed dump, no package, a failed dump with no package; the screen's and play's `updates-*` goldens, which change; this listing retired.

## 5. Not verified

- Ubuntu's stock origin list: from knowledge and the synthetic fixture `testdata/ubuntu2604`, not a hardn record of a host. Debian's fixture is synthetic too.
- Debian's `-updates` suite: what it carries is from Debian's documentation as known, not read here.
- The row below 80 columns on a terminal: drawn by the gallery alone.
- pve9 against hardn: only its status row and Proxmox VE row, held to the screen's pve9 golden; the unattended-upgrades, APT::Periodic and Updates rows are not, as play has no node with the package installed.
- Raspberry Pi OS, for the real unit: its origins are not recorded from a host; until they are, its entries count as Custom.
