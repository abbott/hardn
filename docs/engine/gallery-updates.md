# Auto Updates mock (slice 7, unit (a))

*Since `next/autoupdates-save` (2026-11-16): on saves `enableAutoUpdates: true` where hardn.yml says false, the mirror of decision 2's off. A save refused does not stop on: its review says hardn.yml is not changed.*

*Since `next/auto-updates-key` (2026-11-16): the key is `enableAutoUpdates`, which fits the key column; the old name is still read, with a warning.*

*Since `next/menu-layout` (2026-11-14; [gallery-menu-layout.md](gallery-menu-layout.md)): main menu 5 reads "Enable automatic updates", and on Proxmox VE "Configure automatic updates" as before. The row weighs 15, not 20.*

Unit (a) of slice 7, `next/s7-gallery`, adopted 2026-11-03; since unit (b), `next/s7-control`, it runs on the real control. The screen is still the gallery's (unit (c)); the mock is in `internal/tools/uigallery` (`updates.go`, `updateshost.go`).
*Since `next/s7-screen` ([screen-updates.md](screen-updates.md)): the listing and its mocks are gone; git keeps them at `next/s7-control`, and §2 records what they showed. `play updates` and `play updates/<host>` run hardn's own screen, `pkg/screens/updates`, on the same hosts, as does main menu 6 in play; each `play/updates-*` golden differs from `9a4bb455` in its opening note and the version notes ("Installed 2.12", "1.0-r3") alone.*
Status: tested on macOS in process (`go test ./internal/tools/uigallery/`) on the fake host; no hardn binary ran, nothing ran on a VM. The hosts' shapes are the VMs' read of 2026-11-03 (`vm-runs/s7/00-inspect-*.log`), their values synthetic.

## 1. What to run

```
go run ./internal/tools/uigallery updates [-ascii] [mock | all]                # the listing, no input
go run ./internal/tools/uigallery play updates                                   # the menu of the hosts
go run ./internal/tools/uigallery play updates/<host>                            # one host
go run ./internal/tools/uigallery play -sequence dry-run updates/<host>          # plan only
go run ./internal/tools/uigallery play                                           # main menu 6 leads to updates/debian13
```

The main menu in play now has item 6, "Auto Updates", between Backup and Run All, and its hint reads `[0-10 or q]`. That changes the 14 existing play goldens that draw the main menu, each only by that line and the hint; `TestPlaySize` draws the same item. Figma's main-menu fixture (`pkg/ui/screen/frames.go`) and its goldens are unchanged.

## 2. The mocks

The row is the main menu's own: `Engine.Check` over `controls.Status`, `risk.Assess` and `output.StatusViewOf`, with the Auto Updates row kept. The section comes from what the host has: `apt-config dump`, `dpkg-query` and `systemctl` on apt hosts, `alpine.ReadUpdates` on Alpine; never hardn.yml. Each change runs on the real engine as a plain y/N (no lockout risk), rolled back on failure. Since unit (b) the section is `updates.Auto`'s `Read`, and each direction is `updates.Auto` with `AutoOn` or `AutoOff`, its review lines the control's `Notes` (§6). The hosts marked "by hardn" are built by running the real control's on on the engine.

| Host | What it shows |
|---|---|
| `debian13` | The cloud VM: unattended-upgrades 2.12 on by the package, `20auto-upgrades` the only APT::Periodic file, both timers on. Not hardn's, so the item is read-only |
| `ubuntu2604` | The VM: `10periodic` and `20auto-upgrades`, Allowed-Origins. Read-only |
| `alpine323` | The VM: no apk-cron, crond stopped and in no runlevel. Enable plans the install, the runlevel and the start |
| `dormant-jobs` | `alpine323` with logrotate's daily job. Enable says "Also starts: logrotate"; Disable stops crond again |
| `debian-installer` | No package and no APT::Periodic file. Enable installs the package (its postinst turns updates on by itself) and writes hardn's file |
| `debian-off` | `20auto-upgrades-disabled`'s two `"0"` lines. Enable writes hardn's file alone |
| `lists-stale` | Partial: the list refresh is `"0"`. Enable writes `Update-Package-Lists` alone |
| `timer-off` | `apt-daily-upgrade.timer` disabled. Enable is offered, "Upgrade timer is off", and refuses with words (R1) |
| `config-files` | The package removed earlier, an edited `50unattended-upgrades` left. Enable says it keeps the file; Disable removes, not purges |
| `by-hardn-debian` | `debian-installer` after Enable. Disable deletes hardn's file, then purges the package |
| `by-hardn-alpine` | `alpine323` after Enable. Disable stops crond, takes it out of the runlevel and removes apk-cron |
| `edited` | `by-hardn-debian` with hardn's file edited. The row's line and the file's rows say "changed since hardn"; Disable refuses |
| `crond-shared` | crond running and at boot before hardn, then Enable. Disable removes apk-cron and keeps crond, "running before hardn" |
| `legacy-alpine` | origin/main's `apk-upgrade`, which crond never ran. Enable also removes it (§3.20) |
| `pve9` | No package. The row is decision 7's, Not Applicable, a stand-in; the item is unavailable |
| `not-read` | A syntax error in `apt.conf.d`: the row is Unknown; the item, "Can't read apt's settings", refuses |

The listing adds `refusals`: twelve, then three plans with nothing to change (pve9's since `Applies` is false there). Variants the menu does not list: `edited-alpine`, `enable-off`, `own-file` (hardn's file, no record: on by hardn), `masked`, `missing`, `no-origin`, `extra-packages` (the install also upgrades libc6), `no-record` (`by-hardn-debian` without its record), `backports`, `ubuntu-updates` and `pve9-unattended` (the Updates row's hosts, [gallery-updates-row.md](gallery-updates-row.md)), and `later-file`, whose read-back fails and rolls back (a transcript). 19 transcripts play the flows (`play/updates-*`). Here is `by-hardn-debian`, drawn:

```
# Auto Updates #################################################

  [+] Auto Updates         Configured unattended-upgrades

# Update Configuration -----------------------------------------

   -  unattended-upgrades  Installed 2.12
   -  Upgrades             Daily by 52hardn-auto-upgrades
   -  Package Lists        Daily by 52hardn-auto-upgrades
   -  Upgrade Timer        On apt-daily-upgrade.timer
   -  Lists Timer          On apt-daily.timer
   -  Turned on by         hardn record of 2026-10-20

  Select an option

   1) Disable automatic updates
      Undo hardn's changes

   0) Return

  > Enter your choice [0-1 or q]:
```

How it departs from the other screens: there is no Figma frame, so it is built on the sub-menu layout from existing components. It has one item, and that item's label changes with the host's state (P-12). Where updates are on but not by hardn, the item is shown with P-22's `Unavailable` and the screen has nothing to choose but Return.

## 3. Heights

Every screen has as many lines at 80x24 as at 80x40, in Unicode and ASCII, and no line is over 80 cells. Every section is drawn in full at every height (gallery-firewall.md decision 9).

| Lines | Hosts |
|---|---|
| 17, 18 | alpine323, dormant-jobs, legacy-alpine |
| 19 to 21 | not-read, by-hardn-alpine, debian-installer, debian-off, timer-off, crond-shared, config-files |
| 22, 23 | lists-stale, by-hardn-debian, debian13, ubuntu2604, edited, pve9 |

The Updates row (gallery-updates-row.md) included.

## 4. Decisions for the maintainer

Drawn: every recommendation below except 2 and 8, which change no screen. Not mocked: apt's cron job (`apt-compat`) off systemd, a host using cronie or dcron, rolling back an off, a record with two entries, the audit log.

**Adopted (the maintainer, 2026-11-03):** "Adopt all, start (b)." Every recommended answer below is adopted, and every Made here call as stated, R1 and R2 among them. What follows from them:

- An Auto Updates screen on main menu key 6, its one item both ways (1 (a)); off a screen action only, saving `enableUnattendedUpgrades: false` (2 (a); [P-43](../refactor/proposals.md#p-43) decision 1 (a)).
- On as 3 (a), hardn's own `52hardn-auto-upgrades`; the record as 4 (a); the package as 5 (a) and crond as 6 (a) (P-43 decisions 3 and 4); not offered on Proxmox VE, its row Not Applicable (7 (a), P-43 decision 5 (a)); no flag (8 (a)); the row's finding for a stale record (9 (a)); §5's words (10).
- Unit (b) builds them into `pkg/engine/controls/updates`, with the record, the readers of §6 and the codes.

1. **Scope and the item.** *Gates 2 to 10.* hardn's main menu has an Auto Updates status row but no item or screen for it. (a) *Recommended, drawn:* an "Auto Updates" screen with one item named by its result: "Enable automatic updates" while off or partial; "Disable automatic updates" while on by hardn; the same label shown as unavailable ("Turned on outside hardn") while on but not by hardn, as on both apt VMs. The main menu item is key 6, "Auto Updates", "Configure automatic updates". Slice 2b removed Dry-Run (6) and left its key unused "so no key changes meaning", because renumbering would have put Run All on the key that once turned dry run on. Reusing 6 does give it a new meaning, but no harm follows: the screen asks y/N before it changes anything, and a gap at 6 would last forever. (b) Key 11, after Logs: keeps 2b's rule, and the menu keeps its gap. (c) Renumber 7 to 10: rejected by 2b.
2. **How off is asked (P-43 decision 1).** *Gates 3 and 8.* hardn.yml's `enableUnattendedUpgrades` defaults to false, and Run All reads false as "skip", so false cannot mean "turn off". (a) *Recommended:* off is a screen action only. Run All never turns anything off. An off saves the key as false through §3.19's one save function (`steps.PlanSave`, `config.Edit`), so the next Run All does not turn updates back on. (b) A key with string values (`on`/`off`/`skip`), as §3.17 did for `permitRootLogin`: a change to the config's surface.
3. **What on writes on Debian and Ubuntu.** *Gated by 2.* (a) *Recommended, drawn:* install unattended-upgrades when it is missing, then write hardn's own `/etc/apt/apt.conf.d/52hardn-auto-upgrades`. The file holds only the lines whose effective value is `"0"` or unset, set to `"1"`. It is read back with `apt-config dump APT::Periodic`, and a mismatch (a file read later wins) fails the change, which is rolled back. hardn never touches debconf, `20auto-upgrades` or the timers. Each refuses, naming the fix, with the item still offered (R1): `Enable "0"`, a timer off, a masked or missing job, no origin, an install that would change other packages (`timer-off`, `enable-off`, `masked`, `missing`, `no-origin`, `extra-packages`). A file read after hardn's that sets a value back fails the read-back, and the change is rolled back (`later-file`). Where updates are on but not by hardn, the item is unavailable. (b) Turn the timers on too: that writes the administrator's units, which off could not tell apart from theirs.
4. **The record.** *Gates 5 and 6.* Without a record, off cannot tell hardn's changes from anyone else's. (a) *Recommended, drawn:* `/var/lib/hardn/controls/updates.auto.json` (0600, in a 0700 directory), holding `schemaVersion`, then one entry per apply: its steps in order, the packages the simulation listed, each file's SHA-256 (hardn's, and the package's files after the install), what existed before (R2), the lines written, and the state read back. The control's last change writes it, backed up and journalled, so a rollback puts the old record back or removes it. With no record, "by hardn" means hardn's own file holding bytes hardn writes. (b) No record, only hardn's own file: then off cannot undo the install, and decisions 5 and 6 go.
5. **The package hardn installed, at off (P-43 decision 3).** *Gated by 4.* Installing the package turns updates on through its postinst (debconf's default is true), so deleting hardn's file is not enough. (a) *Recommended, drawn:* purge only where `20auto-upgrades` and `50unattended-upgrades` were both absent before hardn's install (R2) and still hold the bytes recorded after it, checked again just before the purge, because purge removes both even when edited (the VM's postrm). Otherwise remove the package and keep the files, saying so in the review (`config-files`). The dependencies the install added stay, and the review says so ("python3-dbus Kept, apt autoremove removes it", a row each). (b) Remove: the upgrades stop, but `20auto-upgrades` stays, and so does the daily list refresh. (c) Keep: `20auto-upgrades` keeps updates on, so off does not turn them off.
6. **crond on Alpine (P-43 decision 4).** *Gated by 4.* (a) *Recommended, drawn:* Enable records the other jobs present (every executable under `/etc/periodic/*`, every crontab but root's stock one). Where crond is stopped and such jobs exist, Enable starts it all the same and its review names them ("Also starts: logrotate", `dormant-jobs`). Off stops crond and takes it out of the runlevel only where the record says hardn started it and added it, and no job has appeared since Enable; a job added since keeps crond ("crond Kept, <job> added since"), and so does crond running before hardn ("crond Kept, running before hardn", `crond-shared`). (b) Never touch crond at off: crond then keeps running, even if hardn alone started it.
7. **Proxmox VE (P-43 decision 5, the Auto Updates half).** (a) *Recommended, drawn:* not offered. Debian's origins never match Proxmox's packages, and Proxmox's guide says to update with `apt full-upgrade`. The item is unavailable with "Not on Proxmox VE", and the section says "Updates by hand". The check's `Applies` must then return false, so the row reads Not Applicable, "updated by hand", and leaves the risk level: drawn as a labelled stand-in over the real check's "Not Configured" (unit (b) changes `Applies`). (b) On, with a warning. (c) On, with Proxmox's origin added.
8. **hardn.yml's `enableUnattendedUpgrades` and a CLI form.** (a) *Recommended:* the key stays Run All's until slice 8, and no flag is added. The screen reads the host, never the key, except for decision 2's save. (b) A flag (`--auto-updates on|off`): one more surface that needs decision 2's rule.
9. **The row's detail when hardn turned updates on, and a stale record (P-43 (7)).** (a) *Recommended, drawn (`edited`):* the detail stays the tool's ("unattended-upgrades", "apk-cron"), and the section's "Turned on by hardn" carries the source. A record the host no longer matches (a file changed or the package gone) is a finding line under the row, "changed since hardn" (a stand-in); the rows the file sets say so too, and the item says "52hardn-auto-upgrades changed" (R1). (b) "On, by hardn" as the detail: this hides the tool and changes check-updates.md §5's agreed lines.
10. **The words.** (a) *Recommended:* §5's words, drawn. P-43 (5)'s are kept where they fit: the two item labels, "Install unattended-upgrades", "Turn on daily upgrades", "Turn off daily upgrades", "Remove apk-cron", "Stop crond", "Nothing to undo: hardn did not turn this on.", and "Not undone: /etc/periodic/daily/apk changed since hardn installed it.". (b) Other words, named.

**Made here:**
- R1: a state the user can fix (a timer off, a masked or missing job, `Enable "0"`, no origin, a file changed since hardn, apt's settings or the record unreadable) keeps the item offered, its description saying what is in the way, and choosing it refuses before asking with the full words and the fix, as the SSH Login screen does. A state of the host itself (Proxmox VE; on but not by hardn) is P-22's Unavailable.
- R2: off counts only what the record says hardn did. The record holds, from Enable, what existed before it (each file's presence and hash, crond's state and runlevel, the other jobs), and off is decided against that, never against the host at off alone.
- With no record, off works out the values without hardn's file; where another file still turns updates on, it refuses (`no-record`). Every off reads the setting back after its last step and fails, rolled back, if updates still read on.
- The lines are chosen at plan time, before the install, so on `debian-installer` hardn's file repeats what the postinst then writes. The record holds both.
- The install change backs up the postinst's files (absent before), so a rolled-back install also removes `20auto-upgrades`, which `apt-get remove` keeps.
- Off's steps run in the files stage, chained last first. The record is in the verify stage.
- Partial (lists not refreshed) offers Enable.
- The Alpine on is one change, as `steps.Alpine` makes it.
- Refusals are found before asking, from the stand-in planner (`preplan`).

## 5. Words

Decided (2026-11-03, decision 10):
- Title "Auto Updates"; section "Update Configuration".
- The row: Not Applicable, "updated by hand" (Proxmox VE); the line "changed since hardn".
- Rows: "unattended-upgrades" (Installed, Not installed); "Upgrades" and "Package Lists" (Daily, Off, "Every 7 days", "Each run"; notes "by <file>", "unset", "changed since hardn"); "Periodic Jobs" (Off); "Upgrade Timer" and "Lists Timer" (On, Off, "Off after restart", Masked, Missing; the unit as the note); "apk-cron"; "Daily Script" (In place, Not run); "crond" (Running, Stopped; notes "starts at boot", "not at boot"); "Old Script" (origin/main's); "Other Jobs" (note "use crond"); "Updates" (gallery-updates-row.md); "Proxmox VE" (Updates by hand, note "apt full-upgrade"); "Turned on by" (hardn with "record of <date>" or the file; Not hardn).
- Items: "Enable automatic updates" ("Install unattended-upgrades", "Daily, by unattended-upgrades", "Daily, by apk-cron"); "Disable automatic updates" ("Undo hardn's changes", "Turned on outside hardn"); "Not on Proxmox VE"; R1's: "Can't read", "Can't read apt's settings", "Can't read hardn's record", "Periodic jobs are off", "Upgrade timer is off", "Upgrade job is masked", "Upgrade job is missing", "No origin allowed", "<file> changed", "apk-cron's script changed", "20auto-upgrades keeps updates on".
- Questions: "Turn automatic updates on?", "Turn automatic updates off?".
- Steps: "Install unattended-upgrades", "Turn on daily upgrades", "Turn off daily upgrades", "Remove unattended-upgrades" (purged, with 20auto-upgrades; removed, its files kept), "Stop crond", "Stop crond at boot", "Remove apk-cron", "Record hardn's changes", "Delete hardn's record"; review lines "Also starts: <jobs>", "<file> Kept" ("there before hardn", "changed since hardn", "apt-get remove keeps it"), "<package> Kept, apt autoremove removes it", "crond Kept, <job> added since", "crond Kept, running before hardn", "Rollback: Reinstalls from the repositories", "Rollback: Turns updates on by 20auto-upgrades", "Old Script Stays removed".
- Refusals:
  - "<timer> is off, and hardn leaves apt's timers to you. Run systemctl enable --now <timer>, then try again."
  - "<service> is masked, …"; "<unit> is missing. Reinstall apt, then try again."
  - "APT::Periodic::Enable "0", in <file>, turns apt's daily jobs off. Remove that line, then try again."
  - "50unattended-upgrades allows no origin, …"
  - "apt can't read its settings: <apt's error>. Fix that, then try again."
  - "Not undone: <file> changed since hardn wrote it (installed it). Put it back as it was or undo the rest by hand."
  - "hardn can't read its record of what it changed (<path>). …"
  - "Nothing to undo: hardn did not turn this on. Turn it off by hand."
  - "Updates stay on without hardn's file: <file> turns them on, and hardn has no record that it installed unattended-upgrades. Turn them off by hand."
  - "Proxmox VE is updated with apt full-upgrade, …"
  - "Installing unattended-upgrades would also change other packages: …"
  - "apt reads <key> as "<v>" after the change, …"; "apt still reads updates as on after the change (<detail>). …"

## 6. For unit (b)

Unit (b) replaced every stand-in (`next/s7-control`, 2026-11-03):

1. `updControl2`, `updOn`, `updOff`: `updates.Auto{Action}`, `AutoOn` and `AutoOff` (`updAuto`, `updDirection`). The direction is the control's field, not an engine `Input` field.
2. `planAptOn`, `readBack`, `hasOrigins`: the control's on (`pkg/engine/controls/updates/on.go`); its codes are registered in `pkg/output`.
3. `planOff`, `planAptOff`, `planAptPackageOff`, `planApkOff`, `offReadBack`, `stayOnWithout`: the control's off (`off.go`) and `Reading.StayOn`. Off's review lines come from `Auto.Notes`. `otherJobs` is now `alpine.OtherJobs`.
4. The row's stand-ins are gone. Proxmox VE's row is the check's own Not Applicable, because `Applies` is false there. Decision 9's line is the control's `UPDATES_CHANGED_SINCE_HARDN` finding (`markChanged` gone). `output.StatusViewOf` draws only risk factors under a row, so this screen draws that finding itself. The main menu's row does not show it.
5. `updRecord`, `recordOn`, `readRecord`: `revert.ControlRecord`, `revert.ReadRecord` and the control's record change.
6. `aptSetBy`: `aptconf.Read`, through `Reading.Apt`.
7. The fake (`updSim`) stays. It was extended where the real code asked something it did not answer:
   - `apt-config dump Dir`: the VMs' four Dir values, as in aptconf's tests, plus `Ignore-Files-Silently` patterns made from the fake's own suffix list.
   - Origins in the packages' block form, which aptconf reads; it refuses the dump's `Name:: "value";` form.
   - Root's crontab: `alpine.StockCrontab`, the VM's 283 bytes. The mock's copy lacked the first line and the trailing blank line.

What the goldens show since unit (a): the notes' words; in play, the real reader's extra commands (`apt-config dump Dir`, aptconf's cross-check dump, `rc-service crond status`); and `later-file`'s failed read-back coded `UPDATES_NOT_IN_EFFECT`, not `DETECT_UNRECOGNISED`. The screens and refusal words are otherwise as adopted.

Findings:
- `packages.PlanInstall`'s undo is `apt-get remove`, which keeps `20auto-upgrades`, so a rolled-back install would leave the list refresh on. The mock backs those files up in the install change; unit (b) must do the same.
- Rolling back an off reinstalls the package from the package repositories (the undo is `apt-get install` or `apk add`); on Debian the reinstall's postinst writes `20auto-upgrades` from debconf's default, true, so updates come back on. The off plan's review says both; the rollback is not mocked.
- Off's read-back is the check after its last step only: after the file's deletion alone, hardn's install's `20auto-upgrades` still reads on.
- The check reads Proxmox VE as Debian, so decision 7 (a) needs `Applies` changed.
- Off's package removal sits outside `StagePackages`, so that it runs last first.

## 7. Not run

No hardn binary ran, and nothing ran on a VM. These are untested:
- the postinst and ucf on a real host
- `apt-get purge` of an edited `50unattended-upgrades`
- `apt-config dump` after hardn's file
- `apk del` keeping an edited script
- crond's runlevel undo
- unattended-upgrade actually running from hardn's file
