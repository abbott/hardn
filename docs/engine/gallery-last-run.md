# The Last Run row

`next/last-run`: the Auto Updates screen (main menu 5) gets a "Last Run" row saying whether the automatic upgrade run happened, when, and whether it ended in an error. The other rows read only the configuration: they say Configured while the run never happens or every run fails. Where the run failed or is overdue, the main menu's Auto Updates row gets one warning line. Nothing is fetched; reads only.

Adopted 2026-11-19, in the maintainer's words: "Adopt all". Every recommended answer of §3 is adopted: 1 (a), 2 (a), 3 (a) and 4 (a).
Status: built; `make check` passes. §4's rules were checked on the lab hosts on 2026-11-19 and corrected where they were wrong.
Built 2026-11-19: the readers `lastapt.go`, `lastapk.go`, `lastdnf.go` and `lastrun.go` (`pkg/engine/controls/updates`, `Reading.LastRun`, `Reading.Run`); `lastRunRow` draws the row; the main menu's line is the findings `UPDATES_LAST_RUN_FAILED` and `UPDATES_LAST_RUN_OVERDUE`, drawn by `output.StatusViewOf`. Review fixes the same day: §4's refresh dating, starts before turn-on, bounded reads, the host's zone and overdue needing the timer active.

## 1. What to run

```
go run ./internal/tools/uigallery last-run [-ascii] [-width 60] [mock | all]
go run ./internal/tools/uigallery last-run -list
```

The mocks are `internal/tools/uigallery/lastrun.go`; the goldens `internal/tools/uigallery/testdata/golden/last-run/`. The screens are the Updates row's mocks (`updatesrow.go`) through the real screen (`screen.Updates`), the Last Run row written in; `TestLastRunAsScreen` holds each whole to hardn's screen on the play host of the same shape (`last-failed`, `last-overdue`, `last-never`, `last-not-read`, `last-alpine` for theirs; rocky10 to the screen's own golden). The main menus are menu-layout's `menu`, the line written in; `TestLastRunMainMenu` holds each whole to that menu with the real check's Auto Updates report on `by-hardn-debian`, `last-failed` and `last-overdue`.

## 2. The mocks

| Mock | Last Run | What it shows |
| --- | --- | --- |
| `debian13` | Today | Turned on by hardn; this morning's run worked |
| `ubuntu2604` | Today | On by the package, as the VM |
| `failed` | Failed yesterday | The run ended in an error: warning colour; the rows above still say Configured |
| `overdue` | 4 days ago | The timer is on and has not run for 4 days: warning colour |
| `never` | Never | Turned on by hardn today; the timer has not fired. Plain |
| `alpine323` | Yesterday | apk-cron on: its daily job ran yesterday |
| `rocky10` | Today | dnf-automatic on |
| `not-read` | Can't read | Neither the log nor the units read |
| `main-ok` | | menu-layout's host, unchanged: a run that worked adds nothing |
| `main-failed` | | "last run failed" under Auto Updates; also when overdue |
| `main-overdue` | | "no run in 4 days" under Auto Updates |

The row goes right after Updates on every family, and after Restarts where dnf has it: what the timer installs and how it restarts (both automatic.conf's on dnf), then when it last ran. Before Turned on by, Proxmox VE, Old Script and Other Jobs, which are not about the run. It shows only where the tool is installed, as the Updates row does. No note. "Failed yesterday" is 16 cells: the row fits down to 30 columns (`-width 60`, `40`, `30`), the main menu's line too.

```
  [+] Auto Updates         + unattended-upgrades

  Update Configuration -----------------------------------------

   -  unattended-upgrades  Installed
   -  Upgrades             Daily by 52hardn-auto-upgrades
   -  Package Lists        Daily by 52hardn-auto-upgrades
   -  Upgrade Timer        On apt-daily-upgrade.timer
   -  Lists Timer          On apt-daily.timer
   -  Updates              Security, point releases
  [ ] Last Run             Failed yesterday
   -  Turned on by         hardn record of 2026-11-05
```

## 3. Decisions for the maintainer

1. **Relative days or a date.** *Gates the row's words and every golden of the real unit.* The row says when the last run was. (a) *Recommended, drawn:* "Today", "Yesterday", "3 days ago"; "Failed today", "Failed yesterday", "Failed 3 days ago": by the host's calendar day, in its own time zone (the logs write local time, §4). Short, and it answers "is it running?" at a glance. (b) The date, as Turned on by's "record of 2026-11-05": "2026-11-18", "Failed 2026-11-18". Exact for whoever then reads the log; the reader works out the age.
2. **When a run is overdue.** *Gates when the row turns warning and the main menu's line shows.* (a) *Recommended:* older than the run's interval plus one day. Daily, as hardn sets it, apk-cron's daily job and dnf-automatic's timer, gives "more than 2 days", as drawn; Upgrades "Every 7 days" gives 8, so a weekly host is not flagged on day 3. On it the service still runs daily and starts the upgrade run once in 7: a day it was not due is never a failure, and the age counts from the last run that worked (§4). "Never" turns warning past the same span from hardn's record; with no record, it stays plain. (b) Always 2 days: one rule, but a host with Upgrades "Every 7 days" shows overdue 5 days in 7. (c) Always 7 days: no false alarms on weekly hosts; a daily host fails silently for a week first.
3. **Main menu line, or the screen only.** *Gates `output.StatusViewOf` and the main menu's goldens.* (a) *Recommended, drawn:* both. The screen's row always; on the main menu one warning line for failed or overdue, nothing for a run that worked. The row keeps its "+" and the risk level is unchanged: the configuration is right, the run is not. The screen's status row adds no line: Last Run says it. (b) Screen only: the main menu unchanged; a failure is seen only by opening Auto Updates. (c) Both, and counted in the risk level (the row Partial): a failed run would move the risk level. Changes `risk.Assess`.
4. **Alpine: which apk command counts as a run.** *Gates `apkRows`' read and its tests.* apk.log records every apk command, by whoever ran it; busybox crond logs nothing, so the log cannot say whether crond ran it. (a) *Recommended:* only apk-cron's own command line, as apk.log records it: a manual `apk upgrade` does not hide a broken cron job. Needs that line read on a host first (§4); if it is the same as a manual one, (b). *Read on 2026-11-19: the daily job logs `apk -U upgrade`, the same as a manual one, so (b) applies.* (b) Any `apk upgrade`: the host was updated either way, but a broken cron job goes unseen while someone upgrades by hand.

## 4. For the real unit

Checked on the lab hosts on 2026-11-19, each snapshotted first and rolled back after: deb13, ubuntu26, alpine323, rocky9 and rocky10 (`_support/hardn-audit-2026-10-16/vm-runs/last-run/RESULTS.md`, the logs beside it).

- **Debian and Ubuntu** (and Proxmox VE with unattended-upgrades, not run). The last run that worked is the mtime of `/var/lib/apt/periodic/upgrade-stamp`: apt.systemd.daily touches it only when `unattended-upgrade` exits 0 (`/usr/lib/apt/apt.systemd.daily:494-499`), and a failed run left it alone. A run is due as apt.systemd.daily decides it, by whole days: the stamp's day against today's, measured against Upgrades' interval. **Failed:** a run of `apt-daily-upgrade.service` started when the run was due, and the stamp is still older than that start. This covers both failures seen: unattended-upgrades ending in an error, and a run blocked by dpkg's lock, where apt.systemd.daily's own `apt-get check` fails and the script exits 0 at once (the service "succeeded" in under a second, `Result=success`, and **nothing was written to unattended-upgrades.log**). So the log can't say a run failed; it gives detail only. A day the run was not due is never a failure. The service's start times come from `systemctl show` since boot, else its journal (kept across boots on both hosts): `journalctl -o short-iso -n 50 _PID=1 UNIT=<unit>`, systemd's own lines (systemd 252 names the Description alone), bounded at 5 s; a line not parsed is skipped. A service still running keeps the previous value. A start or stamp at or before updates were turned on (the later of hardn's record and the mtime of the file that sets `APT::Periodic::Unattended-Upgrade`; on apk and dnf the record) is not a run: none left is Never. A start not read with the stamp due is Can't read.
- **A failed list refresh.** apt-get exits 0 with "W: Failed to fetch"; apt.systemd.daily says "download updated metadata (success)" and the service succeeds. **Ubuntu:** a hook touches `update-success-stamp` only when the refresh worked; the last refresh failed when it is older than the start of the `apt-daily.service` run that last touched `update-stamp` (the last start at or before its mtime: the timer starts the service twice a day, and a start not due touches nothing; the 5 s gap seen before is the hooks after it). **Debian:** no such hook, and nothing kept at the default verbosity: the row can't see it.
- **Time:** unattended-upgrades.log and `systemctl show` print the host's local time with no zone (deb13 in Europe/Berlin logged 21:46 for 20:46 UTC). Read them in that zone, the host's `/etc/localtime` read through `host.System` (UTC without it), and count days in it; a zone change moves the log an hour, so it is never assumed to run in order. A dry run (`unattended-upgrade --dry-run`) also writes lines to the log.
- **Packages kept back** ("Packages that are kept back:" with names) are out of scope: not this row's.
- **Alpine:** `/var/log/apk.log` records each apk command as typed: "Running \`apk -U upgrade\` at 2026-11-19 20:53:03". apk-cron's daily script is `sleep $(expr $RANDOM % 7200)` then `exec apk -U upgrade`, so its line is the same as a manual `apk -U upgrade` (decision 4 (b): any `apk upgrade` counts). A run that upgrades apk-tools logs a second entry, "Running \`apk -U upgrade --no-self-upgrade\`": one run. It worked if it ends "OK: ..."; failed if it ends "ERROR: ..." (with both repositories unreachable: two WARNING lines, then "ERROR: Not continuing due to stale/unavailable repositories", exit 99, no "OK:"). Times local, no zone. Read from its last 64 KiB, or 1 MiB where those hold no upgrade entry, never whole. Checked on apk-tools 3.0.8 and 3.0.9 only.
- **Rocky, AlmaLinux, RHEL:** the timer `dnfauto.Read` reports as on (`Applies`, `pkg/host/dnfauto/dnfauto.go`): `dnf-automatic-install.timer`, or `dnf-automatic.timer` where automatic.conf's `apply_updates` installs. The source is the matching service's journal: each "Starting", then "Finished" (worked: exit 0) or "Failed with result 'exit-code'" (exit 1; an unreachable repository logged "System is off-line." after 60 s, then "Error: Failed to download metadata for repo ..."). `systemctl show` only while the unit is loaded: after a run that worked, an unreferenced unit is unloaded and its timestamps read empty. `LastTriggerUSec` is set by the timer alone, never by a manual start. No run in the journal is Never.
- **Failed:** the last run failed by its family's rule above; dated by it. **Overdue:** the timer that starts the run active (apt's upgrade timer, dnf's, apk-cron's crond) and the last run that worked older than decision 2's span. Both: Failed wins, the row "Failed 4 days ago", the line "last run failed". **Never:** no run recorded. **Can't read:** neither source read.
- **The main menu:** today it draws only the risk level's lines; "changed since hardn" is drawn on the screen alone (`statusRow`, `pkg/screens/updates/rows.go:74-93`). The line is a finding of the control, which `output.StatusViewOf` learns to draw as a warning line, not a risk factor. The check gains a stamp's mtime and `systemctl show` on apt hosts, apk.log's tail on Alpine, a journal read on dnf hosts, on every main menu.
- **Tests owed:** the reading on the hosts' captures: deb13's and ubuntu26's last runs worked; the lock-blocked run (no log line, stamp left) failed; a day not due not failed; ubuntu26's failed refresh, its working one not; alpine323's daily run (two entries, "OK:") worked and its unreachable run ("ERROR:") failed; rocky's working and failed journals; an empty `LastTriggerUSec` after a manual start not read as Never. Then a running service keeping the previous value; a zone change; each value and its colour; failed winning over overdue; the row's place on each family, with and without Restarts; no row without the tool; the main menu's line for failed and overdue, none for a run that worked; the screen's and play's `updates-*` goldens and the main menu's, which change; this listing, held to the real screen.

## 5. Not verified

- apk.log on apk-tools 2.14 (Alpine 3.20 to 3.22): no host; the row reads "Can't read" without apk.log.
- A transaction that fails while dnf-automatic installs: the run was check only.
- Proxmox VE: no host.
- The row below 80 columns on a terminal: drawn by the gallery alone.
