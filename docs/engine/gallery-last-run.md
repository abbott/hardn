# The Last Run row

`next/last-run`: the Auto Updates screen (main menu 5) gets a "Last Run" row saying whether the automatic upgrade run happened, when, and whether it ended in an error. The other rows read only the configuration: they say Configured while the run never happens or every run fails. Where the run failed or is overdue, the main menu's Auto Updates row gets one warning line. Nothing is fetched; reads only.

Adopted 2026-11-19, in the maintainer's words: "Adopt all". Every recommended answer of §3 is adopted: 1 (a), 2 (a), 3 (a) and 4 (a).
Status: mock. The words are as drawn, short, as the screen's own ("Daily", "Security only").

## 1. What to run

```
go run ./internal/tools/uigallery last-run [-ascii] [-width 60] [mock | all]
go run ./internal/tools/uigallery last-run -list
```

The mocks are `internal/tools/uigallery/lastrun.go`; the goldens `internal/tools/uigallery/testdata/golden/last-run/`. The screens are the Updates row's mocks (`updatesrow.go`) through the real screen (`screen.Updates`), the Last Run row written in; `TestLastRunAsScreen` holds each, but for that row, to hardn's screen on the play host of the same shape (rocky10 to the screen's own golden). The main menus are menu-layout's `menu`, the line written in; `TestLastRunMainMenu` holds `main-ok` to it.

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

1. **Relative days or a date.** *Gates the row's words and every golden of the real unit.* The row says when the last run was. (a) *Recommended, drawn:* "Today", "Yesterday", "3 days ago"; "Failed today", "Failed yesterday", "Failed 3 days ago": by the host's calendar day, in its own time zone (whether the logs write local time is unverified: every captured host is UTC, §5). Short, and it answers "is it running?" at a glance. (b) The date, as Turned on by's "record of 2026-11-05": "2026-11-18", "Failed 2026-11-18". Exact for whoever then reads the log; the reader works out the age.
2. **When a run is overdue.** *Gates when the row turns warning and the main menu's line shows.* (a) *Recommended:* older than the run's interval plus one day. Daily, as hardn sets it, apk-cron's daily job and dnf-automatic's timer, gives "more than 2 days", as drawn; Upgrades "Every 7 days" gives 8, so a weekly host is not flagged on day 3. On it the service still runs daily and starts the upgrade run once in 7: a window with no start is "not due", never a failure, and the age counts from the last window with a start (§4). "Never" turns warning past the same span from hardn's record; with no record, it stays plain. (b) Always 2 days: one rule, but a host with Upgrades "Every 7 days" shows overdue 5 days in 7. (c) Always 7 days: no false alarms on weekly hosts; a daily host fails silently for a week first.
3. **Main menu line, or the screen only.** *Gates `output.StatusViewOf` and the main menu's goldens.* (a) *Recommended, drawn:* both. The screen's row always; on the main menu one warning line for failed or overdue, nothing for a run that worked. The row keeps its "+" and the risk level is unchanged: the configuration is right, the run is not. The screen's status row adds no line: Last Run says it. (b) Screen only: the main menu unchanged; a failure is seen only by opening Auto Updates. (c) Both, and counted in the risk level (the row Partial): a failed run would move the risk level. Changes `risk.Assess`.
4. **Alpine: which apk command counts as a run.** *Gates `apkRows`' read and its tests.* apk.log records every apk command, by whoever ran it; busybox crond logs nothing, so the log cannot say whether crond ran it. (a) *Recommended:* only apk-cron's own command line, as apk.log records it: a manual `apk upgrade` does not hide a broken cron job. Needs that line read on a host first (§4); if it is the same as a manual one, (b). (b) Any `apk upgrade`: the host was updated either way, but a broken cron job goes unseen while someone upgrades by hand.

## 4. For the real unit

- **Debian and Ubuntu** (and Proxmox VE with unattended-upgrades, not captured), captured 2026-11-19 (`_support/hardn-audit-2026-10-16/vm-runs/last-run/`). Each run of `apt-daily-upgrade.service` is a window, `ExecMainStartTimestamp` to `ExecMainExitTimestamp` (`systemctl show`; earlier ones from its journal). The upgrade run is the "INFO Starting unattended upgrades script" line of `/var/log/unattended-upgrades/unattended-upgrades.log` (root:root 0644, its directory root:adm 0750) inside a window, to the second: deb13's 06:44:30,940 inside 06:44:30 to 06:44:32, ubuntu26's 06:31:53,368 inside 06:31:52 to 06:32:12. It worked if it ends "INFO All upgrades installed" or "INFO No packages found that can be upgraded unattended and no pending auto-removals"; with no result line, or an error line, it failed. Starts outside every window are apt-daily's download-only runs (05:38, 13:04, 17:04 on deb13): ignored. A window with no start is not due (decision 2); the last run is the last window with a start. A service still running keeps the previous value. The stamps in `/var/lib/apt/periodic` are secondary: what `upgrade-stamp` means is unverified (§5).
- **A failed list refresh** counts only where the host records it. Ubuntu: `update-success-stamp` older than `update-stamp`; on ubuntu26 it is already 5 s older (01:48:12, 01:48:17), so the rule waits for a throwaway. Debian 13 has no such stamp, and what a failed refresh leaves is unverified: until then the row can't see it.
- **Packages kept back** ("Packages that are kept back:" with names) are out of scope: not this row's.
- **Alpine:** `/var/log/apk.log` (apk-tools 3.0.8): "Running \`apk add curl\` at 2026-11-15 11:41:06", the output, then "OK: ..." or an error. "OK:" alone doesn't prove the run worked: a WARNING about fetching or ignoring a repository in the same run means it didn't. Times without a zone, as unattended-upgrades' log.
- **Rocky, AlmaLinux, RHEL:** the timer `dnfauto.Read` reports as on (`Applies`, `pkg/host/dnfauto/dnfauto.go`): `dnf-automatic-install.timer`, or `dnf-automatic.timer` where automatic.conf's `apply_updates` installs. Its `LastTriggerUSec`; the matching service (`dnf-automatic-install.service`, `dnf-automatic.service`): `Result`, `ExecMainStatus`, its journal; `dnf history`. Where both have run, the newest attempt. With dnf-automatic absent, `systemctl show` still says `Result=success`, `ExecMainStatus=0`, timestamps empty (rocky9, rocky10): an empty `LastTriggerUSec` is Never, whatever `Result` says.
- **Failed:** the last run failed by its family's rule above; dated by it. **Overdue:** the timer On and the last run older than decision 2's span. Both: Failed wins, the row "Failed 4 days ago", the line "last run failed". **Never:** no run recorded. **Can't read:** neither source read.
- **The main menu:** today it draws only the risk level's lines; "changed since hardn" is drawn on the screen alone (`statusRow`, `pkg/screens/updates/rows.go:74-93`). The line is a finding of the control, which `output.StatusViewOf` learns to draw as a warning line, not a risk factor. The check gains one `systemctl show` and the log's tail on every main menu.
- **Verify on a throwaway host first:** a forced failure on Debian (a held dpkg lock while `apt-daily-upgrade.service` runs) and what the log, the service's result and the stamps record; a failed refresh on Ubuntu and on Debian; dnf-automatic installed, run, made to fail (an unreachable repository), then removed; what apk.log writes with an unreachable repository; apk-cron's command line in apk.log on Alpine 3.23, and whether apk-tools 2.14 writes apk.log on Alpine 3.22.
- **Tests owed:** the reading on the captures: deb13's and ubuntu26's last window worked; the download-only starts ignored, ubuntu26's 2026-11-15 06:50:21 too (after its window, no result line); alpine323's apk.log; rocky's empty units Never. Then a window with no start not due, the last window with a start kept; a running service keeping the previous value; the forced failures; each value and its colour; failed winning over overdue; the row's place on each family, with and without Restarts; no row without the tool; the main menu's line for failed and overdue, none for a run that worked; the screen's and play's `updates-*` goldens and the main menu's, which change; this listing, held to the real screen.

## 5. Not verified

- What `upgrade-stamp` means: that apt.systemd.daily touches it only when unattended-upgrade succeeds is remembered, not read.
- Whether `apt-daily-upgrade.service` fails when unattended-upgrade does; whether dnf-automatic exits non-zero on a failed transaction.
- What unattended-upgrades' log and apk.log write for a failed run, and apk.log with an unreachable repository; apk-cron's command line; apk.log on apk-tools 2.14.
- What a failed refresh leaves: Ubuntu's `update-success-stamp` margin; anything on Debian.
- Whether the logs write local time: every captured host is UTC.
- The row below 80 columns on a terminal: drawn by the gallery alone.
