# Last Run fixtures (captured)

The lines the Last Run row reads, copied from the lab run of 2026-11-19
(`_support/hardn-audit-2026-10-16/vm-runs/last-run/logs/`, RESULTS.md beside
it), cut to what the readers use. `lastrun_test.go` reads them.

apt, one file a step: `=== stamps` is the step's `ls -l --time-style=full-iso`
lines of `/var/lib/apt/periodic` (upgrade-stamp, update-stamp, Ubuntu's
update-success-stamp), the first listing of the step; then the step's
`systemctl show` of each service, its ActiveState and ExecMainStartTimestamp
lines (the capture printed more properties; the reader asks for these two).

- `deb13-before`: `deb13-vm-01-before.log` (this morning's run worked).
- `deb13-upgrade-fail`: `deb13-vm-04-upgrade-fail.log` (stamp back-dated two
  days, run blocked by dpkg's lock: no log line, stamp left).
- `deb13-upgrade-ok`: `deb13-vm-05-upgrade-ok.log`.
- `deb13-timezone`: `deb13-vm-06-timezone.log` (Europe/Berlin, CET).
- `ubuntu26-before`: `ubuntu26-vm-01-before.log` (apt-daily.service ran at
  09:12 and did not refresh: update-stamp is older).
- `ubuntu26-refresh-ok`, `ubuntu26-refresh-fail`, `ubuntu26-upgrade-fail`,
  `ubuntu26-upgrade-ok`: `ubuntu26-vm-02` to `-05`.

- `ubuntu26-refresh-later`: **written** from `ubuntu26-refresh-fail`, the
  stamps as captured, apt-daily.service's start moved to a later run
  (21:30:00) that was not due and touched no stamp.

Journals, as the reader asks for them (`journalctl -o short-iso --no-pager
-q -n 50 _PID=1 UNIT=<unit>`: systemd's own lines about the unit only,
`probe-journal.log` beside RESULTS.md, systemd 252, 257 and 259). The
captures were `-u` reads; each is cut to its `systemd[1]` lines, which are
what the `_PID=1 UNIT=` read returns:

- `deb13-upgrade.journal`: `deb13-vm-05-upgrade-ok.log`'s
  `journal apt-daily-upgrade.service (last 20)`. Captured in journalctl's
  default format; **converted** to short-iso with the year and the host's
  zone (UTC), the times and messages unchanged (its 2026-11-18 and
  2026-11-19 06:4x lines are as `probe-journal.log` shows them).
- `rocky10-fail.journal`: `rocky10-test-110-10-run-fail.log`: the two
  systemd lines of 21:01:08 from its `(last 25)` journal, **converted** the
  same way, then the `this run` lines as captured (short-iso), cut to
  systemd's.
- `rocky9-fail.journal`: `rocky9-test-113-04-run-ok.log`'s two systemd lines
  of 21:07:53, **converted** (rocky9's journalctl writes the offset
  `+0000`), then `rocky9-test-113-05-run-fail.log`'s `this run` lines as
  captured, cut to systemd's (systemd 252 names the Description alone).
- `ubuntu26-refresh-later.journal`: **written** for
  `ubuntu26-refresh-later`, in systemd 259's form as `probe-journal.log`
  shows it: the 09:12 run that refreshed nothing, the failed refresh of
  20:49:05, and the later start of 21:30:00.

apk.log (`apk-tools` 3.0.8 and 3.0.9 on alpine323):

- `alpine323-cron-fail.apklog`: `alpine323-vm-03-cron-fail.log`'s apk.log
  tail from the `apk add apk-cron` entry: the failed `apk -U upgrade`.
- `alpine323-cron-ok.apklog`: the above, then the self-upgrading run. Its
  first entry's two opening lines are **written**: the 30-line tail cut them;
  the time, 20:53:03, is the sudo log's for that `apk -U upgrade`
  (`captures-after-1/alpine323-vm.log`). Its `Preupgrading:` lines are the
  step's own output, then the tail as captured from
  `Continuing with the main upgrade transaction:`, the
  `--no-self-upgrade` entry cut to two of its 19 upgrades and its `OK:` line.
- `alpine323-manual.apklog`: the above, then `alpine323-vm-05-manual.log`'s
  `apk upgrade -U` entry.
