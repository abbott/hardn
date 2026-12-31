# hardn's output: the JSON document, codes, exit statuses and the audit log

> What hardn reports, to a script and to a person: the JSON document, its codes, the exit statuses and the audit log. Once released, none of it changes but by the rules below.
>
> JSON is written by `hardn system-details --output json` (§1.10), `hardn check --output json` (§1.11), `hardn status --output json` (§1.12) and the operation flags with `--output json` (§5); no other command has `--output`. `hardn system-details --output markdown` is the report to hand over (§8).

## 1. The JSON document

One run writes **exactly one JSON value on stdout**, then a newline; everything for a person (progress, warnings, notices) goes to stderr, so stdout parses whole. The same document, with a `time`, is one line of the audit log (§4). Strings are UTF-8; `<`, `>` and `&` are not escaped; DEL, C1 controls and format characters are, as `\uXXXX`, as stdout may be a terminal, the string's value unchanged. **Arrays are never `null`**: an empty one is `[]`. Optional objects (`result.confirm`, `result.rollback`, `result.boot`, `result.backup`, `result.revert`, `risk`, `config`, `read`, `details`, `check`) are left out when they do not apply.

### 1.1 `schemaVersion` and the rule for bumping it

`schemaVersion` is `1`. **Without** a new version: a field may be added anywhere; a new value may be given to a field this page calls *open* (codes, outcomes, change statuses, stages, steps, risk classes, `host` words), so a script must accept a value it does not know. **With** a new version: anything that would break a script reading version 1: a field removed or renamed, its type or meaning changed, a value of a closed field removed or its meaning changed, a code removed or renamed (§2), an exit status's meaning changed (§3). The codes and statuses are pinned by goldens (`pkg/output/testdata/codes.golden`, `sentinels.golden`, `json/*.json`), so such a change cannot land unseen.

### 1.2 The nine fields

| Field | Type | Meaning |
|---|---|---|
| `schemaVersion` | number | `1` (§1.1) |
| `hardnVersion` | string | the build's version (`main.Version`, set by the release build) |
| `host` | object | the host the run read (§1.3) |
| `mode` | string | `check` (read each control's state, change nothing), `plan` (the dry run: plan, change nothing), `apply` (plan, then apply). The audit log's records of `hardn confirm` and `hardn rollback` have four more, never on stdout: `confirm`, `rollback`, `abandon`, `boot` (§4.1) |
| `result` | object | how the run ended (§1.4) |
| `changes` | array | the plan's changes, in the order an apply runs them (§1.5); `[]` for a check |
| `status` | array | each control's state, for a check (§1.6); `[]` otherwise |
| `findings` | array | what the user should know that stops nothing (§1.7) |
| `errors` | array | each error of the run, with its code (§1.8) |

### 1.3 `host`

The facts hardn detected, in this schema's own words. A fact not established is `"unknown"`.

| Field | Values |
|---|---|
| `hostname` | the host's name; `""` when not read |
| `os.id`, `os.versionId`, `os.codename`, `os.prettyName` | `/etc/os-release`'s `ID`, `VERSION_ID`, `VERSION_CODENAME`, `PRETTY_NAME`, as written there |
| `platform.distro` | `debian`, `ubuntu`, `alpine`, `proxmox`, `rocky`, `almalinux`, `rhel`, `centos` (CentOS Stream), `ol` (Oracle Linux), `other`, `unknown` (open) |
| `platform.version` | the support matrix's key (`13`, `24.04`, `3.24`); `""` when not established |
| `platform.support` | `supported`, `best-effort`, `out-of-scope`, `unlisted`, `unknown` |
| `platform.supportEnds` | the last day of the vendor's free security updates, as hardn's support matrix holds it: a day (`2027-05-01`), or a month (`2027-05`) where the vendor names a month alone, which lasts to its last day; `""` when hardn has no date for the release. It is not counted against the clock: a plan's `PLATFORM_SUPPORT_ENDS` or `PLATFORM_SUPPORT_ENDED` finding is |
| `platform.variant` | for `debian`, a custom distribution that keeps Debian's os-release: `truenas` (every change refused, `PLATFORM_TRUENAS`), `raspios` (Raspberry Pi OS, 64-bit); `""` for none (open) |
| `init` | `systemd`, `openrc`, `unknown` (open) |
| `ssh` | how sshd is started: `ssh.socket`, `ssh.service` (on Rocky Linux, AlmaLinux, RHEL, CentOS Stream and Oracle Linux too, whose unit is `sshd.service`), `openrc`, `unknown` (open) |
| `proxmox.installed`, `container.detected` | `yes`, `no`, `unknown`; with `proxmox.version` (pve-manager's) and `container.manager` |
| `elevation.sudo`, `elevation.doas` | `yes`, `no`, `unknown`; `elevation.sudoFlavor`: `sudo`, `sudo-rs`, `unknown` (open) |

### 1.4 `result`

| Field | Meaning |
|---|---|
| `outcome` | the run in one word (open); each has its exit status (§3): `nothing-to-do` 0, `applied` 0, `awaiting-confirmation` 0, `changes-needed` 3 (a check or a plan found changes to make), `incomplete` 3 (`hardn -r` left a row out, each in `errors[]`: every other change is applied, or there was none to make), `declined` 3 (the user declined them at the confirmation, or quit with `q` or went back with `0` before they were applied: nothing changed), `refused` 1, `failed` 1, `rolled-back` 1 (every change started was undone), `rollback-incomplete` 1 (the rollback did not finish here, another process had the change, or a change was not covered: `result.rollback` says which), `usage-error` 2, `cancelled` 130; and on the records of §4.1 alone, each 0: `confirmed`, `undone`, `abandoned`, `rearmed`. **`cancelled` says nothing of a rollback**: an interrupted apply is rolled back, and `result.rollback.finished` and `result.rollback.command` say whether that finished and how to finish it |
| `exitCode` | the run's exit status, so that the audit log has it too |
| `id` | the change's id (its journal's, its backups' and its revert timer's, `<backupPath>/<id>/`); `""` without a plan |
| `risk` | the plan's risk class: `plain`, `package-install`, `service-restart`, `lockout` (open); `""` without a plan |
| `confirm` | only while a lockout-risk change waits for confirmation: `deadline` (RFC 3339, UTC: when the revert timer fires), `approximate` (true when the timer's own trigger time could not be read and the deadline is the journal's: the timer fires a few seconds after it, 1 to 2 s on Ubuntu 26.04), `via` (the listeners a confirming connection must reach, `address:port`), `command` (`sudo hardn confirm`, `doas hardn confirm` on a host with doas and no sudo), `undo` (`sudo hardn rollback <id>`, doas likewise) |
| `rollback` | only when an apply stopped once its change was journaled, whatever the plan's risk: `finished` (the rollback in this run finished and undid every change started), `byAnotherProcess` (another process had taken the change: the timer's rollback, a `hardn rollback <id>`, a rollback given up, a confirmation; this run undid nothing, and its `ROLLBACK_RUNNING` error says which), `step` (`start`, `window`, `backup`, `journal`, `apply`, `journal-after`, `mark-applied`, `done`), `change` (the change that failed, or at `start` and `window` the one that was next and never started; `""` for the apply's last write), `changeUndone` (true when nothing of the change that failed is left either: it undid its own steps before the rollback, or left the rest to its journaled undo and this rollback finished), `restored` (files put back), `undone` (the inverse steps run, in words), `unjournalled` (§1.4.1; left out when none), `command` (`sudo hardn rollback <id>`, `doas` on a host with doas and no sudo, which finishes a rollback that did not finish; `""` otherwise) |
| `boot` | only when the apply ran the install of hardn's boot unit, before the change was journaled: `installed` (false when the install failed, and nothing was armed), `detail`. It is never rolled back; it removes itself at a boot that finds nothing journaled |
| `backup` | only when an apply applied every change of its plan (`applied`, `incomplete`, `awaiting-confirmation`) and kept a copy of a file first: `dir` (the backup run's directory, `<backupPath>/<id>`), `files` (each file whose content was kept, once, in the order backed up; a path that was not there before is not one), `takenAnyway` (true when a copy was taken with `enableBackups: false`, as the rollback needs it). The human report says the same after "Operation Successful": "Backup of <files> kept in", the directory, and "Backed up anyway: the rollback needs it." when `takenAnyway` |
| `revert` | only on the audit log's records of `hardn confirm` and `hardn rollback` (`<id>`, `--abandon`, `--boot`): who ran it and what it did (§4.1) |

#### 1.4.1 `result.rollback.unjournalled`

A change that ran whose undo the journal did not hold once it had run (its journal after the step could not be written, or another process's rollback took the journal while it ran), so the rollback did not run it: **what it did may be left on the host**, and this is what undoes it, for a person to check and run.

| Field | Meaning |
|---|---|
| `change` | the change's id |
| `undo` | what undoes it, in the order to run: each command as its argv (`ufw delete allow 2020/tcp`), a unit's kept plan as `the <unit> plan's rollback`, another step as its operation and path, then each reload (`reload ssh`) |
| `backups` | the files it wrote, each `path` with its `seq`, the backup in `dir` that restores it |
| `dir` | the change's backup run directory (`<backupPath>/<id>`) |
| `why` | why the journal does not hold it |

### 1.5 `changes[]`

| Field | Meaning |
|---|---|
| `id` | unique in the plan (`ssh.port/files`); `hardn.boot-unit` for the boot unit |
| `control` | the control that planned it; `""` for hardn's own, the boot unit's |
| `summary`, `target` | one line; the file or service it acts on |
| `risk`, `stage` | the risk class (§1.4); the stage it runs in: `boot`, `packages`, `accounts`, `firewall`, `files`, `reload`, `verify` (open), in that order |
| `after` | the changes it runs after |
| `diff` | a unified diff for a file; `""` for none |
| `stateBefore`, `stateAfter` | a setting's or service's state, for a change with no file to diff |
| `commands`, `backups` | the commands it runs; the files backed up before it runs |
| `status` | `planned` (a check's or a plan's), `applied`, `failed` (the change that failed; `result.rollback` says what was undone), `rolled-back` (applied, then undone by the rollback in this run, which finished), `unknown` (applied, but the rollback did not finish here or another process had the change, so whether it still stands is not established), `not-run` (the apply stopped before it started: Ctrl-C, or the confirm window closing, between two changes), `unjournalled` (§1.4.1) (open) |
| `detail` | what it did, or why it failed or did not run |

### 1.6 `status[]`

`control`, `title`, `state` (`configured`, `not-configured`, `partial`, `not-applicable`, `unknown`; open), `detail` and `evidence` (what the state was read from, the effective value rather than the file). A check that failed is `unknown`, with its error in `errors[]`. `control` is the same on every host, `title` may not be: `apparmor.enforce` is titled `SELinux` on Rocky Linux, AlmaLinux, RHEL, CentOS Stream and Oracle Linux, and has its state.

### 1.7 `findings[]`

`code` (§2.2), `detail`, `source` (a file and line, a command; `""` when not known), `control` (whose check or plan found it), `change` (the change it rides on; `""` for a check's). A finding stops nothing.

A check with a risk level (`Run.RiskLevel`) also carries its cross-checks' own findings, after the controls': why a reboot is pending (`REBOOT_*`, the header probe's) and `UPTIME_NO_AUTO_UPDATES`, each with no `control` and no `change`. The level itself, its band and its factors, is in `hardn status`'s document alone (§1.12).

### 1.8 `errors[]`

`code` (§2.1), `message` (the error's text, which may change: match on the code), `control` and `change` (what it is about, when known), `step` (open: the apply's step, as `result.rollback.step`; `boot-unit` for the boot unit's install; `rollback` for the rollback's own error; `""` otherwise), and for a refusal with a report, `why` (why the host is refused) and `fix` (what makes it one hardn can change). An apply that failed gives one entry for its step's error, one for its rollback's error when the rollback did not finish, and one (`CHANGE_UNJOURNALLED`, its message naming what undoes the change, as §1.4.1) for a change the journal did not cover; a refused plan, one per refusal. Each error is there once, however the run's own error wraps it. Quitting (`q`) or going back (`0`) is not an error (`declined`), nor is the non-interactive policy's refusal for a plan with nothing to change (§6). `hardn -r` adds one entry for each row it left out, after the run's own: one skipped, its control refused alone, or one left to the next run (`RUN_AGAIN`). A run that would be `applied` or `nothing-to-do` is then `incomplete`, exit status 3; any other keeps its outcome and exit status, which are the plan's. **Changed after v0.15.0:** a row left out changed neither, and one left to the next run was on stderr alone.

### 1.9 The documents

The goldens are the reference, each a whole document: `pkg/output/testdata/json/check.json` (a check: drift, a finding, a deprecated value; exit 3), `plan.json` (a plan moving SSH to port 2020 on Debian 13, the boot unit first; exit 3), `refused.json` (a host refused with its report, as v0.3.x's listen.conf never took effect; exit 1), `awaiting-confirmation.json` (applied, the deadline approximate; exit 0), `rolled-back.json` (the reload failed, the rollback finished; exit 1) and `unjournalled.json` (from the engine's own run: the journal after a step failed, the change before it rolled back, the change itself with what undoes it; exit 1). The `result` of the one waiting for confirmation:

```json
{
  "outcome": "awaiting-confirmation",
  "exitCode": 0,
  "id": "20261019T120000Z-1a2b3c4d",
  "risk": "lockout",
  "confirm": {
    "deadline": "2026-10-19T12:03:00Z",
    "approximate": true,
    "via": ["0.0.0.0:2020", "[::]:2020"],
    "command": "sudo hardn confirm",
    "undo": "sudo hardn rollback 20261019T120000Z-1a2b3c4d"
  },
  "boot": { "installed": true, "detail": "wrote /etc/systemd/system/hardn-boot.service; enabled it" },
  "backup": {
    "dir": "/var/backups/hardn/20261019T120000Z-1a2b3c4d",
    "files": ["/etc/ssh/sshd_config.d/00-hardn.conf"],
    "takenAnyway": false
  }
}
```

### 1.10 `details`: `hardn system-details`'s form alone

**`hardn system-details --output json` reaches it** (`cmd/hardn/readers.go`). The form is the document of §1, mode `check`, with the nine fields and one more; **every other document but `hardn check`'s (§1.11) and `hardn status`'s (§1.12), and so every other line of the audit log (§4), has the nine alone**. Added as §1.1 allows, so `schemaVersion` stays `1`. Goldens: `pkg/output/testdata/json/details.json` (every section read), `details-unreadable.json` (none).

**Here a `null` is a fact**, where the rest of the document's arrays are never `null`: a section, or one fact of it, that was not read or is not known is `null`. An array read and holding none is `[]`. Each section with anything not read adds one finding, `DETAILS_UNREADABLE`, `detail` `<section> not read`, `source` each thing not read, joined by `, `. It stops nothing: the rest was read, so the exit status stays as it was.

| Field | Type | Meaning |
|---|---|---|
| `kernel` | string or null | `/proc/sys/kernel/osrelease` |
| `uptime` | string or null | as the main menu's header words it: `3 days, 5 hours, 12 minutes` |
| `addresses` | array or null | each global address: `interface`, `family` (`inet`, `inet6`), `address` (with its prefix length, as `ip` prints it) |
| `users` | array or null | uid 1000 and up, but `nobody` and `nfsnobody`: `name`, `tool`: `sudo` or `doas` (open) for the tool whose rules let them run every command as root, `""` for none, `unknown` where that is not established, as where hardn runs as another user and cannot read the rules |
| `cpu` | object or null | `model` (null where `/proc/cpuinfo` has none, as on arm64, untested), `cpus` (logical CPUs), `sockets` (null likewise; none is made up), `load` (the 1, 5 and 15 minute figures as `/proc/loadavg` writes them) |
| `disk` | object or null | `source` and `type` from `/proc/self/mounts`' line for `/` (the device, or on ZFS the dataset), `usedBytes` and `totalBytes`; on ZFS alone, `pool` and `health`: as `zpool` says it (open), or `unknown` where no `zpool` answers, as in an LXC guest on ZFS. The ZFS forms are untested |
| `memory` | object or null | `totalBytes`, and `usedBytes`, what `MemAvailable` leaves; null on a kernel with no `MemAvailable` |
| `logins` | array or null | root, then each listed user, as `lslogins` reports them: hardn reads `/var/log/wtmp` itself where it can, from its end, and one `lslogins` call the rest. `user`, `when` (as `lslogins` prints it), `tty`, `from`, each `""` for none recorded; `unknown: true`, there only then, where nothing is known of the account: `lslogins` had no line for it, or a blank where a source refuses or none holds records. `null` where `lslogins` failed or is not installed, never "no login" |
| `time` | object | the time service and the clock, as the NTP Settings screen reads them: `service` (`chrony`, `systemd-timesyncd`, `busybox ntpd` or `none`; null where hardn could not tell), `running` (null with none, or not read), `clock` (`in sync` or `not in sync`; null where not read), `syncedTo` (the server followed; null for none, and where the service does not say) |
| `tools` | object | fail2ban, AIDE and auditd, which hardn reads and never installs or configures: `fail2ban` (`installed`, `running`, `jails` in fail2ban's order), `aide` (`installed`, `database`, `scheduled`), `auditd` (`installed`, `running`, `rules`, a count); null where not known, and `jails`, `database` and `rules` null without root |

`host.hostname` and `host.os` hold the rest of what the screen shows, but its Listening Ports section, which the JSON form does not carry. A blank `when` with no `unknown` says "none recorded", which sees only logins with a terminal: `ssh host cmd` moves nothing.

### 1.11 `check`: `hardn check`'s form alone

**`hardn check --output json` and `hardn check --accept --output json` reach it** (`cmd/hardn/check.go`; `output.BuildCheck`). The form is the document of §1, mode `check`, with the nine fields and one more, `check`; `changes` and `status` are `[]`. Added as §1.1 allows, so `schemaVersion` stays `1`. Goldens: `pkg/output/testdata/json/drift-same.json`, `drift-differences.json`, `drift-accepted.json`, `drift-no-baseline.json`.

| `result.outcome` | Exit | When |
|---|---|---|
| `nothing-to-do` | 0 | no difference from the baseline |
| `changes-needed` | 3 | at least one difference |
| `applied` | 0 | `--accept` saved the baseline |
| `failed` | 1 | no baseline (`BASELINE_MISSING`), a baseline that is not read (`BASELINE_UNSAFE`, `BASELINE_INVALID`), one of another format (`BASELINE_OTHER_FORMAT`), or any other error: `errors[]` has its code |
| `cancelled` | 130 | interrupted |

| Field | Type | Meaning |
|---|---|---|
| `check.accepted` | bool | the run was `--accept`, and saved `check.baseline`; `false` for an `--accept` that saved nothing |
| `check.baseline` | object or null | the baseline compared with, or just saved: `path`, `format` (the version of the baseline's format, `1`), `saved` (RFC 3339, UTC), `user` (who saved it: the user who ran hardn through sudo or doas, `root` otherwise; the environment's word, as `result.revert.user`), `hardnVersion` (the hardn that saved it). `null` where none was read or saved |
| `check.differences` | array | each difference, in the order of the facts below, a set's items removed first, then added, each sorted, then the ufw rules' order; `[]` for none, and for `--accept` |

Each difference:

| Field | Meaning |
|---|---|
| `fact` | the fact's id (below); open |
| `change` | `changed` (a value, or whether the fact is established), `added` or `removed` (an item of a set); open |
| `was`, `is` | what the baseline has and what the host has now. **`null` is "not established"**, as in `details`. For `added`, `was` is `""`; for `removed`, `is` is `""`. A set established on one side alone is one `changed` difference, its items joined by `, `. The same ufw rules in another order are one `changed` difference of `firewall.rules`: the rules both sides have, in each order, joined by `, ` |

The facts. A value's text and an item's form are part of the baseline's format: they change only with a new `format`.

| `fact` | Kind | Value or item |
|---|---|---|
| `users.admins` | set | each account a tool (`sudo`, `doas`) lets run every command as root, by name; `<name> (not established)` where a rule hardn does not read may |
| `users.uid0` | set | each account with uid 0 |
| `users.keys` | set | `<account> <key type> <fingerprint>` for each key of every account in the files sshd reads; `<account> <file> (not established)` for a file that is there and not read |
| `users.emptyPasswords` | set | each account whose password field is empty |
| `ssh.rootLogin` | value | `yes`, `no`, `prohibit-password`, `forced-commands-only` |
| `ssh.passwordLogin` | value | `yes`, `no`: whether a password logs in, as the SSH screen reads it |
| `ssh.ports`, `ssh.listeners`, `ssh.allowUsers` | value | sshd's ports, listeners and `AllowUsers`, sorted, joined by `, `; `""` for none |
| `firewall.state` | value | `on`, `off`, `not installed` |
| `firewall.incoming` | value | ufw's default incoming policy (`deny`, `reject`, `allow`); firewalld's `default zone <name>`; pve-firewall's `policy_in` in lower case |
| `firewall.boot` | value | `yes`, `no` |
| `firewall.rules` | set | each saved ufw rule, in ufw's order, which is compared too: the first rule that matches applies (`allow in 8080/tcp`, `limit in 22/tcp (IPv6)`, `allow in 22/tcp from 192.0.2.7 on eth0`); for firewalld, `zone <name>: <kind> <value>` for each target, interface, source, service, port and forward |
| `firewall.ports` | set | `<port>/<proto>` for each listening port the firewall lets in from outside, or does not filter; `<port>/<proto> (not established)` where that is not established. Never a port on loopback alone |
| `dns.nameservers` | value | not read while DNS support is off: kept in the baseline as not established, and never compared |
| `updates.auto` | value | `on`, `off`, `not applicable` (Proxmox VE) |
| `logs.servers` | set | `<address>:<port> <UDP, TCP or TLS>` for each syslog server the host forwards to, hardn's or not (`192.0.2.51:514 TCP`); none on a host with journald alone. Connections are not compared |
| `time.servers` | set | each NTP server the time service uses, as NTP Settings words it: its name, then where it is set but for the service's own files (`2.debian.pool.ntp.org`, `192.0.2.10 by hardn`, `192.0.2.1 from DHCP`, `ntp.ubuntu.com built in`, `192.0.2.20 in site.sources`); none with no time service, or in a container. The clock's state is not compared |
| `system.preload` | set | each library `/etc/ld.so.preload` names, which every program loads first; none with no file |

**A fact not compared** is a finding, `CHECK_NOT_COMPARED`, `source` the fact's id, `detail` why: the listening ports on a host with no `ss` (`ss is not installed`), or on one that has it against a baseline saved without (`the baseline was saved without ss`; `--accept` saves one with them); or a fact the baseline does not have, saved before hardn read it (`not in the baseline yet; hardn check --accept adds it`). It is no difference and changes no exit status.

A document with two differences, its `check`:

```json
{
  "accepted": false,
  "baseline": {
    "path": "/var/lib/hardn/baseline.json",
    "format": 1,
    "saved": "2026-11-13T10:00:00Z",
    "user": "george",
    "hardnVersion": "0.10.0"
  },
  "differences": [
    { "fact": "ssh.passwordLogin", "change": "changed", "was": "no", "is": "yes" },
    { "fact": "firewall.rules", "change": "added", "was": "", "is": "allow in 8080/tcp" }
  ]
}
```

### 1.12 `risk`, `config` and `read`: `hardn status`'s form alone

**`hardn status --output json` reaches it** (`cmd/hardn/statuscmd.go`; `output.BuildStatus`). The form is the document of §1, mode `check`: `status` and `findings` filled from the main menu's status checks, `details` as in §1.10, and three fields of its own, `risk`, `config` and `read`. As root, with a baseline saved by `hardn check --accept`, it has `check` too, as in §1.11. Added as §1.1 allows, so `schemaVersion` stays `1`. Goldens: `pkg/output/testdata/json/status-root.json` (as root, one difference from the baseline), `status-user.json` (as a user other than root, no hardn.yml).

**`result.outcome` is `nothing-to-do` and `exitCode` `0` whatever the host's state**: `hardn status` reports and gates nothing. `status[]` and `risk` say how the host stands; `hardn check` is the command that exits non-zero.

**As a user other than root, `read.root` is `false` and the level is not the host's**: each row only root reads is `unknown`, which the level counts as not configured, so a hardened host can read `critical`. hardn says so on stderr ("Not root: what only root can read shows Unknown."). A program should take `risk` and `status[]` as the host's only where `read.root` is `true`.

| Field | Type | Meaning |
|---|---|---|
| `risk.band` | string | the main menu's level: `critical`, `high`, `moderate`, `low`, `minimal`, `unknown` (open) |
| `risk.score` | number | the points the host earns of 100, in whole points, rounded down |
| `risk.forced`, `risk.bypass` | bool | what makes the band `critical` whatever the score: a firewall that refuses SSH, and anyone able to log in with a long password |
| `risk.factors` | array | what explains the level, in the main menu's order: `kind` (open: `lockout-at-start`, `unknown`, `second-root`, `ssh-unchecked`, `updates-open`, `reboot`, `uptime`, `no-password`, `password-bypass`, `sshd-unfixed`, `fix-unknown`, `sshd-unfixed-latent`, `empty-password`), `control` (the row it is under; `""` for the pending reboot), `detail` (the main menu's line, which may change: match on `kind`; for the pending reboot, `Reboot pending`, or `Pending reboot status unknown` for a reboot status hardn can't read on every start; one it can't read once has no factor), `established` (a fact hardn established, not one it couldn't) |
| `config.path` | string | the hardn.yml read; the file `-f` or `HARDN_CONFIG` names where it isn't there; `""` with none |
| `config.found` | string | how it was found, as `hardn config` says it: `-f`, `HARDN_CONFIG`, `search path`; `not found` where `-f` or `HARDN_CONFIG` names a file that isn't there; `none` where no file is on the search path. With the last two, hardn uses its defaults |
| `config.values` | object | each key hardn reads, as hardn.yml names it, with the value hardn uses: the keys `hardn config` lists, not those it lists as not used (and, while DNS support is off, not `configureDns` or `nameservers`). Keys are sorted |
| `read.time` | string | when the host was read (RFC 3339, UTC, to the second) |
| `read.user` | string | the account hardn ran as (`root` under sudo or doas); `""` where not known |
| `read.root` | bool | hardn ran as root. Otherwise what only root reads is `unknown`, and the baseline is not compared |

`config.values`' types: numbers for `sshPort`; bools for `enableUfwSshPolicy`, `enableAutoUpdates`, `kernel`, `enableBackups`, `dryRun` (the file's, not the session's) and `checkReleases`; strings for `backupPath`, `confirmTimeout` (`3m` where the file sets none) and `statusGroup` (`""` where the file names none); arrays of strings for `sshListenAddress`, `sshAllowedUsers`, `ufwTrustedInterfaces` and `ntpServers`. `permitRootLogin` is what hardn.yml asks (the deprecated `disableRootSSH: true` as `"no"`), `null` where it asks nothing. `users` are the users hardn creates, the deprecated `username`, `sshKeys` and `adminNoPassword` as one where `users` lists none, each `name`, `sshKeys`, `adminNoPassword`; `ufwAppProfiles` each `name`, `title`, `description`, `ports`, `interface`; `syslogServers` each `server`, `port`, `protocol`, `caFile`. An item's field the file leaves out is its zero value, which hardn reads as the default (`port` `0`: the protocol's; `protocol` `""`: `tcp`). hardn.yml holds no secret: its SSH keys are public keys.

**Where the baseline is not compared**, `check` is left out and a finding, `CHECK_NOT_RUN`, `source` the baseline's path, says why in `detail`: `not root`; or, as root, the baseline's refusal with its code, `no baseline (BASELINE_MISSING)`, `the baseline is not root's alone (BASELINE_UNSAFE)`, `the baseline is not one hardn wrote (BASELINE_INVALID)`, `the baseline is of another version of its format (BASELINE_OTHER_FORMAT)`, or another error with its code. It is never an error: the exit status stays `0`. A fact not compared is `CHECK_NOT_COMPARED`, as in §1.11.

The text form (no `--output`) is not a contract: the main menu's host block, its level with its gloss, and each row with its factors under it.

```json
"risk": {
  "band": "high", "score": 40, "forced": false, "bypass": false,
  "factors": [
    { "kind": "second-root", "control": "users.admin", "detail": "Second root account", "established": true },
    { "kind": "reboot", "control": "", "detail": "Reboot pending", "established": true }
  ]
},
"config": { "path": "/etc/hardn/hardn.yml", "found": "search path", "values": { "permitRootLogin": "no", "sshPort": 2020, "...": "..." } },
"read": { "time": "2026-10-20T12:30:01Z", "user": "root", "root": true }
```

**`hardn status --save`** writes the same document, as root prints it, to `/var/lib/hardn-status/status.json` (`output.SaveStatus`), by rename, so a reader never sees half of one. The file is 0640 and its directory 0750, root's and the group hardn.yml's `statusGroup` names (root's group without it), set again on each save. It still prints what it prints without `--save`. A user other than root is refused, exit 1. A `statusGroup` the host has no group of, or a save that fails, is said on stderr, exit 1, with nothing on stdout. A program reads the file as a member of the group, with no root: `read.time` says how old it is.

## 2. Codes

Every code is SCREAMING_SNAKE, stable once released, and never reused for another meaning. A script matches codes, never messages. Codes are open: a new release may add codes, and an error it did not have a name for before may get one; an error hardn does not know by name is `UNCLASSIFIED_ERROR`, with its message.

**How an error gets its code.** The registry is one ordered list (`pkg/output/codes.go`); an error takes the first entry that matches it by `errors.Is` or `errors.As`, so the more specific comes first: the engine's change kinds' refusals before the primitive refusals they wrap (the refusal of a v0.3.x listen.conf that never took effect is `SSH_LISTEN_CONF_NOT_IN_EFFECT`, not `RELOAD_RESTORED_LISTENERS`; `/run/sshd` is `SSHD_ENV_NO_RUNDIR` from either); a typed error told apart by a field before the sentinel it matches (each of `hardn rollback --abandon`'s refusals by its kind, not as `NOTHING_PENDING`, whose words are about confirming; the run lock and the journal lock before `LOCKED`); a sentinel that wraps another before it (`SYMLINK_IN_UNSAFE_DIRECTORY` before `SYMLINK_REFUSED`, `DNS_NO_NAMESERVERS` before `DNS_INVALID`); the engine's before the primitives' errors it wraps; the standard library's, and the engine's wrappers of a whole plan or apply (`CHANGE_UNJOURNALLED`, `ROLLED_BACK`, `PLAN_REFUSED`), last. An interruption anywhere in an error is `CANCELLED`. An apply's error takes its step's code.

The *Exit* column is the status an error of the code gives a run (§3).

### 2.1 Error codes, in precedence order

| Code | Exit | Meaning |
|---|---|---|
| `CANCELLED` | 130 | interrupted: Ctrl-C, SIGTERM or a hangup, or a prompt aborted (Ctrl-C, the end of the input) |
| `SSH_LISTEN_CONF_NOT_IN_EFFECT` | 1 | v0.3.x's listen.conf never took effect: refused, with a report |
| `SSHD_ENV_NO_RUNDIR` | 1 | sshd -T cannot run: its privilege separation directory (/run/sshd) is missing or not root's alone |
| `SSH_SETTINGS_NOT_READ` | 1 | sshd's settings are not read, so no SSH change is planned (the SSH screen's refusals, `sshchange.Err*`) |
| `SSH_SESSION_NOT_LOGGED` | 1 | the session's login is not in sshd's log, so nothing that closes a way in is planned |
| `SSH_ROOT_SESSION` | 1 | the session is root's own SSH login |
| `SSH_NO_ADMIN_LOGIN` | 1 | no admin could log in over SSH and become root afterwards |
| `SSH_PASSWORD_SESSION` | 1 | the session logged in with a password |
| `SSH_ADMIN_PASSWORD_ONLY` | 1 | an admin with a password and no key would lose SSH login |
| `SSH_MATCH_LETS_MORE` | 1 | a Match block lets more in than hardn's setting |
| `SSH_PVE_ROOT_KEY_ONLY` | 1 | root stays key-only on Proxmox VE |
| `SSH_PVE_ROOT_PASSWORD_SESSION` | 1 | the session is root's own SSH login, by password |
| `SSH_ROOT_PASSWORD_SESSION` | 1 | the session is root's own SSH login, by password or where root can't log in by key alone, which root key-only would close |
| `SSH_PVE_NO_ROOT_KEY` | 1 | root could not log in by key afterwards |
| `SSH_PORT_SOURCE_RESTRICTED` | 1 | ufw lets the SSH port in from some sources alone, by a rule hardn can't copy to a new port |
| `SSH_PORT_SESSION_SOURCE` | 1 | ufw's rules for the SSH port, carried to a new port, would not let this session's address in, or it is not read |
| `SSH_USERS_SET_ELSEWHERE` | 1 | AllowUsers or DenyUsers is set in sshd_config, another drop-in or a Match block: hardn changes its own line alone (Allowed Users) |
| `SSH_USERS_GROUPS_SET` | 1 | AllowGroups or DenyGroups is set, so hardn does not change the allowed users |
| `SSH_USERS_PATTERN` | 1 | AllowUsers in 00-hardn.conf holds an entry that is no plain name |
| `SSH_USERS_NAME` | 1 | the name asked for is no plain account name |
| `SSH_USER_DENIED` | 1 | the user is in DenyUsers |
| `SSH_USERS_SESSION_LEFT_OUT` | 1 | the session's user would be left out of the allowed users |
| `SSH_PVE_ROOT_KEPT` | 1 | root stays in the allowed users on Proxmox VE |
| `SSH_LISTEN_SESSION_UNREAD` | 1 | the address this session came in through is not read, so sshd's listen address is not changed |
| `SSH_LISTEN_SESSION_ADDRESS` | 1 | sshd would stop listening on the address this session came in through |
| `SSH_LISTEN_ADDRESSES_UNREAD` | 1 | the host's addresses are not read, so sshd's listen address is not changed |
| `SSH_LISTEN_NOT_ON_HOST` | 1 | an address sshd would listen on is not an address of this host |
| `SSH_LISTEN_SET_ELSEWHERE` | 1 | ListenAddress is set in sshd_config, another drop-in or a Match block: hardn changes its own lines alone |
| `SSH_LISTEN_OWN_PORT` | 1 | a ListenAddress line of 00-hardn.conf has a port of its own, and replacing it would change the ports sshd listens on |
| `SSH_LISTEN_ADDRESS_FAMILY` | 1 | the address is of a family sshd's AddressFamily leaves out |
| `SSH_PVE_LISTEN_KEPT` | 1 | sshd's listen address is not changed on Proxmox VE |
| `SSH_LISTENERS_UNKNOWN` | 1 | the addresses sshd listens on are not established, so the listen address is not changed |
| `SSH_UPGRADE_UNKNOWN` | 1 | whether openssh-server has the fix for CVE-2026-123158 is not established |
| `SSH_PASSWORDS_UNFIXED` | 1 | password login would open sshd's unfixed CVE-2026-123158 |
| `SSHD_NO_WRITE_STRATEGY` | 1 | no write strategy for this sshd_config |
| `SSH_MIGRATE_FIRST` | 1 | legacy hardn SSH files: migrate them first |
| `SSH_PORT_NO_NEW_LISTENER` | 1 | the port change adds no listener |
| `SSHD_CHANGE_NOT_IN_EFFECT` | 1 | sshd does not show the change |
| `SSHD_FILE_CHANGED` | 1 | a file the SSH change writes is not as the plan read it |
| `PVE_ROOT_LOGIN_NOT_KEPT` | 1 | the cluster's root SSH login by key would not be kept |
| `SSH_CLEANUP_SESSION_NOT_KEPT` | 1 | the clean-up's session is not connected to a port it keeps (`hardn confirm`'s clean-up) |
| `UPDATES_DNF_CONF` | 1 | on Rocky Linux, AlmaLinux, RHEL, CentOS Stream and Oracle Linux, /etc/dnf/automatic.conf isn't in a form hardn reads or edits: no [commands], upgrade_type, apply_updates or reboot twice there or in another case, or a value dnf doesn't take; missing; or there before dnf-automatic is installed |
| `UPDATES_NOT_READ` | 1 | how updates run is not read, so no change is planned (the Auto Updates screen's refusals, `updates.Err*`) |
| `UPDATES_PERIODIC_OFF` | 1 | APT::Periodic::Enable turns apt's daily jobs off |
| `UPDATES_TIMER_OFF` | 1 | an apt timer is off |
| `UPDATES_JOB_MASKED` | 1 | an apt daily service is masked |
| `UPDATES_JOB_MISSING` | 1 | an apt daily service is missing |
| `UPDATES_NO_ORIGINS` | 1 | unattended-upgrades allows no origin |
| `UPDATES_PROXMOX` | 1 | hardn does not change updates on Proxmox VE |
| `UPDATES_OTHER_PACKAGES` | 1 | the package change would change other packages |
| `UPDATES_NOT_IN_REPOS` | 1 | unattended-upgrades is not in apt's package lists |
| `UPDATES_NOT_IN_EFFECT` | 1 | the update setting does not read back as changed |
| `UPDATES_RECORD_UNREADABLE` | 1 | hardn's record of the updates it turned on cannot be read |
| `UPDATES_CHANGED_SINCE` | 1 | a file hardn left changed since |
| `UPDATES_NOTHING_TO_UNDO` | 1 | hardn did not turn updates on |
| `UPDATES_STAY_ON` | 1 | another file keeps updates on without hardn's |
| `SYSLOG_NO_SERVER` | 1 | hardn.yml names no syslog server (the Syslog Settings screen's refusals, `logforward.Err*`) |
| `SYSLOG_BAD_SERVER` | 1 | hardn.yml's syslogServers is not valid: one entry, more than four servers, a server twice, or a block with no `server`. The words say which |
| `SYSLOG_NOT_READ` | 1 | the logger's settings are not read, so no change is planned |
| `SYSLOG_SET_OUTSIDE` | 1 | log forwarding is set outside hardn |
| `SYSLOG_UDP_ONLY` | 1 | busybox syslogd forwards over UDP only |
| `SYSLOG_NO_CA_FILE` | 1 | the CA file is not a file on the host |
| `SYSLOG_NO_INIT` | 1 | the logger's service is not one hardn restarts here |
| `SYSLOG_CHECK_FAILED` | 1 | rsyslogd refuses its settings with hardn's file; the file is put back |
| `SYSLOG_NOTHING_TO_STOP` | 1 | hardn did not set log forwarding |
| `SYSLOG_CHANGED_SINCE` | 1 | the logger's settings changed since the plan |
| `NTP_NO_SERVERS` | 1 | hardn.yml names no time servers (the NTP Settings screen's refusals, `timesync.Err*`) |
| `NTP_BAD_SERVERS` | 1 | hardn.yml's ntpServers is not valid |
| `NTP_NOT_READ` | 1 | the time service's settings are not read, so no change is planned |
| `NTP_SET_OUTSIDE` | 1 | time servers are set outside hardn |
| `NTP_NO_SERVICE` | 1 | no time service is running |
| `NTP_CONTAINER` | 1 | a container's host keeps the time |
| `NTP_NOTHING_TO_REMOVE` | 1 | hardn did not set time servers |
| `NTP_CHANGED_SINCE` | 1 | the time service's settings changed since the plan |
| `KERNEL_NOT_READ` | 1 | the kernel's settings are not read, so no change is planned (the Kernel Settings screen's refusals, `kernelsettings.Err*`) |
| `KERNEL_FILE_NOT_HARDNS` | 1 | a file that is not hardn's is where hardn's kernel settings go |
| `KERNEL_NO_SYSCTL` | 1 | the host has no sysctl |
| `KERNEL_CONTAINER` | 1 | a container's kernel is its host's |
| `KERNEL_NOTHING_TO_REMOVE` | 1 | hardn set no kernel settings |
| `KERNEL_CHANGED_SINCE` | 1 | hardn's kernel settings file changed since the plan |
| `KERNEL_NOT_SET` | 1 | a kernel setting did not take its value; the change is rolled back |
| `CONFIG_CHANGED` | 1 | hardn.yml changed since it was read: saving would undo what changed it (the save of hardn.yml, `config.Save`) |
| `CONFIRM_WINDOW_CLOSING` | 1 | the confirm window is closing |
| `BOOT_UNIT_NOT_INSTALLED` | 1 | the boot unit was not installed, so nothing is armed |
| `PLATFORM_TRUENAS` | 1 | TrueNAS: hardn refuses every change, which TrueNAS's web UI makes |
| `PLATFORM_UNSUPPORTED` | 1 | no changes on a platform outside the support matrix |
| `ENGINE_CHANGE_INVALID` | 1 | change not valid |
| `ENGINE_ORDER` | 1 | changes cannot be ordered |
| `ENGINE_CONFLICT` | 1 | two changes of the plan act on the same thing |
| `PLAN_CHANGED` | 1 | the host changed since the plan was made; plan again |
| `PLAN_USED` | 1 | the plan was applied already; plan again |
| `CONTROL_NOT_MIGRATED` | 1 | the control only checks the host; its changes are not planned yet (a check-only control's plan, refused) |
| `CONFIRMATION_REQUIRED` | 2 | applying changes without a terminal needs an explicit yes |
| `RUN_AGAIN` | 1 | a `hardn -r` row left to the next run, as it waits for what this one changed: run `hardn -r` again (the run's own exit status is 3) |
| `USAGE` | 2 | a usage error: bad flags or configuration |
| `AUDIT_DIR_UNSAFE` | 1 | the audit log's directory is not root's alone |
| `CONFIG_NOT_LOADED` | 1 | the configuration was not loaded from a file |
| `CONFIG_FILE_INVALID` | 1 | hardn.yml does not decode as the configuration (`config.Read`) |
| `CONFIG_NOT_EDITABLE` | 1 | hardn.yml cannot be edited in place: among others, several documents, an anchor or alias on a setting to change, a merge (`<<`), a comment inside brackets (`config.Edit`) |
| `CONFIG_EDIT_UNSAFE` | 1 | the edited hardn.yml would not read back as the configuration to save, so nothing is written (`config.Edit`) |
| `CONFIG_ALLOWED_USERS_INVALID` | 1 | hardn.yml's `sshAllowedUsers` has an entry that is no plain account name, or one named twice: Run All's Allowed Users row is refused |
| `RUN_LOCK_HELD` | 1 | another hardn holds the run lock: an apply, or hardn rollback --boot |
| `JOURNAL_LOCK_HELD` | 1 | another hardn has held the journal lock past its wait |
| `ABANDON_OTHER_ROLLBACK_RUNNING` | 1 | nothing given up: another change's rollback runs now |
| `ABANDON_OTHER_ROLLBACK_UNFINISHED` | 1 | nothing given up: another change's rollback has not finished |
| `ABANDON_NOT_STARTED` | 1 | nothing given up: the change is journaled and its rollback has not started |
| `ABANDON_OTHER_PENDING` | 1 | nothing given up: another change is journaled |
| `ABANDON_GIVEN_UP` | 1 | nothing given up: the change's rollback was given up already |
| `ABANDON_ROLLED_BACK` | 1 | nothing given up: the timer rolled the change back |
| `ABANDON_NOT_JOURNALLED` | 1 | nothing given up: the change is not journaled |
| `CHANGE_ROLLBACK_GIVEN_UP` | 1 | nothing to confirm: the change was not confirmed in time, and its rollback did not finish and was given up |
| `CHANGE_ROLLED_BACK` | 1 | nothing to confirm: the change was not confirmed in time and was rolled back |
| `CONFIRM_TIMEOUT_INVALID` | 2 | the confirm timeout is not accepted (confirmTimeout: a duration of at least 60 s) |
| `CHANGE_ID_INVALID` | 2 | not a change id |
| `BASELINE_MISSING` | 1 | hardn check has no baseline to compare with: none was saved with hardn check --accept |
| `BASELINE_UNSAFE` | 1 | hardn check's baseline, or a directory above it, can be changed by a user other than root, or is no regular file: it is not read |
| `BASELINE_OTHER_FORMAT` | 1 | hardn check's baseline is of another version of its format: it is not compared |
| `BASELINE_INVALID` | 1 | hardn check's baseline is not one hardn wrote: too large, not its JSON, or facts not in their form |
| `JOURNAL_INVALID` | 1 | the change journal is not valid |
| `JOURNAL_UNSAFE` | 1 | the change journal, the run directory, or a directory above them, can be changed by a user other than root |
| `RECORD_INVALID` | 1 | hardn's record of what it changed for a control is not valid |
| `CHANGE_PENDING` | 1 | a change is already journaled |
| `NOTHING_PENDING` | 1 | no change is waiting for confirmation |
| `NOT_CONFIRMABLE` | 1 | the journaled change is not waiting for confirmation |
| `ROLLBACK_RUNNING` | 1 | a rollback of the change has started |
| `CONFIRM_SAME_SESSION` | 1 | this is the SSH connection that applied the change |
| `CONFIRM_OLD_CONNECTION` | 1 | this SSH connection was open before the change was applied |
| `CONFIRM_LOCAL_CONNECTION` | 1 | this SSH connection comes from the host itself |
| `NO_LOGIN` | 1 | nobody is logged in to confirm a change that could lock you out, as at a first boot, from a service or from cron (in `hardn -r` the row is skipped, and the run's exit status is 3) |
| `SESSION_UNKNOWN` | 1 | this session's SSH connection is not established |
| `CONFIRM_WRONG_LISTENER` | 1 | this connection did not reach a listener the change added |
| `CHANGE_APPLIED_ALREADY` | 1 | the change is applied already |
| `REVERT_NO_TIMER` | 1 | no revert timer for this init system |
| `SELINUX_HARDN_NOT_RUNNABLE` | 1 | where SELinux enforces, hardn's binary is not of type `bin_t`, so systemd would not run it for the revert timer: install it in `/usr/local/bin` with `install`, or `restorecon -v` it there |
| `SELINUX_MISLABELED` | 1 | on Rocky Linux, AlmaLinux, RHEL, CentOS Stream and Oracle Linux where SELinux enforces, a file sshd rereads, a file it links to, or a host key is labeled otherwise than its policy: `restorecon -v` puts the policy's label back |
| `SELINUX_NO_SEMANAGE` | 1 | SELinux is on and `semanage` (policycoreutils-python-utils) isn't installed, so a new SSH port can't be labeled for sshd |
| `SELINUX_PORT_TAKEN` | 1 | SELinux's policy gives the new SSH port to another service by name |
| `FIREWALLD_NO_SSH_PATH` | 1 | firewalld runs and no zone lets the current SSH port through by its ports or services, so hardn can't plan the new one's way through |
| `FIREWALLD_STOPPED` | 1 | firewalld is stopped and starts at boot, so hardn can't read what it will let through then: start it or disable it |
| `FIREWALLD_NOT_LET_THROUGH` | 1 | after hardn's steps a zone still doesn't let an SSH port through: a port change's new port, or Enable's after the start |
| `FIREWALLD_UNKNOWN` | 1 | firewalld's state, or what a zone lets through, is not established |
| `FIREWALLD_FAILED` | 1 | firewalld.service failed, and its rules may still be loaded: see journalctl -u firewalld, fix it, then run systemctl reset-failed firewalld.service |
| `FIREWALLD_OTHER_FIREWALL` | 1 | ufw is installed, or another firewall unit (iptables, ip6tables, ebtables, ipset, nftables, ufw) is active or starts at boot, so hardn won't install or enable firewalld beside it |
| `FIREWALLD_NO_CLEANUP` | 1 | firewalld's CleanupOnExit is off, so stopping it leaves its rules loaded and neither Disable nor Enable's undo would turn it off |
| `FIREWALLD_BOOT_BLOCKED` | 1 | firewalld's service is masked, so Enable can't start it, and Install leaves a mask it didn't make |
| `FIREWALLD_BOOT_UNKNOWN` | 1 | systemctl is-enabled firewalld.service says something other than enabled or disabled |
| `FIREWALLD_ZONE_NO_SSH` | 1 | a firewalld zone other than the default that will hold an interface or a source (a zone file's binding, NetworkManager's connection.zone) doesn't let an SSH port through |
| `FIREWALLD_NOT_READY` | 1 | firewalld didn't reach running within a minute of Enable's start; the change is rolled back |
| `FIREWALLD_NOT_INSTALLED` | 1 | Enable on a host without firewalld: install it first |
| `FIREWALLD_NOT_AT_BOOT` | 1 | firewalld runs and doesn't start at boot; hardn won't enable it at boot, since a confirmation can't test what its saved configuration starts after a restart: Disable, then Enable |
| `HARDN_EXECUTABLE_UNSAFE` | 1 | not safe to run as root from the timer |
| `JOURNAL_CLAIM_RACE` | 1 | the journal changed while it was being claimed |
| `ROLLBACK_INCOMPLETE` | 1 | the rollback did not finish |
| `PLAN_ROLLBACK_UNREGISTERED` | 1 | no rollback is registered for the unit of this plan |
| `BOOT_UNIT_NOT_AS_PLANNED` | 1 | the boot unit is not as planned |
| `LOCK_UNAVAILABLE` | 1 | a lock cannot be taken: its directory is not root's alone, the file is not a regular file, or the disk is full |
| `PLAN_INVALID` | 1 | not a plan its unit's rollback accepts |
| `SSHD_CONFIG_INVALID` | 1 | sshd rejects the configuration |
| `SSHD_ENV_NO_HOSTKEYS` | 1 | sshd -t or -T loaded no host key: none made yet, the configuration's HostKey files missing, or run without root |
| `SSHD_ENV_NO_PRIVSEP_USER` | 1 | sshd's privilege separation user does not exist |
| `SSHD_ENVIRONMENT` | 1 | sshd cannot check the configuration on this host |
| `SSHD_UNEXPECTED` | 1 | unexpected sshd result |
| `SSHD_INCLUDE_UNSUPPORTED` | 1 | an Include the validation copy cannot reproduce |
| `SSHD_DROPIN_NOT_INCLUDED` | 1 | sshd_config does not Include sshd_config.d |
| `SSHD_CONFIG_NOT_REGULAR` | 1 | an sshd configuration file is not a regular file |
| `SSHD_LOGIN_NOT_LOGGED` | 1 | sshd's log has no login for this session (`sshd.ReadAccepted`) |
| `SSH_MIGRATE_INCLUDE_OTHER` | 1 | sshd_config's first directive is not the stock Include, so hardn has no place for its settings |
| `SSH_MIGRATE_NOT_ESTABLISHED` | 1 | the configuration's login paths are not established |
| `SSH_MIGRATE_FEWER_LOGIN_PATHS` | 1 | fewer working login paths than the installed configuration |
| `SSH_MIGRATE_LISTENER_OVERLAP` | 1 | listeners that cannot be bound together |
| `SSH_MIGRATE_CHANGED` | 1 | a legacy SSH file changed since the migration was planned |
| `RELOAD_MODE_UNKNOWN` | 1 | how sshd is started is not established |
| `RELOAD_NO_GENERATOR` | 1 | ssh.socket's listeners are not derived from sshd_config |
| `RELOAD_SOCKET_DROPIN` | 1 | a drop-in overrides the ssh.socket listeners sshd_config sets |
| `RELOAD_LISTENERS_UNKNOWN` | 1 | the listeners before or after the change are not established |
| `RELOAD_DROPS_LISTENER` | 1 | the change drops a listener before it is confirmed |
| `RELOAD_ADDS_LISTENER` | 1 | a confirmed change adds a listener |
| `RELOAD_NOT_ADDRESSES` | 1 | a change that may drop addresses sets another listener keyword than ListenAddress, or moves a port |
| `RELOAD_FLAVOUR_SWITCH` | 1 | the change may switch the sshd binary OpenRC runs |
| `RELOAD_UNIT_STATE_UNKNOWN` | 1 | the unit's state is not established |
| `RELOAD_UNIT_DOWN` | 1 | the unit is not up after the step |
| `RELOAD_LISTENER_IN_USE` | 1 | a listener the change adds is already bound |
| `RELOAD_SOCKET_CONFIG` | 1 | ssh.socket is not configured for every listener |
| `RELOAD_NOT_BOUND` | 1 | not every listener is bound |
| `RELOAD_RESTORED_LISTENERS` | 1 | the restored ssh.socket drop-ins do not give the socket the listeners it had |
| `RELOAD_NOT_IN_EFFECT` | 1 | the configured listeners are not the ones in effect |
| `RELOAD_OPENRC_CONFD` | 1 | conf.d sets the sshd binary, configuration file or arguments |
| `RELOAD_SYSCONFIG_OPTIONS` | 1 | sysconfig sets sshd's arguments: `/etc/sysconfig/sshd`'s `OPTIONS` on Rocky Linux, AlmaLinux, RHEL, CentOS Stream and Oracle Linux |
| `FIREWALL_SS_NOT_INSTALLED` | 1 | ss is not installed, so which ports SSH uses is not established and the firewall is not enabled |
| `FIREWALL_SS_FAILED` | 1 | ss failed, so which ports SSH uses is not established and the firewall is not enabled |
| `FIREWALL_SSH_NOT_IN_EFFECT` | 1 | a listener sshd is configured for is not bound, so the firewall is not enabled |
| `FIREWALL_SSH_REFUSED` | 1 | ufw refuses an SSH listener, and hardn changes no rule it finds |
| `FIREWALL_BOOT_UNKNOWN` | 1 | whether ufw starts at boot is not established |
| `FIREWALL_BOOT_BLOCKED` | 1 | ufw's service is masked or missing |
| `UFW_ROLLBACK_FAILED` | 1 | an undo of ufw's rules failed; those after it did not run |
| `UFW_NOT_APPLICABLE` | 1 | ufw is not used on Proxmox VE: pve-firewall manages its packet filter |
| `FIREWALL_EL_READ_ONLY` | 1 | on Rocky Linux, AlmaLinux, RHEL, CentOS Stream and Oracle Linux, which use firewalld (the refusal names the host's own): ufw's profiles and trusted interfaces aren't applied, and `-w` doesn't configure the firewall |
| `DNS_EL_READ_ONLY` | 1 | hardn doesn't change DNS on Rocky Linux, AlmaLinux, RHEL, CentOS Stream or Oracle Linux yet; the refusal names the host's own, what its read finds manages /etc/resolv.conf there, and how to set the nameservers by hand |
| `UFW_PROXMOX_UNKNOWN` | 1 | ufw: whether the host runs Proxmox VE (no ufw there) is not established |
| `UFW_NOT_INSTALLED` | 1 | ufw is not installed |
| `UFW_LISTENERS_UNKNOWN` | 1 | the SSH listener set is not established |
| `UFW_STATE_UNKNOWN` | 1 | ufw's state is not established |
| `UFW_WOULD_BLOCK` | 1 | the change would block an SSH listener |
| `UFW_VERIFY_FAILED` | 1 | ufw status does not show the planned state |
| `UFW_ENABLED_MISMATCH` | 1 | ufw's ENABLED setting and its loaded chains disagree |
| `UFW_INACTIVE` | 1 | ufw is not running: its rules would only be saved |
| `UFW_BAD_PROFILE` | 1 | the application profile is not one ufw reads |
| `UFW_BAD_INTERFACE` | 1 | the interface is not one ufw takes |
| `UFW_NO_PLAIN_ALLOW` | 1 | no SSH port has a plain ufw allow rule for a limit to replace |
| `PACKAGE_NO_TOOL` | 1 | hardn can't install packages on this system |
| `PACKAGE_NOT_IN_REPOS` | 1 | package not found in the repositories |
| `PACKAGE_NO_REPOS` | 1 | dnf has no enabled repository to install from, as on an unregistered RHEL host: register it (subscription-manager or rhc) or enable a repository |
| `PACKAGE_OTHER_CHANGES` | 1 | installing it would change other packages |
| `PACKAGE_VERIFY_FAILED` | 1 | package not installed after the install |
| `PACKAGE_KERNEL` | 1 | dnf's transaction would install a kernel of another release than the running one: run dnf upgrade and restart first |
| `PACKAGE_LOCKED` | 1 | another dnf holds its lock (exit 200) |
| `PVE_NOT_APPLICABLE` | 1 | not a Proxmox VE host |
| `PVE_UNKNOWN` | 1 | whether the host runs Proxmox VE is not established, so its rules cannot be applied |
| `PVE_PORT_CHANGE_REFUSED` | 1 | the SSH port stays 22 on Proxmox VE: cluster SSH and pve-firewall's management rule use port 22 |
| `PVE_ROOT_EXCLUDED` | 1 | root must stay reachable by key on Proxmox VE: cluster nodes log in to each other as root |
| `PVE_ROOT_PASSWORD_KEPT` | 1 | root's password stays usable on Proxmox VE: the web UI's root@pam login and the cluster join use it |
| `PVE_CLUSTER_FS_DOWN` | 1 | pmxcfs is not mounted at /etc/pve |
| `PVE_KEYS_LINK` | 1 | root's authorized_keys is not Proxmox VE's link to /etc/pve/priv/authorized_keys |
| `PVE_KEYS_CHANGED` | 1 | the cluster-wide authorized_keys changed since the plan |
| `PVE_BAD_KEY` | 1 | not an authorized_keys key line |
| `PVE_CLUSTER_KEY` | 1 | the edit would remove a cluster node's root key, or every key |
| `PVE_NO_BACKUP` | 1 | Proxmox VE's keys edit needs a backup run |
| `PVE_PLAN_MISMATCH` | 1 | the keys plan's new content does not follow from its edit |
| `PVE_FIREWALL_UNKNOWN` | 1 | pve-firewall's state is not established |
| `USERS_ELEVATION_NOT_READ` | 1 | the elevation tool's rules are not read, so no grant is planned (`users.Err*`, each a `steps.Refusal`) |
| `USERS_NO_TOOL` | 1 | no elevation tool is installed, so no grant is planned |
| `USERS_NOT_LISTED` | 1 | not a user the User Management screen lists |
| `USERS_GRANT_EDITED` | 1 | hardn's file for the user holds a rule hardn did not write |
| `USERS_NOT_ADMIN` | 1 | a password choice for a user who is not an admin |
| `USERS_GROUP_GRANT` | 1 | the user is an admin through a group's rule, which hardn leaves alone |
| `USERS_GRANT_NOT_HARDNS` | 1 | the user is an admin through a rule hardn did not write |
| `USERS_STILL_UNKNOWN` | 1 | whether the user stays an admin without hardn's grant is not established |
| `USERS_STILL_ADMIN` | 1 | the user stays an admin without hardn's grant |
| `USERS_SESSION_USER` | 1 | the grant is the session user's own way to become root |
| `USERS_LAST_ADMIN` | 1 | the session user is not known, and the user is the last admin |
| `USERS_NO_PASSWORD_TO_ASK` | 1 | the user has no password the elevation tool could ask |
| `USERS_KEY_FILES_NOT_READ` | 1 | the files sshd takes keys from are not read, so no key is planned |
| `USERS_LAST_KEY` | 1 | the key is the session user's last |
| `USERS_KEY_ELSEWHERE` | 1 | the key is also in another file sshd reads |
| `USERS_KEY_THERE` | 1 | the user has the key already |
| `USERS_KEY_GONE` | 1 | the key is no longer in the file hardn writes |
| `USERS_NAME_FORM` | 1 | not a user name hardn creates |
| `USERS_NAME_TAKEN` | 1 | a user or group of that name is there |
| `USERS_HOME_THERE` | 1 | the new user's home is there already |
| `USERS_PASSWORD_BYPASS` | 1 | Alpine: sshd lacks the fix for CVE-2026-123158, so anyone could log in as a new user, whose password field is `*`, with a long password: Create is refused |
| `USERS_NO_USERADD` | 1 | Alpine: useradd, which Create runs, isn't installed (busybox has adduser alone): Create is refused until `apk add shadow` |
| `AUTHKEYS_NOT_PLANNED` | 1 | authkeys: sshd does not read .ssh/authorized_keys (`authkeys.Err*`) |
| `AUTHKEYS_STRICT_MODES` | 1 | sshd's StrictModes would ignore the keys |
| `AUTHKEYS_NOT_KEY` | 1 | authkeys: not a key |
| `SUDOERS_INVALID_BEFORE` | 1 | the installed elevation configuration does not check, before anything is written |
| `SUDOERS_INVALID_AFTER` | 1 | the elevation configuration does not check with the plan installed (put back) |
| `SUDOERS_INVALID_RESTORED` | 1 | the elevation configuration does not check after the old files were put back |
| `SUDOERS_INVALID` | 1 | the elevation tool rejects the configuration |
| `SUDOERS_CHECK_FAILED` | 1 | the elevation tool's check could not run |
| `SUDOERS_NO_TOOL` | 1 | no elevation tool is installed |
| `SUDOERS_TOOL_AMBIGUOUS` | 1 | both sudo and doas are installed; name the one to configure |
| `SUDOERS_DOAS_UNSUPPORTED` | 1 | doas drop-ins are established on Alpine only |
| `SUDOERS_USER_NAME` | 1 | a user name hardn does not write into an elevation rule |
| `SUDOERS_VAR_NAME` | 1 | not an environment variable name |
| `SUDOERS_NOT_INCLUDED` | 1 | the elevation tool does not read the drop-in directory |
| `SUDOERS_ENV_NEEDS_GRANT` | 1 | doas keeps variables only on the rule that permits the user |
| `SUDOERS_PERMS` | 1 | a doas file is not root's, or group or others can write it |
| `SUDOERS_CHANGED` | 1 | an elevation file changed since it was read |
| `SUDOERS_NOT_RESTORED` | 1 | the files were not all put back, or do not check |
| `SUDOERS_FILE_EDITED` | 1 | hardn's file holds a rule hardn did not write, so the user's rules are not read back from it (`sudoers.EditedError` names it) |
| `ALPINE_NOT_ALPINE` | 1 | not an Alpine host |
| `ALPINE_UNKNOWN` | 1 | Alpine's updates: a fact the answer depends on is not established |
| `ALPINE_NO_OPENRC` | 1 | OpenRC did not boot the host, so it runs no crond |
| `ALPINE_NO_CROND` | 1 | crond's OpenRC service is not installed |
| `ALPINE_SCRIPT_MISMATCH` | 1 | apk-cron's daily script does not match the package's state |
| `ALPINE_NO_BACKUP` | 1 | removing the legacy script needs a backup run |
| `ALPINE_CHANGED` | 1 | Alpine's update files changed since they were read |
| `ALPINE_OTHER_PACKAGES` | 1 | apk would change packages other than apk-cron |
| `ALPINE_NOT_EFFECTIVE` | 1 | the step ran, but the host does not show its effect |
| `ALPINE_NOT_RESTORED` | 1 | the steps were not all undone |
| `ALPINE_NOT_OPENSSH` | 1 | apk would change packages other than openssh's |
| `ALPINE_NO_FIX_OFFERED` | 1 | apk's package lists offer no openssh-server with the fix |
| `ALPINE_UPDATE_FAILED` | 1 | apk could not update its package lists |
| `ALPINE_OPENSSH_CHANGED` | 1 | the openssh packages changed since they were read |
| `DNS_UNKNOWN` | 1 | DNS: a fact the answer depends on is not established |
| `DNS_UNSUPPORTED` | 1 | not a distribution family hardn knows |
| `DNS_CONTAINER` | 1 | in a container, the container manager provides /etc/resolv.conf |
| `DNS_MANAGED` | 1 | /etc/resolv.conf is managed by something hardn does not configure |
| `DNS_RESOLVED_NOT_RUNNING` | 1 | systemd-resolved is not running |
| `DNS_OVERRIDDEN` | 1 | a later resolved.conf.d drop-in sets DNS= or Domains= |
| `DNS_DROPIN_BLOCKED` | 1 | something other than a regular file is at hardn's drop-in path |
| `DNS_NO_NAMESERVERS` | 1 | invalid DNS configuration: no nameserver |
| `DNS_OPTION_NOT_APPLICABLE` | 1 | invalid DNS configuration: option does not apply to this host |
| `DNS_INVALID` | 1 | invalid DNS configuration |
| `DNS_NO_BACKUP` | 1 | a file the plan writes needs a backup run |
| `DNS_CHANGED` | 1 | the resolver files changed since they were read |
| `DNS_NOT_EFFECTIVE` | 1 | the step ran, but the host does not show its effect |
| `DNS_NOT_RESTORED` | 1 | the steps were not all undone |
| `UNSAFE_DIRECTORY` | 1 | a directory hardn writes in (a run, backup or log directory) that another user can change, or reached through a symlink |
| `BACKUP_RUN_GONE` | 1 | the backup run is not there |
| `BACKUP_NOT_RESTORED` | 1 | the backup holds only what is not restored from one |
| `BACKUP_SERVICE_STOPPED` | 1 | the service the backup's files are for is not running |
| `BACKUP_SSH_LISTENS_ELSEWHERE` | 1 | the backup's sshd settings listen on another port or address |
| `BACKUP_SSH_OTHER_SETTINGS` | 1 | the backup's sshd settings differ in one hardn doesn't set |
| `BACKUP_SETTINGS_INVALID` | 1 | invalid backup settings |
| `BACKUP_RUN_EXISTS` | 1 | backup run directory already exists |
| `BACKUP_NOT_REGULAR` | 1 | a file to back up is neither a regular file nor a symlink |
| `BACKUP_MANIFEST_INVALID` | 1 | invalid backup manifest |
| `BACKUP_CORRUPT` | 1 | backup copy does not match its manifest |
| `BACKUP_CHANGED` | 1 | a file changed since its backup in a way restore does not undo |
| `BACKUP_PATH_NOT_DIRECTORY` | 1 | a backup path, or a path above it, is a file, not a directory |
| `BACKUP_WRITE_FAILED` | 1 | a backup could not be written (its directory, its copy or its manifest), so the change did not go ahead |
| `DETECT_SIGNALS_DISAGREE` | 1 | detection: two signals for one fact disagree, so it is Unknown |
| `DETECT_UNRECOGNISED` | 1 | detection: a file or a command's output is not in a form hardn knows |
| `DETECT_NO_SIGNAL` | 1 | detection: no signal established the fact |
| `ACCOUNTS_MALFORMED` | 1 | a line of /etc/passwd or /etc/group is not in a form hardn knows |
| `ACCOUNTS_TCB` | 1 | /etc/tcb exists, whose files getspnam may read before /etc/shadow: an account's lock is not established |
| `ACCOUNTS_NO_LOGIN_RECORD` | 1 | the host has neither /var/log/lastlog nor lastlog2's database, so no account's last login is read; Account Review says "This host keeps no login record" |
| `ACCOUNTS_LOGINS_MALFORMED` | 1 | lslogins' output is not in a form hardn knows, or lacks an account, so no account's last login is established |
| `SYMLINK_IN_UNSAFE_DIRECTORY` | 1 | refusing a symlink in a directory another user can change |
| `SYMLINK_REFUSED` | 1 | refusing a symlink |
| `HARD_LINK_REFUSED` | 1 | refusing a file with other hard links, in a directory another user can change |
| `WRITE_NOT_DURABLE` | 1 | replaced, but the directory could not be synced |
| `LOCKED` | 1 | locked by another process |
| `COMMAND_NOT_FOUND` | 1 | command not found |
| `COMMAND_OUTPUT_TOO_LARGE` | 1 | output past the cap |
| `QUIET_RUN_UNSUPPORTED` | 1 | no quiet run on this host |
| `UNKNOWN_USER` | 1 | unknown user |
| `UNKNOWN_GROUP` | 1 | unknown group |
| `COMMAND_FAILED` | 1 | a command hardn ran exited with a status other than 0 |
| `PERMISSION_DENIED` | 1 | permission denied |
| `FILE_NOT_FOUND` | 1 | a file or directory does not exist |
| `TIMED_OUT` | 1 | a step ran out of time |
| `CHANGE_UNJOURNALLED` | 1 | a change ran that the journal does not cover |
| `ROLLED_BACK` | 1 | the apply failed and was rolled back (an apply error with no error of its step) |
| `PLAN_REFUSED` | 1 | the plan was refused (a refusal with no code of its own) |
| `UNCLASSIFIED_ERROR` | 1 | an error hardn does not know by name; its message says what it is |

### 2.2 Finding codes

Each primitive's stable kind code, upper case under its prefix (`SSHD_`, `PVE_`, `UFW_`, `SUDOERS_`, `ALPINE_`, `DNS_`), as the `steps` package derives it, and the configuration's.

| Code | Meaning |
|---|---|
| `SSHD_CLOBBERABLE` | no Include: hardn's block at the top of sshd_config, which cloud-init and Proxmox VE rewrite |
| `SSHD_INCLUDE_NOT_FIRST` | sshd_config's first directive is not the stock Include |
| `SSHD_MATCH_UNTARGETED` | a Match block that could not be evaluated for the connections it may match |
| `SSHD_WARNING` | sshd -t passed, and complained about a line |
| `SSHD_OVERRIDDEN` | a line of another file is read before hardn's and sets the same keyword |
| `SSHD_SHADOWED` | a line of another file sets a keyword hardn sets, read after hardn's: no effect while hardn's is there |
| `SSHD_ACCUMULATES` | another file adds values to a keyword whose values accumulate |
| `SSHD_MATCH_OVERRIDE` | a Match block sets a keyword hardn sets, for the connections it matches |
| `SSHD_SOURCES_DISAGREE` | two sources of an effective value disagree, so it is Unknown |
| `SSHD_EFFECTIVE_UNKNOWN` | an effective value is Unknown |
| `SSH_MIGRATE_LINE_DROPPED` | a legacy line the migration leaves out, with why |
| `SSH_USERS_KEYS_NOT_LISTED` | accounts with an SSH key sshd reads are not in the allowed users |
| `SSH_USERS_NO_ACCOUNT` | a name in the allowed users has no local account |
| `SSH_USERS_ROOT_LEFT_OUT` | the allowed users leave root out, so root can no longer log in over SSH |
| `SSH_USERS_ROOT_LOGIN_OFF` | root is in the allowed users while root login is off |
| `SSH_USERS_USERNAME_RETURNS` | the user removed from the allowed users is one of hardn.yml's `users`, whom Run All adds again |
| `SSH_LISTEN_ADDRESS_LATE` | sshd is set to listen on an address of the host's: where it comes up late at boot, sshd may not start |
| `SSH_USERS_NEW_NOT_LISTED` | a user hardn creates isn't in the allowed users, and is not added to them: the list is one hardn doesn't change, or another change of the same Run All changes sshd |
| `PVE_ROOT_KEY_ONLY` | PermitRootLogin set to prohibit-password: root key-only, as Proxmox VE clustering needs |
| `PVE_ROOT_ALLOWED` | root added to AllowUsers, so that it stays reachable by key |
| `PVE_PROXMOX_ROOT_LOGIN` | Proxmox VE's own PermitRootLogin yes in sshd_config, which hardn's drop-in shadows: not drift |
| `PVE_PORT_NOT_22` | sshd is configured for a port other than 22, or not for 22 |
| `PVE_ROOT_UNREACHABLE` | a setting keeps, or may keep, root from logging in by key |
| `PVE_CLUSTER_WIDE_KEYS` | the authorized_keys edit applies to every node of the cluster |
| `PVE_RULE_MAY_BLOCK` | a pve-firewall rule may drop the port before its management rule accepts it |
| `PVE_BLACKLIST` | pve-firewall's blacklist IP set has entries |
| `PVE_FIREWALL_NOT_MODELLED` | proxmox-firewall (nftables) filters the host; its rules are not read |
| `PVE_ROOT_NOT_KEY_ONLY` | PermitRootLogin is not prohibit-password, globally or in a Match block |
| `UFW_SSH_NOT_ALLOWED` | ufw is active and blocks or denies an SSH listener |
| `UFW_SSH_RESTRICTED` | ufw accepts an SSH listener for some sources, addresses or interfaces only |
| `UFW_UNKNOWN` | ufw's verdict, or its status, could not be read |
| `UFW_SSH_ALLOWED_EXCEPT` | ufw accepts an SSH listener from everywhere but some sources, addresses or interfaces |
| `UFW_SSH_NOT_ALLOWED_AT_START` | ufw is inactive, and its saved rules would not let an SSH listener through once it starts |
| `UFW_SSH_NEW_PORT_WIDER` | the plan lets a new port through from anywhere while a listener is restricted now, or a new port given the current port's ufw sources lets in more than they do |
| `SUDOERS_LATER_FILE` | a file the tool reads after hardn's, whose matching rule wins |
| `SUDOERS_AFTER_INCLUDE` | the main sudoers file has lines after its includedir |
| `SUDOERS_LEGACY_FILE` | an older hardn's /etc/sudoers.d/<user>, reported, not changed |
| `ALPINE_LEGACY_SCRIPT` | an older hardn's own apk-upgrade script, which a plan removes once apk-cron is in |
| `ALPINE_FOREIGN_SCRIPT` | something else at the legacy script's path, which hardn leaves alone |
| `DNS_PER_LINK` | systemd-resolved queries per-link servers beside the global ones hardn sets |
| `DNS_DHCP_CLIENT` | a DHCP client that may rewrite /etc/resolv.conf is installed |
| `DNS_UDHCPC` | Alpine's udhcpc, the DHCP client in use, rewrites /etc/resolv.conf on each lease |
| `DNS_PROXMOX_NODE` | Proxmox VE's node DNS settings rewrite /etc/resolv.conf |
| `DNS_UDHCPC_UNKNOWN` | whether Alpine's udhcpc is the DHCP client is not established |
| `CONFIG_DEPRECATED_VALUE` | a configuration value in a form that is going away; it still works (§5) |
| `PLATFORM_BEST_EFFORT` | a best-effort release: its vendor still supports it, and hardn changes it but makes no promises for it; in every plan made on one, as the plan's own finding (no `control` or `change`) |
| `PLATFORM_CUSTOM` | Proxmox VE or Raspberry Pi OS, a custom distribution: a change that is safe on Debian can break it; in every plan made on one, as the plan's own finding. It refuses nothing |
| `PLATFORM_SUPPORT_ENDS` | the release's vendor support ends within 90 days, by the host's clock (`platform.supportEnds`); in every plan made then, as the plan's own finding. It refuses nothing |
| `PLATFORM_SUPPORT_ENDED` | the release's vendor support has ended, by the host's clock; in every plan made then, as the plan's own finding. It refuses nothing: hardn changes the release as before, unless it is out of scope |
| `SSH_MATCH_ALLOWS_MORE` | a Match block lets in more than the global value does (root's login, a password), for the connections it matches |
| `SSH_PORT_NOT_IN_EFFECT` | a listener sshd's configuration names is not bound: the configuration is not in effect |
| `SSH_MATCH_VALUE_UNKNOWN` | a Match block sets a value hardn does not rank, so what it lets in is not established |
| `SSH_PORT_22_BOUND` | a socket on port 22 is bound while no configured SSH listener is on 22: sshd not reloaded, or another program |
| `SSH_PASSWORD_BYPASS` | Alpine: sshd lacks the fix for CVE-2026-123158 and checks passwords without PAM, so anyone can log in with a long password as an account whose password field is `*` |
| `SSH_SSHD_UNFIXED` | Alpine: sshd lacks the fix for CVE-2026-123158 and checks passwords without PAM, with no account exposed yet |
| `SSH_SSHD_UNFIXED_LATENT` | Alpine: sshd lacks the fix for CVE-2026-123158, with no password path to it established (password login off, sshd checking passwords through PAM, or either not established) |
| `SSH_FIX_UNKNOWN` | Alpine: whether the openssh package has the fix for CVE-2026-123158, or which accounts it would expose, is not established |
| `FIREWALL_SSH_BLOCKED` | an active firewall refuses new connections to an SSH listener, other than one refused on IPv6 alone while IPv4 gets in: lockout risk, scored critical |
| `FIREWALL_SSH_UNCHECKED` | the SSH listeners are not established, so whether the firewall lets them through is not either |
| `FIREWALL_BOOT_UNCHECKED` | whether an active ufw starts at the next boot is not read, so the row is not Configured |
| `FIREWALL_PORTS_BLOCKED` | Enable's firewall would block listening ports other than SSH's, which it lets through now: their ports, programs and how to keep one open; hardn adds no rule for them |
| `FIREWALL_PORTS_UNREAD` | the listening sockets were not all read, so which other ports Enable's firewall would block is not established |
| `FIREWALL_PVE_LOCAL_ONLY` | on Proxmox VE no management IP set is written: pve-firewall's management rule accepts SSH and the web UI from the local network only |
| `USERS_NOPASSWD` | a user account (uid 1000 or more) with a login shell becomes root without a password (sudo's NOPASSWD, doas's nopass) |
| `USERS_RULE_NOT_READ` | an elevation rule or sudo Defaults hardn does not read may decide whether a user account becomes root |
| `USERS_UID0` | an account other than root has uid 0, so it is root |
| `USERS_EMPTY_PASSWORD` | an account's password field is empty, so no password is asked of it where one would be; a locked field (`!`) and `*` are not empty |
| `APPARMOR_GLOBAL_MODE_UNKNOWN` | AppArmor's global mode is kill or unconfined, which hardn does not rank, so what the profiles enforce is not established |
| `APPARMOR_BOOT_UNKNOWN` | AppArmor's service is in a state that does not say whether it loads the profiles at the next boot |
| `UPDATES_APT_VALUE_UNKNOWN` | an APT::Periodic value in a form hardn does not rank, so whether apt's daily job runs is not established |
| `UPDATES_SCHEDULE_UNKNOWN` | whether anything starts the daily update job is not established: an apt timer in a state that does not say or that could not be read, a host systemd did not boot, or an Alpine OpenRC did not boot |
| `UPDATES_PROXMOX_NOT_UPGRADED` | Proxmox VE: no unattended-upgrades origin matches Proxmox VE's repository, so Proxmox VE's own packages are not upgraded |
| `UPDATES_RPI_NOT_UPGRADED` | Raspberry Pi OS: upgrades run, and the Pi's own packages (kernel, firmware) are not among them: Raspberry Pi has them upgraded with apt full-upgrade; on the row, and on turning updates on |
| `UPDATES_ORIGINS_UNKNOWN` | a distribution hardn does not list, built from Debian or Ubuntu: whether unattended-upgrades' origins match its own archives is not established |
| `UPDATES_CHANGED_SINCE_HARDN` | hardn's record of turning updates on names a file the host no longer holds as hardn left it, or a package hardn installed that is gone: "changed since hardn" |
| `UPDATES_LAST_RUN_FAILED` | updates are on, and the last automatic upgrade run ended in an error (on Ubuntu, or the last list refresh did): "last run failed", the main menu's line under Auto Updates, not a risk factor |
| `UPDATES_LAST_RUN_OVERDUE` | updates are on, and no automatic upgrade run has worked for longer than its interval plus one day (with none, since hardn's record): "no run in N days", the main menu's line, not a risk factor |
| `REBOOT_REQUIRED` | `/var/run/reboot-required` exists, or on Rocky Linux, AlmaLinux, RHEL, CentOS Stream and Oracle Linux `dnf needs-restarting -r` exits 1: a package asks for a reboot |
| `REBOOT_NEWER_KERNEL` | a kernel newer than the one running is installed in `/boot` |
| `REBOOT_MODULES_MISSING` | Alpine: the running kernel's own modules are not installed, while another kernel's are |
| `REBOOT_KERNEL_REPLACED` | a kernel Debian built runs, and dpkg has its release's package installed as another version than the build running |
| `UPTIME_NO_AUTO_UPDATES` | the host has been up 30 days or more and does not upgrade its packages by itself (on Proxmox VE, not Proxmox VE's own); the risk level's cross-check, with no `control` |
| `USERS_LOCKED` | a user account's password is locked (!) and sshd does not use PAM, so sshd refuses it, keys included: the User row does not count it |
| `USERS_NO_KEY` | a new user is planned with no key and no password, so it cannot log in |
| `USERS_PASSWORD_NOT_SET` | admin rights that ask a password are planned for a user who has none, so the user cannot use them until one is set |
| `BACKUP_UNDOES_LATER` | restoring the backup undoes later changes of the same files too |
| `DETAILS_UNREADABLE` | a section of the System Details report, or a fact of it, was not read: `source` says what; the rest was read (§1.10) |
| `CHECK_NOT_COMPARED` | hardn check left a fact out of its comparison: `source` names the fact, `detail` says why (the listening ports, on a host with no `ss`) (§1.11) |
| `CHECK_NOT_RUN` | hardn status did not compare the host with hardn check's baseline: `source` is the baseline, `detail` says why (not root; no baseline, or one not read, with its error's code) (§1.12) |

### 2.3 `hardn rollback --boot`'s codes

What the boot unit's command did (`revert.BootAction`) and why (`revert.BootReason`), stable values, so that no consumer reads its words. They are `result.revert.bootAction` and `bootReason` of `--boot`'s audit record (§4.1).

| Code | Meaning |
|---|---|
| `BOOT_NOTHING` | nothing to do |
| `BOOT_REARMED` | the revert timer runs again, for what remains of the window |
| `BOOT_ROLLED_BACK` | the change was rolled back at once |
| `BOOT_LEFT` | a change or a rollback left to the person: exit 1 |
| `BOOT_NO_CHANGE` | nothing is journaled |
| `BOOT_NO_TIMER` | a change with no timer, left to the next run's notice |
| `BOOT_TIMER_RUNS` | its timer was started in this boot, and is there |
| `BOOT_ROLLBACK_RUNS` | a rollback of it runs |
| `BOOT_CONFIRMED_MEANWHILE` | confirmed after the journal was read |
| `BOOT_CLAIMED_MEANWHILE` | a confirmation or a rollback claimed it after the journal was read |
| `BOOT_APPLY_RUNS` | another hardn's apply holds the run lock, the change not applied yet |
| `BOOT_IN_WINDOW` | re-armed for what remains of the window |
| `BOOT_CLOCK_UNTRUSTED` | re-armed for the whole window: the clock reads before the change |
| `BOOT_DEADLINE_PASSED` | rolled back: past its deadline |
| `BOOT_APPLY_INTERRUPTED` | rolled back: its apply did not finish |
| `BOOT_REARM_FAILED` | rolled back: its timer could not be re-armed |
| `BOOT_JOURNAL_UNREADABLE` | left: the journal cannot be read |
| `BOOT_ROLLBACK_UNFINISHED` | left: a rollback of it did not finish |
| `BOOT_NO_BINARY_RECORDED` | left: the journal does not name the binary its timer runs |
| `BOOT_OTHER_BINARY` | left: its timer runs another path |
| `BOOT_OTHER_CONTENT` | left: the binary at the path is not the one that wrote the journal |
| `BOOT_BINARY_UNREADABLE` | left: this hardn's binary cannot be read |
| `BOOT_NO_BOOT_ID` | left: no boot id recorded, or this boot's cannot be read |
| `BOOT_TIMER_UNKNOWN` | left: whether its timer of this boot is still there cannot be told |
| `BOOT_RUN_LOCK_HELD` | left: another hardn holds the run lock, the change applied |

## 3. Exit statuses

A public interface: `0`, `1`, `2`, `3`, `130`, and no other. One function over a run's results and errors gives it (`output.ExitCode`), the same that writes `result.exitCode`; the first rule that holds wins:

| Status | When |
|---|---|
| `130` | anything in the run was interrupted (`CANCELLED`): Ctrl-C, or `SIGTERM` or a hangup, which hardn treats as Ctrl-C, or a prompt aborted (Ctrl-C, the end of the input). An apply interrupted is rolled back first; whether that finished is `result.rollback.finished`, never the outcome: an unfinished one is still `cancelled`, with `result.rollback.command` to finish it |
| `2` | a usage error: bad flags or configuration (an error whose code's *Exit* is 2: `USAGE`, `CONFIRM_TIMEOUT_INVALID`, `CHANGE_ID_INVALID`), and changes that would be applied without a terminal and without an explicit yes (`CONFIRMATION_REQUIRED`, §6; not for a plan with nothing to change, which is 0). Before anything runs, `cmd/hardn` exits 2 for: a command line cobra rejects; `-r` with `-c`, `-d` or `-w` (`-r` runs alone); `-g` (DNS support is off); a bad `--confirm-timeout` or hardn.yml `confirmTimeout`; `hardn confirm` or `hardn rollback` under `-n`; a change id `hardn rollback` cannot take; `system-details`' refused flags; `hardn check` or `hardn status` with an operation flag, `-n`, or an `--output` other than `json`; the root command's `--output` other than `json`, or with no operation flag, more than one, `-p` or `-v` |
| `1` | an error. What this run applied, it rolled back (`result.rollback.finished` says whether that finished; `rollback-incomplete` when it did not, and `result.rollback.command` finishes it). **A refusal is 1 too**: the run did not do what was asked and changed nothing, as `hardn confirm`'s and `hardn rollback`'s refusals do, and `hardn rollback --boot` when it leaves a change to the person (`BOOT_LEFT`) |
| `3` | a check found a control not as asked (`not-configured`, `partial`, or `unknown`: a state not established is not taken as hardened), a plan has changes to make, `hardn -r` left a row out (`incomplete`), or the user declined them at the confirmation or quit (`q`) or went back (`0`) before they were applied (`declined`): so a script can tell when a host is not in its hardened state |
| `0` | success: nothing to change, or every change applied and no row left out, a change waiting for confirmation included (it is rolled back at its deadline unless confirmed: `result.confirm`) |

`pkg/ui/prompt`'s `ExitInterrupted` is the same 130.

**Every operation flag** (`-c`, `-d`, `-w`, `-r`) runs on the engine and exits with this function's status, its human report (§7) on stdout. **A dry run** (`-n`, or hardn.yml's `dryRun: true` with no `-n`/`--dry-run` given; `--dry-run=false` turns it off) makes each flag a plan (`mode` `plan`): 3 with changes to make, 0 with none, 1 refused. **Several flags in one invocation** run in order, `-c`, `-d`, `-w`, then `-p`, and hardn's status is the worst of theirs: a 1 or a 2 over a 3, a 3 over a 0 (`runStatus`, `cmd/hardn/rootcheck.go`). Other statuses outside this function: not root, an OS hardn refuses, a hardn.yml that does not load, or `-c` with no user named or listed, is 1 before anything runs; `hardn confirm` exits 1 when it does not confirm, and `hardn rollback` 1 when it refuses.

**`hardn check`** exits by the same statuses (`output.CheckExit`, §1.11): 0 with no difference from the baseline, and for `--accept` once the baseline is saved; 3 with a difference, in either direction; 1 on an error, with no baseline, with one that is not read or of another format, and for a user other than root; 2 for a refused flag; 130 interrupted.

**`hardn status`** exits 0 whatever it found, a baseline it did not compare included (§1.12); 1 for a hardn.yml that does not load or an error of its reading or its write, and with `--save` for a user other than root, a `statusGroup` the host has no group of, or a save that fails; 2 for a refused flag; 130 interrupted, by the signal: its one file is written by rename.

**Signals** (`cmd/hardn/dns.go`, `runControls`). Ctrl-C, `SIGTERM` or a hangup during a flag's apply cancels it, rolls it back, and ends hardn with 130 once reported. One that reaches the apply or its report without interrupting the apply ends hardn once the flag is reported, the flags after it not run: with the failure's status during the rollback of a failed apply, and with 130 for a change applied, not this function's 0, so that a script never reads 0 for an invocation whose later flags did not run. Before the apply, while it plans, a signal ends hardn by the signal. After a hangup during the apply or its report, the report is not written to a terminal or a pipe, so that a terminal nothing reads any more cannot hang hardn; to a regular file (`hardn -c > report.txt`) it is written. Ctrl-C at a typed-hostname question (`-w`, `-d`, `-r` on a terminal) ends hardn by the signal, its audit record written first; the end of the input there is 130.

## 4. The audit log

- **Path:** `/var/log/hardn/audit.jsonl` (`output.AuditPath`). The directory is made `0750` when missing and must be a directory owned by root that neither its group nor others can write (`AUDIT_DIR_UNSAFE` otherwise), checked by its path and again on the directory the append opens, so that one put in its place in between is refused too; the file is created `0600`. A record holds the plan, its diffs included, so both are root's alone. A run ended by Ctrl-C, `SIGTERM` or a hangup still writes its record.
- **Format:** one line per run, and per `hardn confirm` or `hardn rollback` (§4.1), appended: `{"time": "<RFC 3339, UTC>", ...the run's document (§1)...}`, the same nine fields as stdout's, so the plan, the results and any rollback (`result.rollback`) are there. Written with one `write(2)` on a descriptor opened with `O_APPEND`, so two runs never overwrite each other's lines. A write cut short (a crash, a full disk) leaves a line that is not valid JSON, and the next record is appended on that same line, so a reader skips any line that does not parse: at most that record and the next are lost. Never rewritten or truncated. **Rotated by hardn**: over 5 MiB (`output.AuditMaxSize`) it is renamed to `audit.jsonl.1` before the next record, the older copies moved up, nine kept (`.1` to `.9`), the oldest deleted; plain renames, each copy `0600` still. The directory's checks come first, so nothing is renamed in one that is not root's alone. A log that can't be rotated is one warning on stderr ("<path> was not rotated: <why>"), and the record is appended to the file as it is.
- **The legacy log** (`output.LegacyLogPath`): `/var/log/hardn.log`, opened by the main menu, the operation flags once they run, never in a dry run, and by `confirm` and `rollback` (`<id>`, `--abandon`, `--boot`) once their refusals of `-n` and of a user other than root are past (`openStartLog`, `cmd/hardn/main.go`; `revertPreflight`, `cmd/hardn/revert.go`); `O_CREATE|O_APPEND`, `0644`, its directory made `0755`; each line Go's `log.LstdFlags` date and time (`2006/01/02 15:04:05`), then `ERROR: `, `WARNING: `, `INFO: `, `SUCCESS: ` or `INSTALLED: ` and the message. **Rotated by hardn** when a command that writes it opens it, before that command's first line: over 10 MiB (`output.LogMaxSize`) it is renamed to `hardn.log.1`, four older copies kept (`.1` to `.4`), each with its mode and owner; a log that can't be rotated is one warning, and is appended to as it is. The `logFile` key is only read (the Logs screen and `-p`), so the two differ when it is changed. It is unchanged: the audit log is new, beside it. **The run log** (`host.Real`'s record of each command's argv, output and exit status) goes where its caller says: `cmd/hardn`'s confirm and rollback commands send it to the legacy log (`revertLog`); where the log is not opened (a dry run), the run log is written nowhere. **The release check** (hardn.yml's `checkReleases`) writes one `WARNING: Release check failed: <reason>` line here for a check that failed; it has no output code and no audit record, as it runs no engine change.
- **Written by** `cmd/hardn` (`audit`, `cmd/hardn/output.go`): one record for each run of the engine, after its report, whatever its outcome: each operation flag's (`-c`, `-w`, `-d`, `-r`), a plan alone (`-n`, `mode` `plan`: the one thing a dry run writes, which opens neither the legacy log nor `/etc/hardn/hardn.yml.example` and asks no first-run question), a refusal (`-r`'s by its planner before any plan, a change pending, among them: `outcome` `refused`, its code the refusal's), a confirmation declined, an apply, its rollback, one interrupted (written before hardn ends on the signal); each change a screen plans (Backup, Firewall, SSH, User Management, Environment, Auto Updates, Run All's Apply all), once its flow ends; and `hardn confirm`'s clean-up when it runs; `hardn confirm` and `hardn rollback` write their own (§4.1). **`hardn check --accept`** writes one, its document of §1.11, whatever its outcome: `check.baseline.user` and `saved` say who saved the baseline and when. **A plain `hardn check` writes none**, nor any other file: run every five minutes it would add 105,000 lines a year, and a check writes nothing, so it never rotates either log. Nothing is written before flags are parsed and an operation runs, so never for `--help`, `--version`, a usage error or the non-root refusal. A record that cannot be written (`AUDIT_DIR_UNSAFE`, a full disk) is a warning on stderr with its code: the run goes on, its exit status its own. **Not recorded yet:** a screen's change after which a hangup ends hardn before its flow is drawn.

### 4.1 `hardn confirm` and `hardn rollback`

Each `hardn confirm`, `hardn rollback <id>` (a person's, and the revert timer's), `hardn rollback --abandon <id>` and `hardn rollback --boot` writes one record, whether it did what was asked, had nothing to do, was refused or failed (`auditRevert`, `cmd/hardn/output.go`; `output.BuildRevert`). **Not written:** under `-n`, for a user other than root, and for a change id that is not one, as for every usage error. `hardn confirm`'s record comes before its clean-up's (`mode` `apply`, §4), which is unchanged.

The record has the nine fields, `changes`, `status` and `findings` empty; `host` has the hostname alone, its other fields empty or `unknown`; `result.id` is the change's id: the one asked for, or the one the command acted on. A refused `hardn confirm` has `""`, but for a change already rolled back, which it names; `result.risk` is `""`; `errors` has the refusal's or the failure's code (§2.1), its `step` `rollback` for a rollback's.

| `mode` | Command | `outcome` and exit status |
|---|---|---|
| `confirm` | `hardn confirm` | `confirmed` 0; `refused` 1 (nothing waiting, the connection that applied the change, and any other error, a journal or lock that can't be read included: the code says which) |
| `rollback` | `hardn rollback <id>` | `undone` 0 (every part rolled back); `nothing-to-do` 0 (`detail` says why: confirmed, rolled back already, another change, being rolled back, given up); `rollback-incomplete` 1 (`ROLLBACK_INCOMPLETE`: `parts` says what is left); `failed` 1 (any other error) |
| `abandon` | `hardn rollback --abandon <id>` | `abandoned` 0 (the host stays as the rollback left it: `parts`); `refused` 1 (nothing given up, whatever the error: an `ABANDON_*` code, `ROLLBACK_RUNNING`, a lock, a journal that can't be read) |
| `boot` | `hardn rollback --boot` | `nothing-to-do` 0 (`BOOT_NOTHING`); `rearmed` 0 (`BOOT_REARMED`); `undone` 0 (`BOOT_ROLLED_BACK`); `refused` 1 (`BOOT_LEFT`: left to a person); `rollback-incomplete` or `failed` 1, as `rollback` |

`exitCode` is this step's own: `hardn confirm` also exits 1 or 130 when its clean-up, a record of its own, did not finish (§3).

`result.revert`, on these records alone:

| Field | Meaning |
|---|---|
| `user` | who ran it: the user who ran hardn through sudo or doas (`SUDO_USER`, `DOAS_USER`), `root` otherwise (a root login, the revert timer, the boot unit). A record, not a proof: it is the environment's word |
| `session` | `ssh`, `console`, or `unknown` when not established: the revert timer and the boot unit, tmux, run0 (`ReadSession`) |
| `client` | the SSH connection's client end, `address:port`; `""` when not read |
| `summary` | the change's one line; `""` when no change was read |
| `reason` | why a rollback ran (open): `timeout` (not confirmed by its deadline: the timer's, or one run after it), `requested` (before the deadline, or of a change with none), `failed`; `""` when none ran |
| `resumed` | the rollback took up one that had not finished |
| `parts` | the rollback's parts in the order it runs them, for a rollback run or given up, `[]` otherwise: `kind` (`restore` the backups, `undo` an inverse step, `reload` a service; open), `index` (from 1, among its kind), `done` (by the rollback's record; a part not done may have run in part), `what` (the backup run's directory, the step, the service) |
| `kept` | `--abandon`: where the given-up rollback's record is kept; `""` otherwise |
| `bootAction`, `bootReason` | `--boot`: its codes (§2.3); `""` otherwise |
| `detail` | the rest in words, which may change: why there was nothing to do, what `--boot` found |

`pkg/output/testdata/json/audit-rollback.json` is a whole record, a rollback that did not finish. The `result` of the timer's rollback of a change not confirmed:

```json
{
  "outcome": "undone",
  "exitCode": 0,
  "id": "20261019T120000Z-1a2b3c4d",
  "risk": "",
  "revert": {
    "user": "root",
    "session": "unknown",
    "client": "",
    "summary": "SSH port 22 to 2020 on web-01.example.net",
    "reason": "timeout",
    "resumed": false,
    "parts": [
      { "kind": "restore", "index": 1, "done": true, "what": "/var/backups/hardn/20261019T120000Z-1a2b3c4d" },
      { "kind": "undo", "index": 1, "done": true, "what": "ufw delete allow 2020/tcp" },
      { "kind": "reload", "index": 1, "done": true, "what": "ssh" }
    ],
    "kept": "",
    "bootAction": "",
    "bootReason": "",
    "detail": ""
  }
}
```

## 5. What `cmd/hardn` does with this today

- **hardn.yml's warnings**, on **stderr**, once, as it loads, as one Warning callout: a value in a deprecated form, with the file and line and what to write instead (a bool `permitRootLogin`: `true`, `false`, or YAML 1.1's `on`, `Off`, `Yes`; `permitRootLogin: "without-password"`, read as `"prohibit-password"`; `disableRootSSH: true` and v0.3.2's `disableRoot: true`, read as `permitRootLogin: "no"`; `username`, `sshKeys` and `adminNoPassword`, read as one entry of `users`), and each key set to a value nothing reads (such as `logFile` naming another path, `sudoNoPassword: false`, the ufw policies). For a bool `permitRootLogin` it says, after the file's path:

  ```text
  permitRootLogin: false (line 12) is deprecated; write "no", which means the same
  ```

  For `disableRootSSH: true`, and for it beside a `permitRootLogin` line, which is the one used:

  ```text
  disableRootSSH (line 79) is deprecated; write permitRootLogin: "no", which means the same
  disableRootSSH (line 79) is deprecated; permitRootLogin, which this file sets too, is used
  ```

  `disableRoot` is warned in the same words, with its own name.

  For `username`, `sshKeys` and `adminNoPassword`, each one the file sets, and for one beside a `users` with an entry, which is the one used:

  ```text
  username (line 6) is deprecated; write users, a list
  username (line 6) is deprecated; users, which this file sets too, is used
  ```

  In the JSON document a deprecated value is a finding, `CONFIG_DEPRECATED_VALUE`; nothing else repeats the warning. The value still works. The main menu does not clear the screen as it opens when hardn.yml warned, so the warning stays above it.
- **Color:** stdout and stderr are each styled by their own detection (`term.Detect`): a stream that is not a terminal is plain, as with `--plain` or `HARDN_PLAIN`: no animation, ASCII symbols, and no color. `NO_COLOR` and `TERM=dumb` turn color off too. `--color=always` colors a stream whatever else holds; `--color=never` (`--no-color`, deprecated) never does. Under the systemd timer `hardn rollback`'s streams are the journal, under the OpenRC sleeper the null device, so its lines there carry no escape codes.
- **The operation flags:** the human report of §7 on stdout and the exit statuses of §3; on a terminal a plan with no lockout risk applies without a question; off one, only with `--yes` (§6). With `--output json` and one of `-c`, `-d`, `-w` or `-r`, stdout is the run's document alone, the one its audit record holds, and nothing is asked (§6). Refused, exit 2, nothing run: a format other than `json`, no operation flag, more than one, `-p` and `-v`. A refusal before the plan (not root, an OS hardn refuses, a hardn.yml that doesn't load, `-c` with no user named or listed, `-r`'s change pending or host not read) prints no document: stdout is empty and the refusal is on stderr. Goldens: `cmd/hardn/testdata/json/`.
- **`hardn system-details --output json`** (§1.10), **`--output markdown`** (§8), and `-p`'s exit statuses.
- **`hardn check`** and **`hardn check --accept`**, as text or with `--output json` (§1.11).
- **`hardn status`**, as text or with `--output json` (§1.12). No root check but `--save`'s; it writes no file but `--save`'s, takes no lock, opens no log and writes no audit record.
- **After a change applied on a host with a baseline**, the report ends with "Run `sudo hardn check --accept` to keep this as the baseline." ("Once confirmed, run ..." for a change waiting for confirmation): the host no longer matches the baseline until it is accepted again. It is not in the JSON document.
- Nothing else: no other `--output`.

## 6. Non-interactive use

`--yes` and `--confirm-timeout` are flags of `hardn`.

The policy, as a library function, `output.Confirmation`: **never prompt without a terminal on stdin; apply without asking only on an explicit yes.** Without a terminal, or with JSON output (stdout is a script's), a run without yes shows the plan, applies nothing, and exits 2 (`CONFIRMATION_REQUIRED`, naming `--yes`). It is about confirming changes: a plan with nothing to change asks nothing and exits 0, so a scheduled run on a hardened host is 0. With yes it applies without asking.

How the operation flags use it (`gatePlan`, `cmd/hardn/dns.go`):

- **`-c`, and `-w`'s and `-d`'s plans with no lockout risk:** on a terminal they apply without a question, `--yes` or not. With stdin not a terminal, a plan with changes is applied with `--yes`; without it, shown and not applied (`CONFIRMATION_REQUIRED`, exit 2).
- **`-w`'s and `-d`'s lockout-risk plans:** on a terminal (stdin and stdout), the hostname typed confirms them; off one they are refused (`PLAN_REFUSED`, exit 1), `--yes` or not. **`--yes` never applies a lockout-risk plan off a terminal.**
- **`-r`:** on a terminal it asks for the hostname typed for any plan with changes, `--yes` or not. Off one, a plain plan is applied with `--yes`, and without it `CONFIRMATION_REQUIRED`, exit 2; a lockout-risk plan is refused, `PLAN_REFUSED`, exit 1, `--yes` or not. With nobody logged in (cloud-init, a service, cron), the rows someone would have to confirm are skipped first (`NO_LOGIN`), so the rest is a plain plan, and the run is `incomplete`, exit 3.
- **With `--output json`** nothing is asked, on a terminal too: a lockout-risk plan is refused (`PLAN_REFUSED`, exit 1) as off one, and any other plan with changes needs `--yes` (`CONFIRMATION_REQUIRED`, exit 2, a terminal on stdin or not).
- **In a dry run** none of this applies: the plan is shown, nothing is asked, `--yes` plays no part.

If applying a lockout-risk plan off a terminal is ever wanted, it will be a separate flag, not `--yes`.

## 7. The human report

The same run, for a person, through `pkg/ui`'s components only: a check's status rows; a plan's changes with "No actual changes were made to your system."; an apply's steps, then "Operation Successful", the confirm countdown with when the change is rolled back ("at about …" when the deadline is approximate) and how to undo it now, or the error report naming what was rolled back (the change that failed too, when it had undone its own steps), how to finish a rollback that did not finish, and what undoes a change the journal did not cover; each finding as a warning with its code; each error with its code, a refusal by its why, and its fix as "To go on: …"; a step's failure that its change kind words (`steps.Failure`) by those words alone, its code on the step's line, and their next step. After the interactive flow, which draws the plan, the steps and "Operation Successful" itself, the countdown follows it. The flow lists the plan's findings before its confirmation, one line each, without their codes; after it come only those it did not list, a refused plan's, as warnings with their codes. A finding two changes carry is said once; the document keeps one per change. Its words may change; they are not part of this contract. As JSON, none of it is written to stdout.

## 8. The Markdown report

**`hardn system-details --output markdown`** writes **exactly one Markdown document on stdout**, for a person: an auditor or a manager. `system-details` is the one command with `--output markdown`; `-E` stays refused, and `> file` saves it. Any other value of `--output` is refused, exit status 2: `use --output json or --output markdown`. Built by `output.WriteMarkdown` (`pkg/output/markdown.go`) from the same run `Build` maps; goldens: `pkg/output/testdata/markdown/report.md` (a host read whole) and `report-not-read.md` (nothing read, as a user other than root).

**It is not a contract for a script**: its headings, words and layout may change in any release. A script reads the JSON document.

What it reads, and so what it holds beyond `--output json`'s document: the main menu's status checks (`controls.Status`, which only read), the header probe and the risk level over both. It reads hardn.yml, as `hardn config` does and never creating one: its deprecated values are findings. A hardn.yml that does not load is said on stderr, exit status 1, with nothing on stdout.

| Section | Holds |
|---|---|
| title | `hardn report`, with the hostname; then when it was made (UTC) and hardn's version |
| a note | only as a user other than root: `Not root: what only root can read shows Unknown.` |
| Host | hostname, `os.prettyName`, the platform and its support level (Supported, Best effort, Out of scope, Unlisted, Unknown), kernel, uptime, the time service, the clock and the server it follows (`details.time`), init, how sshd is started, container, Proxmox VE, sudo, doas (§1.3) |
| Risk level | the main menu's level and gloss, then every factor, each under its control's title; the pending reboot's under `Host` |
| Status | each control's row: the scored controls in the main menu's order, SSH Login, SSH Auth and SSH Port each its own (the main menu draws the three as one row, SSH): title, state in words ("Configured", where the main menu shows "+"), detail; then each row's `evidence` |
| Findings | `findings[]` (§1.7): code, detail, source, control; `No findings.` for none |
| Errors | `errors[]` (§1.8), only when a check failed; its row is Unknown |
| Addresses, Users, CPU and load, Disk, Memory, Last login | `details` (§1.10); `Not read` for a section that is `null` |
| Tools | `details.tools` (§1.10), in the System Details screen's words: `Running, 1 jail: sshd`, `No database`, `Not installed` |

**The exit status is 0** once the document is written, whatever the checks found: it reports and gates nothing. 1 for a hardn.yml that does not load or a failed write; 2 for a refused flag.

**No color, and nothing from the host is markup.** The document has no escape sequence, whatever `--color` says. Every string hardn did not write itself (a hostname, a file's line, a command's output, a user name, an error's text) is put on one line and written one of two ways:

- **as a code span**, for a value (a name, a path, an address, an evidence line): Markdown reads nothing inside one. Its backtick strings are longer than any run of backticks in it;
- **as escaped text**, for a sentence (a status detail, a finding): a backslash before each of `` \ ` * _ [ ] < > & | ~ $ # ! ``. A sentence holding `://`, `www.`, `@` or `mailto:`, which GitHub's Markdown links with no markup at all, is written as a code span instead.

A line end or a tab in a string is a space; any other control or format character (an escape sequence's ESC, a bidirectional override) is written out as `\uXXXX`, as the JSON document escapes it. In a table's cell a `|` is `\|`.
