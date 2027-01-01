# Files

The files hardn writes on a host. Every change to the host's configuration is shown before it is made, and the files it touches are backed up first: [safeguards.md](safeguards.md).

- Run All and the operation flags write the same files as the menu items.
- A rollback puts each of those files back as it was, and removes one that wasn't there. hardn's own files, below, are not backed up.
- What the programs hardn runs write is theirs, and not listed: `ufw`'s rules, firewalld's zones, a new user's home, a package's own files.

## Files a control writes

hardn's own files in the host's configuration directories:

| File | Written by | On | Removed by |
|---|---|---|---|
| `/etc/ssh/sshd_config.d/00-hardn.conf` | `2) SSH`: root login, password login, the port | every distribution | nothing: its lines are edited |
| `/etc/sudoers.d/hardn-grant-<user>` | `1) User`: Create User, Grant admin rights, Ask for password, Don't ask password | hosts with `sudo` | Remove admin rights |
| `/etc/doas.d/zz-hardn-<user>.conf` | the same items | hosts with `doas` (Alpine's default) | Remove admin rights |
| `~<user>/.ssh/authorized_keys` | `1) User`: Create User, Add SSH key, Remove SSH key | every distribution | nothing |
| `/etc/ufw/applications.d/hardn` | `3) Firewall`: Apply profiles | Debian, Ubuntu, Alpine | nothing |
| `/etc/sysctl.d/90-hardn.conf` | `4) Kernel`: Apply settings | every distribution | Remove settings |
| `/etc/apt/apt.conf.d/52hardn-auto-upgrades` | `5) Auto Updates`: Enable updates | Debian, Ubuntu | Disable updates |
| `/etc/chrony/sources.d/hardn.sources` | NTP Settings: Set servers | chrony that reads `sources.d`: Ubuntu 26.04, Debian, Proxmox | Remove servers |
| `/etc/systemd/timesyncd.conf.d/60-hardn.conf` | NTP Settings: Set servers | systemd-timesyncd: Debian, Ubuntu 24.04 and 22.04 | Remove servers |
| `/etc/rsyslog.d/60-hardn-forward.conf` | Syslog Settings: Set servers | every distribution but Alpine | Stop forwarding |

- NTP and Syslog Settings are under `8) Configuration`.
- `00-hardn.conf` is written only where `sshd_config` starts with the stock `Include /etc/ssh/sshd_config.d/*.conf`. Elsewhere the SSH items are refused.
- `authorized_keys` is edited where it exists, and made with `~/.ssh` where it doesn't.
- The kernel, NTP and syslog files start with a "Written by hardn" line. A file at one of those paths without it is not hardn's, and is left.

## hardn's own files

| File | What it holds |
|---|---|
| `/usr/local/bin/hardn` | the program. Put there by the install script, which also makes `/etc/hardn`: [install.md](install.md) |
| `/usr/bin/hardn`, a link to `/usr/local/bin/hardn` | so that `sudo` finds the program where it doesn't look in `/usr/local/bin`, as on RHEL and its family. Made by the install script, unless a `/usr/bin/hardn` is there |
| `/usr/bin/hardn`, `/usr/share/man/man1/hardn*.1.gz`, and `hardn`'s completion scripts in `/usr/share/bash-completion`, `/usr/share/zsh` and `/usr/share/fish` | the program, its man pages and its tab completions, put there by a [package](install.md#packages) in place of the install script |
| `/etc/hardn/hardn.yml` | the configuration. Created at the first run, if you say yes; saved by the screens. Other places hardn reads it from: [configuration.md](configuration.md) |
| `/etc/hardn/hardn.yml.example` | the example configuration. Written by a live run where it is missing |
| `/var/log/hardn.log`, `.1` to `.4` | hardn's log and its older copies |
| `/var/log/hardn/audit.jsonl`, `.1` to `.9` | the audit log and its older copies, root's alone |
| `/var/backups/hardn/<run>/` | one directory for each run: the copies and `manifest.json`. `backupPath` moves it |
| `/var/lib/hardn/pending.json`, `rollback.json`, `confirmed.json`, `reverted.json` | the change being applied or waiting for `hardn confirm`, a rollback under way, the last change confirmed, the last one the timer rolled back |
| `/var/lib/hardn/abandoned-<id>.json` | a rollback given up with `hardn rollback --abandon` |
| `/var/lib/hardn/journal.lock` | the lock on the files above |
| `/var/lib/hardn/controls/updates.auto.json` | what Enable updates changed, so that Disable undoes only that. Deleted by Disable |
| `/var/lib/hardn/files.json` | each file hardn created or edited, what Configuration's Changed Files lists. Backed up with each change, so a rollback puts it back |
| `/var/lib/hardn/baseline.json` | the baseline `hardn check --accept` saves |
| `/var/lib/hardn/release.json`, `release-ask.json` | the release check's last answer, and your answer to its question |
| `/var/lib/hardn/cve/` | the CVE check's files: the vulnerability data fetched from the vendor (Alpine: `secdb-v<branch>-main.json`, `-community.json` and `-last-update`; Debian: `debsecan-<codename>`; Ubuntu: `com.ubuntu.<series>.pkg.oval.xml.bz2`), `state.json`, when each was fetched, and `result.json`, the last check's result. Root's alone. Written only with `checkCVEs` on |
| `/var/lib/hardn-status/status.json` | the JSON `hardn status --save` writes, root's and the group `statusGroup` names. Written only by `--save` |
| `/run/hardn/` | the run lock (`engine.lock`), each run's working directory, removed when it ends, and under OpenRC the revert timer's `revert-<id>.pid`. Gone at a reboot |
| `/etc/systemd/system/hardn-boot.service`, or `/etc/init.d/hardn-boot` under OpenRC | the boot unit. Installed before the first change that could lock you out; removed at the first boot with nothing waiting |

`/var/lib/hardn` and `/run/hardn` are root's alone. A dry run writes neither `hardn.log` nor `hardn.yml.example`: each plan it shows adds one line to the audit log.

## Existing files hardn edits

hardn changes only the lines named here, and keeps each file's mode and owner:

| File | Edited by | On | What changes | Put back by |
|---|---|---|---|---|
| `/etc/chrony/chrony.conf`; `/etc/chrony.conf` on Rocky, Alma, RHEL, CentOS Stream, Oracle | NTP Settings: Set servers | hosts with chrony | its own servers switched off behind `#hardn: `; hardn's added under a comment where chrony reads no `sources.d` | Remove servers |
| `/etc/chrony/sources.d/ubuntu-ntp-pools.sources` | NTP Settings: Set servers | Ubuntu 26.04 | its pools switched off behind `#hardn: ` | Remove servers |
| `/etc/conf.d/ntpd` | NTP Settings: Set servers | Alpine | the `-p` words of `NTPD_OPTS` | Remove servers |
| `/etc/conf.d/syslog` | Syslog Settings: Set servers | Alpine | `-R` and `-L` added to `SYSLOGD_OPTS` | Stop forwarding |
| `/etc/dnf/automatic.conf` | `5) Auto Updates`: Enable updates | Rocky, Alma, RHEL, CentOS Stream, Oracle | `upgrade_type = security` | Disable updates |

What each distribution gets: [platforms.md](platforms.md).

## Older files

Files an earlier hardn wrote, and what hardn does with each now.

| File | Written by | What hardn does now |
|---|---|---|
| `/etc/ssh/sshd_config.d/manage.conf` | v0.3.x | `2) SSH`, Move old settings moves the lines sshd uses into `00-hardn.conf`, then removes the file |
| `/etc/ssh/sshd_config.d/hardn.conf` | unreleased builds after v0.3.2 | the same |
| `/etc/systemd/system/ssh.socket.d/listen.conf` | v0.3.x | Move old settings removes it, and where `ssh.socket` listens moves its port into `00-hardn.conf` first. It stays where `ssh.socket` takes its port from it |
| `/etc/ssh/sshd_config`, written whole | v0.3.x and the unreleased builds, on Alpine | Move old settings restores Alpine's stock layout, with hardn's lines in `00-hardn.conf`. Left where it has an `Include` now |
| `/etc/periodic/daily/apk-upgrade` | v0.3.x, on Alpine | Enable updates removes it: apk-cron's script replaces it. Until then the screen shows it as "Old Script" |
| `~<user>/.ssh_<user>/authorized_keys` | v0.3.x | still read by sshd: Move old settings keeps the `AuthorizedKeysFile` line that names it. hardn adds keys to `~/.ssh/authorized_keys` only |
| `/etc/sudoers.d/<user>` | v0.3.x | read, and named in the review of a change to that user's admin rights. Not changed, not removed |
| `/etc/sudoers.d/hardn-env-<user>` | v0.4.0 to v0.8.0 (the Environment screen, `-e`) | read and kept: it still keeps `HARDN_CONFIG` under sudo. No longer written. Delete it by hand |
| `<backupPath>/<date>/<file>.<time>.bak` | v0.3.x | ignored: `7) Backup` doesn't list them, and nothing removes them |
| `~<user>/.hushlogin` | v0.3.x | ignored: not read, not removed |

- hardn knows the SSH files and Alpine's script by their content: a file there that hardn didn't write is left.
- Move old settings is offered while one of the SSH files above is there, and the other SSH items are refused while one is. A file the move leaves, one with a `Match` block among them, has to be removed by hand.
- Each file a move or a removal takes away is backed up first, and a rollback puts it back.
- v0.3.x also rewrote the distribution's own `/etc/systemd/resolved.conf`, `/etc/resolvconf/resolv.conf.d/head`, `/etc/resolv.conf`, `/etc/apt/sources.list` and `/etc/apk/repositories`. hardn doesn't read them as its own or put them back.
