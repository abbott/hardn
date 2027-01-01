# hardn (next release)

> **Draft: every line is proposed until the maintainer approves the words.** At the release candidate this file becomes `docs/releases/v<x.y.z>.md`, the release's whole body, and this note is cut.

## Added

- **Restore a backup run.** Each run in Backup (7) now has Restore files, which puts its files back as they were before that change. You see each difference first, then confirm, and a restore can be undone. See [Restoring a run](../backup.md#restoring-a-run).
- **Harden a new server as it first boots.** A cloud-init file installs hardn and applies your `hardn.yml`, with nobody logged in. SSH and firewall changes wait until you log in. See [First boot](../first-boot.md).
- **Alpine 3.25 is supported.** Every change was refused there before.

## Changed

- **Alpine 3.23 is now best effort.** hardn still changes it, with a warning in every plan.
- **Listening ports show the service behind them.** System Details has a row for each service, with its ports and where they listen, and says when it isn't set to start at boot, or runs under no service. Firewall names every service on a port, where it named one program. Cockpit on Rocky, listed as "systemd" before, is now "cockpit.socket". See [Listening ports](../system-details.md#listening-ports).
- **`hardn -r` exits 3 when it refused a change and did the rest**, or left one to its next run, and ends by naming them. It exited 0, so a script or cron read success. A run waiting for `hardn confirm` still exits 0. In the JSON, `result.outcome` is then `incomplete`; `schemaVersion` stays 1.
- **With nobody logged in**, such as from cron, `hardn -r` says so for each SSH and firewall change it skips. It said it couldn't tell how you logged in.
- **SELinux now counts toward the risk level, as AppArmor does.** On RHEL, Rocky, Alma, CentOS Stream and Oracle, the main menu shows SELinux in AppArmor's place, worth the same 10 points. See [SELinux](../main-menu.md#selinux).
- **AppArmor turned off on Alpine now lowers the risk level**, as it does on Debian and Ubuntu. An Alpine server that read `Minimal ≈ hardened security` reads `Low ≈ strong security` until you turn it on. See [AppArmor on Alpine](../main-menu.md#apparmor-on-alpine).
- **A container with only port 22 left to change now gets the best risk level**, `Minimal ≈ hardened security`. It read `Low ≈ strong security`. Minimal now starts at a score of 94, not 95.

## Fixed

- **`sudo hardn` works after the install script on RHEL, Rocky, Alma, CentOS Stream and Oracle.** `sudo` there doesn't look in `/usr/local/bin`, so `sudo hardn`, and the `sudo hardn confirm` hardn tells you to run, said "command not found". The script now links `/usr/bin/hardn`. On a host that has hardn already, run it again. See [Install script](../install.md#install-script).
