# Hardening measures

The twelve measures hardn puts on a host. Each answers one common way into a server, and each is a screen or a setting you can read before you change it.

| # | Measure | What it answers | Where |
|---|---|---|---|
| 1 | A non-root admin user | work done as root, where one mistake or one stolen login is the whole host | [Users](users.md) |
| 2 | Admin rights that ask a password | a stolen session that becomes root without one | [Users](users.md#yml) |
| 3 | SSH keys, per user | passwords that can be guessed, and keys that are weak or shared | [SSH](ssh.md) |
| 4 | No root login over SSH | attacks on the one account every server has | [SSH](ssh.md) |
| 5 | No password login over SSH | brute force | [SSH](ssh.md) |
| 6 | The SSH port | scans of port 22 | [SSH](ssh.md) |
| 7 | A firewall that denies by default | services reachable that were never meant to be | [Firewall](firewall.md) |
| 8 | Kernel settings | spoofed and redirected traffic, and leaks of kernel memory | [Kernel](kernel.md) |
| 9 | Automatic security updates | known vulnerabilities left unpatched | [Auto Updates](auto-updates.md) |
| 10 | Log forwarding | logs an intruder can erase, because they are only on the host | [Syslog Settings](ntp-syslog.md#syslog-settings) |
| 11 | Time servers | a clock that is wrong, which breaks logs and certificates | [NTP Settings](ntp-syslog.md#ntp-settings) |
| 12 | Backups of changed files | a change that can't be undone | [Backup](backup.md) |

## What each one does

1. **A non-root admin user.** hardn creates a user with admin rights (`sudo`, or `doas`) and their own SSH keys, so that nobody has to log in as root.
2. **Admin rights that ask a password.** The rule hardn writes for a new admin asks their password. A rule without one is opt-in, per user (`adminNoPassword`), and lowers the risk level.
3. **SSH keys, per user.** Each user logs in with their own key. hardn lists every key sshd reads, by account, and marks a weak key (DSA, or RSA under 2048 bits) and a key more than one account holds.
4. **No root login over SSH.** Root login is turned off, or left to keys alone. hardn refuses to turn it off unless another admin can still log in and become root.
5. **No password login over SSH.** sshd accepts keys only.
6. **The SSH port.** sshd is moved off port 22, which is where scans look first.
7. **A firewall that denies by default.** `ufw`, or firewalld on Rocky Linux, AlmaLinux, RHEL, CentOS Stream and Oracle Linux: incoming connections are denied, SSH is let through, and the firewall starts at boot.
8. **Kernel settings.** 19 settings of the kernel (sysctl) are raised to hardn's baseline in one file, `/etc/sysctl.d/90-hardn.conf`: redirects, source routing, SYN cookies, the reverse-path filter, kernel addresses and more.
9. **Automatic security updates.** unattended-upgrades on Debian and Ubuntu, apk-cron on Alpine, dnf-automatic's security updates on the others.
10. **Log forwarding.** Every message the host logs is sent to each syslog server `hardn.yml` names, over UDP, TCP or TLS.
11. **Time servers.** The host's time service uses the servers `hardn.yml` names.
12. **Backups of changed files.** The files a change touches are backed up before it is applied, and a step that fails rolls the whole change back.

## How they are applied

- **One at a time,** from each measure's screen on the [main menu](main-menu.md).
- **All at once,** with [Run All](run-all.md): one plan for a new host, from `hardn.yml`.
- **Shown first, always.** Each change is a plan, with diffs, before anything is written. One that could lock you out is rolled back unless you confirm it from a new connection: [Safeguards](safeguards.md).

## The risk level

The main menu scores the host from six rows. User reads measures 1 and 2; SSH reads 4, 5 and 6; Firewall, Kernel and Auto Updates read 7, 8 and 9. The sixth row, AppArmor or [SELinux](main-menu.md#selinux), is shown and scored, never configured, so it is not one of the twelve. How the score is made: [the risk level](main-menu.md#the-risk-level).

> [!IMPORTANT]
> These measures are part of a broader security strategy, not all of one. Audits, updates and monitoring are still required.
