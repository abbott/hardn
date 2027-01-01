# Main menu

`sudo hardn` opens the main menu. Above the options it shows the risk level and a status row for each of options 1 to 5 and for AppArmor, or [SELinux](#selinux) where the distribution uses it: [The status rows](#the-status-rows). Each option shows the current state, and most configure it:

| Option | Displays | Configures |
|---|---|---|
| [1) User](users.md) | users, their admin rights (`sudo` or `doas`), SSH keys, password state; under Account Review, accounts with an empty password, a password that never expires or no login in 90 days, each with the command to run | create a user, grant or remove admin rights, ask or don't ask a password for them, add or remove an SSH key |
| [2) SSH](ssh.md) | root login, password login, the port, the listen address, allowed users, sshd's brute-force limit, as sshd reads them; every account's SSH keys, with weak and shared ones marked | root login off or key-only, password login off or on, the SSH port, the listen address, who is allowed to log in, key-based authentication, moves hardn's old sshd settings into `00-hardn.conf` |
| [3) Firewall](firewall.md) | `ufw` state, policy, rules, application profiles, and each listening port: open, blocked or local only | installs `ufw`, enables secure defaults (SSH let through, incoming denied, started at boot), disables it, applies profiles, limits repeated SSH connections. On Rocky, Alma, RHEL, CentOS Stream and Oracle: firewalld, without profiles or interfaces. On Proxmox: "View pve-firewall", read only |
| [4) Kernel](kernel.md) | the kernel's network and kernel settings against hardn's baseline, each with its value and what it means | sets the ones below the baseline in one file, `/etc/sysctl.d/90-hardn.conf`, and at once; puts the earlier values back. [More](kernel.md) |
| [5) Auto Updates](auto-updates.md) | whether the host updates itself | turns on unattended-upgrades (Debian, Ubuntu), apk-cron and crond (Alpine) or dnf-automatic's security updates (Rocky, Alma, RHEL, CentOS Stream, Oracle); turns off only what hardn turned on. Read only on Proxmox |
| [6) Run All](run-all.md) | what `hardn.yml` would change | one plan for the user, root login, the firewall, kernel settings, automatic updates, log forwarding and time servers. Where the firewall and root login both change, root login waits for the next Run All |
| [7) Backup](backup.md) | backups on or off, the backup path, past backup runs | automatic backup of modified configuration files, changes the path, restores a past run's files |
| [8) Configuration](configuration.md) | a menu of four screens | time servers and log forwarding |
| [9) System Details](system-details.md) | OS, kernel, the time service and the clock, addresses, listening ports, users, CPU, disk, memory, last logins, and whether fail2ban, AIDE and auditd are at work | nothing |
| [10) Logs](logs.md) | `/var/log/hardn.log` | nothing |

_The hardn status for **AppArmor** or **SELinux** only displays current state, nothing more._

From 90 days before a release's vendor support ends, the main menu says so, and every plan carries a warning. It changes nothing hardn does. The dates: [platforms.md](platforms.md#end-of-support).

"Warning: Pending reboot status unknown" means hardn can't tell, on every start, whether the host needs a reboot. The line under it says why: "Install dnf-plugins-core." (Rocky, Alma, RHEL, CentOS Stream, Oracle, where it is not installed; Auto Updates installs it), "Not supported on" the distribution, or "See /var/log/hardn.log." It costs the risk level 10 points. A check that fails once, such as while another dnf runs, shows nothing and costs nothing. The host block shows only a pending reboot.

## The status rows

```
  [+] User                 + non-root, sudo
                             ~ passwordless sudo
  [ ] SSH                  Review ~ password auth on
                             ~ Default port (22)
  [+] Firewall             + deny incoming
  [ ] Kernel               Review ~ 6 unset
  [+] Auto Updates         + unattended-upgrades
  [+] AppArmor             + 10 profiles enforced

   -  Syslog               192.0.2.50:514 TCP
                             ~ Unreachable
```

- **`+` means Configured.**
- **Review** means not configured: the row needs work. Partial and Unknown keep their words. After the word, `~` and what hardn found: `Review ~ no ufw`.
- **A row that doesn't apply shows why alone**: `in a container`, `no SSH server`.
- The same on every screen's own row. `hardn check`, the JSON and the Markdown report keep the words "Configured", "Not Configured" and "Not Applicable".
- **A line starting with `~`** under a row says what else lowers the risk level, or what hardn could not read.
- **NTP and Syslog have a row only with a problem**, under the others: the host's value, and the problem under it. For example a clock not in sync, or a syslog server that is unreachable. No time service, and no log forwarding, are a problem only where `hardn.yml` names servers for it. These rows never change the risk level.

### AppArmor on Alpine

Alpine comes with AppArmor turned off. The row then says `Review ~ off in kernel` and earns no points, as on any other host without it.

hardn doesn't turn it on: it needs a restart, and a profile can stop a program from working. To do it yourself, with console access to the host:

1. Install it: `doas apk add apparmor apparmor-profiles`
2. Load its profiles at boot: `doas rc-update add apparmor boot`
3. Add `apparmor=1 security=apparmor` to the kernel's command line, in the file your host has:
   - `/etc/update-extlinux.conf`: inside the quotes of `default_kernel_opts`. Then run `doas update-extlinux`.
   - `/boot/limine/limine.conf`: at the end of the `cmdline:` or `kernel_cmdline:` line.
   - `/etc/default/grub`: inside the quotes of `GRUB_CMDLINE_LINUX_DEFAULT`. Then run `doas grub-mkconfig -o /boot/grub/grub.cfg`.
4. Restart. The row now says how many profiles are enforced, such as `+ 78 profiles enforced`.

If a program stops working, `doas dmesg | grep DENIED` shows what AppArmor refused.

### SELinux

On Rocky, Alma, RHEL, CentOS Stream and Oracle the last row is SELinux, not AppArmor:

| Row | Meaning | Points |
|---|---|---|
| `+ enforcing` | denies what its policy doesn't allow, and will after a restart | 10 |
| `Partial ~ permissive after restart`, `Partial ~ disabled after restart` | enforcing now, but not from the next restart | 5 |
| `Partial ~ permissive` | logs what it would deny, and denies nothing | 0 |
| `Review ~ disabled` | off | 0 |

hardn doesn't turn enforcing on: it needs a restart, and a file with the wrong label can stop SSH. To do it yourself, with console access to the host:

1. If SELinux is disabled, set `SELINUX=permissive` in `/etc/selinux/config` and restart. The restart labels every file, which can take a while.
2. In permissive, use the host as usual, then see what would have been denied: `sudo ausearch -m AVC,USER_AVC -ts boot`. Fix that first.
3. Set `SELINUX=enforcing` in `/etc/selinux/config` and restart.

`selinux=0` or `enforcing=0` on the kernel's command line overrides the file: `cat /proc/cmdline` shows them.

## The risk level

The line above the rows, such as `Moderate ≈ medium security`, is a score of 100 made from the rows:

| Row | Points |
|---|---|
| User | 10 |
| SSH | 40: root login 15, password login 20, port 5 |
| Firewall | 20 |
| Kernel | 5 |
| Auto Updates | 15 |
| AppArmor or SELinux | 10 |

- A row earns its points when configured, half when Partial, and none when it needs review or hardn can't read it. A Partial row that protects nothing yet, such as a firewall that allows incoming or a permissive SELinux, earns none.
- A row that doesn't apply, such as AppArmor in a container, is left out, and the others make up the 100.
- Some findings cost points of their own, each shown as a line under its row, in the host block for a pending reboot, or as the warning for a reboot status unknown: a pending reboot or its status unknown, 30 days up without automatic updates, a second root account, an empty password, sudo without a password, ufw rules that may block SSH after a restart, an unpatched sshd.
- A firewall that blocks SSH, or an sshd that lets anyone log in, makes it Critical whatever the score.

| Score | Level |
|---|---|
| below 25 | Critical ≈ no security |
| 25 | High ≈ weak security |
| 50 | Moderate ≈ medium security |
| 75 | Low ≈ strong security |
| 95, with none of those lines | Minimal ≈ hardened security |
