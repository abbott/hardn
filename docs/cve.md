# CVE checks

> [!IMPORTANT]
> `hardn` doesn’t write its own patches. For each CVE below, it checks whether the host has the vendor’s fix, alerts when the fix is missing, refuses any change the vulnerability would make unsafe, and installs the fix where it can.

## CVE-2026-123158, Alpine (aka "*sshole")
OpenSSH before 10.6p2 ([Alpine's advisory](https://alpinelinux.org/posts/2026-11-05-openssh-password-authentication-bypass/)), on musl without PAM, lets a password of 257 to 1024 bytes into an account whose password field is `*`, as a key-only account's is. hardn compares the installed `openssh-server` with each Alpine branch's first fixed release:
  - **The main menu's SSH row** reports an unfixed sshd (`SSH_SSHD_UNFIXED`, or `SSH_SSHD_UNFIXED_LATENT` with password login off), or an exposed host (`SSH_PASSWORD_BYPASS`, risk level Critical) where such an account can be reached by password. The main menu shows an alert for either.
  - **Creating a user is refused** (`USERS_PASSWORD_BYPASS`) on an unfixed sshd with password login on, since a new user's field is `*`.
  - **Turning password login on is refused** (`SSH_PASSWORDS_UNFIXED`) on an unfixed sshd, for the same reason.
  - **To fix it,** select `2) SSH`, then `5) Upgrade openssh`, or select `6) Run All`: hardn upgrades every openssh package, then reloads sshd. Or turn password login off: select `2) SSH`, then `2) Key-only login`.

## CVEs that updates fix

Off unless `checkCVEs: true` is in hardn.yml. hardn then lists each CVE that an installed package has and a waiting update fixes, with the package and the version that fixes it.

- **Where it shows.** Select `5) Auto Updates`: the `Security Fixes` row gives the count, and `Security fixes` opens the list. The main menu warns while the count is above zero. The risk level doesn't change.
- **What it lists.** Only CVEs that your host's own repositories have a fix for. A CVE with no fix yet isn't listed.
- **What it doesn't do.** It installs nothing and never refreshes package lists. Install with your system's normal update, or turn on Auto Updates.
- **When it runs.** Once each time hardn starts, beside the main menu. What it finds shows from the next screen.

| System | Vulnerability data | Sent over the network |
|---|---|---|
| Debian | security-tracker.debian.org, once a day | your IP and release |
| Ubuntu | security-metadata.canonical.com, once a day | your IP and release |
| Alpine | secdb.alpinelinux.org, once a day | your IP and release |
| Rocky, Alma, Oracle, RHEL | the host's own package cache | nothing |

Nothing about your packages leaves the host.

**Not checked.** The list's last section names packages hardn couldn't check: a package from another repository, an Ubuntu Pro fix, a version or kernel it doesn't recognize. A host is shown as "None waiting" only when every package was checked.

**Not covered.** Proxmox VE and CentOS Stream. On Rocky, Alma, Oracle and RHEL, a package held back by `exclude=` or a version lock isn't listed.

**Stale data.** The row says so when package lists are more than 7 days old or past their expiry date, or the vulnerability data is more than 3 days old.
