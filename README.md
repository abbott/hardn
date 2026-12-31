<img width="2300" height="520" alt="hardn banner" src="https://github.com/user-attachments/assets/2de09464-c96b-4a74-a0b6-ca64454d2de0" />

# Hardn

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/abbott/hardn/badge)](https://scorecard.dev/viewer/?uri=github.com/abbott/hardn)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16458/badge)](https://www.bestpractices.dev/projects/16458)
[![SLSA 3](https://slsa.dev/images/gh-badge-level3.svg)](docs/verify.md#verify-a-release)
[![Signed with Sigstore](https://img.shields.io/badge/Signed%20with-Sigstore-blue)](docs/verify.md#verify-a-release)
[![zizmor](https://img.shields.io/badge/%F0%9F%8C%88-zizmor-white?labelColor=white)](https://zizmor.sh/)
![GitHub Actions Workflow Status](https://img.shields.io/github/actions/workflow/status/abbott/hardn/ci.yml)
[![Release](https://badgen.net/github/release/abbott/hardn?label=release&color=6b34db)](https://github.com/abbott/hardn/releases/latest)

<!-- [![License](https://img.shields.io/github/license/abbott/hardn?color=6b34db)](LICENSE) -->
<!-- [![License: AGPL v3](https://img.shields.io/badge/License-AGPL_3-blue.svg)](LICENSE) -->

Simple, precise hardening for Linux servers.
> For Debian, Ubuntu, Alpine, RHEL, Rocky, Alma, CentOS Stream, Oracle Linux, and Proxmox.

For anyone administering a Linux server, container or virtual machine without a security team: homelab enthusiasts, students, and small organizations such as schools, clinics and nonprofits.

[Install](#install) •
[Quick Start](#quick-start) •
[Documentation](#documentation)

<img width="1328" height="1678" alt="hardn menu" src="https://github.com/user-attachments/assets/46b65159-b49e-43ea-a64e-fdb0ac53566e" />

## What It Does

`sudo hardn` displays a [**risk level**](docs/main-menu.md#the-risk-level) for the host's users, SSH, firewall, kernel settings, automatic updates and AppArmor or SELinux, and a menu for each:

| # | Option | Description |
|---|---|---|
| 1 | User | Manage: users, admin rights, SSH keys; review accounts |
| 2 | SSH | Manage: root login, password login, the port; list SSH keys |
| 3 | Firewall | Manage: `ufw` or firewalld, with SSH let through; show listening ports |
| 4 | Kernel | Manage: network and kernel settings (sysctl) |
| 5 | Auto Updates | Manage: automatic updates |
| 6 | Run All | Queue: options 1 to 5, ntp, syslog |
| 7 | Backup | Manage: backups of the files hardn changes |
| 8 | Configuration | Manage: `hardn.yml`, ntp, syslog |
| 9 | System Details | Display: host details |
| 10 | Logs | Display: `/var/log/hardn.log` |

AppArmor and SELinux are displayed, not configured. What each option shows and changes: [main-menu.md](docs/main-menu.md).

> [!IMPORTANT]
> `hardn` should be part of a broader security strategy, not a _"set it and forget it"_ solution — regular security audits, updates, and monitoring are still required.

## How It Works

1. **Plan.** hardn reads the host and shows what will change, with diffs. Some changes are refused at this point, with the reason and what to do (see [safeguards.md](docs/safeguards.md)).
2. **Review.** A change that can't lock you out asks y/N. A change that could lock you out (SSH, enabling the firewall, some user changes, Run All) asks you to type the hostname.
3. **Apply.** The files a change touches are backed up first (with backups off, only those a rollback needs). A step that fails rolls the whole change back.
4. **Confirm or revert.** After a lockout-risk change, a timer starts (3 minutes by default). Open a new SSH connection from another machine, to the new port if the change moved it, and run `sudo hardn confirm`. If nobody confirms in time, the change is rolled back. `sudo hardn rollback <id>` undoes it sooner.

`sudo hardn -n` is a dry run: it shows each plan and changes nothing. What hardn refuses, the revert timer and backups: [safeguards.md](docs/safeguards.md).

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/abbott/hardn/main/install.sh | sudo sh
```
_When a host uses `doas` (Alpine), pipe to `doas sh` instead of `sudo sh`._

The script installs the latest release as `/usr/local/bin/hardn`, after checking its SHA-256 against the release's `SHA256SUMS`, and its attestation too when gh 2.68.0 or later is installed and signed in. The SHA-256 shows the download matches the release; only the attestation shows the release was built by hardn's workflow from its tag. 

> [!NOTE]
> - To update, run it again.
> - Pinning a version, installing by hand, building from source and troubleshooting: [install.md](docs/install.md). With a pinned version, the script also asks GitHub whether a newer release is out.
> - Checking a release yourself, offline too: [verify.md](docs/verify.md).

## Quick Start

`hardn` needs root (e.g., `sudo hardn` or `doas hardn`), except `--version`, `--help`, `--print-logs`, `completion`, `config`, `status`, and `system-details`. See [why](docs/install.md#why-root).

```sh
hardn -h                        # help: usage flags and commands
hardn config -h                 # help for `config` command
hardn config                    # show hardn.yml

# output system details report as JSON file
hardn system-details --output json > web-01.json

# output the report to hand over, as Markdown
hardn system-details --output markdown > web-01.md

sudo hardn                      # no flag: opens the main menu
sudo hardn -n -r                # show Run All's plan
```

<details>
<summary>Full options list (<code>hardn --help</code>)</summary>

```
$ hardn --help

A simple hardening tool for Debian, Ubuntu, Proxmox, Alpine, Rocky, Alma, RHEL,
CentOS Stream and Oracle Linux.

Usage:
  hardn [flags]
  hardn [command]

Available Commands:
  check            Compare the host with its saved baseline
  completion       Print the shell completion script for bash, zsh or fish
  config           Show hardn.yml: the file hardn reads and each key's value
  confirm          Keep the change that is waiting for confirmation
  help             Help about any command
  rollback         Undo the journaled change
  status           Show how the host stands: its risk level and each control's state
  system-details   Display detailed system summary

Flags:
      --ascii                      Use ASCII glyphs only (or set HARDN_ASCII=1)
      --color auto|always|never    When to color the output; auto colors a
                                   terminal unless NO_COLOR is set or TERM is
                                   dumb (default auto)
  -f, --config string              Specify configuration file path
  -w, --configure-ufw              Configure UFW
      --confirm-timeout duration   How long a lockout-risk change waits for sudo
                                   hardn confirm before it is rolled back, such
                                   as 300 or 5m (default 3m, at least 1m;
                                   hardn.yml's confirmTimeout)
  -c, --create-user                Create hardn.yml's users, each with sudo access
  -d, --disable-root               Disable root SSH access
  -n, --dry-run                    Dry run mode (preview changes without
                                   applying)
  -h, --help                       help for hardn
      --no-color                   Deprecated: use --color=never
      --output string              Print the result in this format (json), with
                                   one of -c, -d, -w or -r
      --plain                      Plain output: ASCII glyphs, no color, no
                                   animation (or set HARDN_PLAIN=1)
  -p, --print-logs                 Print logs
  -r, --run-all                    Run all hardening steps
      --theme dark|light|auto      The color theme; auto asks the terminal for
                                   its background (or set HARDN_THEME; default
                                   dark)
  -u, --username string            With -c: create this user alone
  -v, --version                    Show version information
      --yes                        Apply a plan without a terminal to confirm it
                                   on; a lockout-risk plan still needs one

Use "hardn [command] --help" for more information about a command.
```

</details>

> [!TIP]
> See [help.md](docs/help.md) for every flag and command, scripts and cron, exit statuses and JSON. 

### hardn.yml
See [configuration.md](docs/configuration.md) for every `hardn.yml` key.

## Supported Distributions

| Distribution | Supported | End of life schedule |
|---|---|---|
| Debian | `13`, `12` | `13`: 2030-06-30, `12`: 2028-06-30 (the end of LTS) |
| Ubuntu | `26.04`, `24.04`, `22.04` | `26.04`: May 2031, `24.04`: May 2029, `22.04`: May 2027 (without Ubuntu Pro) |
| Alpine | `3.25`, `3.24`, `3.23`, `3.22` | `3.25`: 2028-11-01, `3.24`: 2028-06-01, `3.23`: 2027-11-01, `3.22`: 2027-05-01, `3.21`: 2026-11-01 |
| RHEL, Rocky, Alma | `10`, `9` | `10`: 2035-05-31, `9`: 2032-05-31 (RHEL without the paid add-on) |
| CentOS Stream | `10`, `9` | `10`: 2030-05-31, `9`: 2027-05-31 |
| Oracle | `10`, `9` | `10`: June 2035, `9`: June 2032 (the end of Premier Support) |
| Proxmox | `9` | `9`: not announced, so no warning; `8`: August 2026 |

> [!NOTE]
> Raspberry Pi OS 64-bit is supported as Debian, 32-bit is not.

- **Best effort**: the vendor still supports it. hardn changes it, but makes no promises, and every plan carries a warning (`PLATFORM_BEST_EFFORT`).
- **Out of scope**: Alpine 3.21 and 3.20, Proxmox 8, Ubuntu's interim releases, and any version not in the table. hardn shows the screens and refuses every change.
- **Custom distributions**: on Proxmox and Raspberry Pi OS, every plan warns that a change safe on Debian can break them (`PLATFORM_CUSTOM`). TrueNAS manages its own system, so hardn shows the screens and refuses every change.
- **End of life schedule**: when each release's free security updates end, as hardn knows them.
- **End of support**: from 90 days before a release's vendor support ends, the main menu says so.
- **Tested**: CI runs the tests on the container image of each Supported release but Proxmox, Ubuntu 22.04, and Alpine 3.23 and 3.22 (Debian, Ubuntu, Alpine, Rocky, Alma, CentOS Stream, Oracle, and Red Hat's UBI for RHEL), and a release waits for them. Proxmox VE has no image: its support is tested against synthetic Proxmox VE 9 files. Since v0.6.0, the release notes name the real hosts a release was tested on, or say that it changed only wording.

What differs on Alpine, on Rocky, Alma, RHEL, CentOS Stream and Oracle, on Proxmox, TrueNAS and Raspberry Pi OS: [platforms.md](docs/platforms.md).

## Security

- **No telemetry.** `hardn` asks GitHub for its latest tag once a day, if you allow it. With `checkCVEs` on, it fetches your release's vulnerability file from its vendor once a day, which shows the vendor your IP and release and nothing about your packages; on Rocky, Alma, Oracle and RHEL it reads the package cache and makes no request. No account or cloud service required.
- **Privacy.** The network requests hardn can make, the files it writes on the host, and how your messages are handled: [privacy.md](docs/privacy.md).
- **Releases.** Each binary has [SLSA](https://slsa.dev) Build Level 3 provenance and a [Sigstore](https://www.sigstore.dev/) signature, and a rebuild of a tag is byte-identical: [verify.md](docs/verify.md).
- **CVEs.** hardn checks for the vendor's fix to a CVE that makes one of its changes unsafe, today one on Alpine: [cve.md](docs/cve.md).
- **Reporting.** Report security problems as [SECURITY.md](.github/SECURITY.md) says, **<ins>not in a public issue</ins>**.
- **Other bugs.** Use the [bug report form](https://github.com/abbott/hardn/issues/new?template=bug_report.yml): your OS and version, and the steps to reproduce.

## Documentation

| Page | What it covers |
|---|---|
| [main-menu.md](docs/main-menu.md) | the menu, its status rows and risk level, a page for each screen |
| [help.md](docs/help.md) | flags, commands, exit statuses, output |
| [configuration.md](docs/configuration.md) | `hardn.yml` and `HARDN_CONFIG` |
| [safeguards.md](docs/safeguards.md) | refusals, the revert timer, backups |
| [install.md](docs/install.md) | install by hand, build from source, troubleshooting |
| [first-boot.md](docs/first-boot.md) | a new server that hardens itself, with cloud-init |
| [verify.md](docs/verify.md) | release provenance and how to check it |
| [platforms.md](docs/platforms.md) | Alpine, Rocky, Alma, RHEL, CentOS Stream, Oracle and Proxmox |
| [files.md](docs/files.md) | the files hardn writes and edits, older ones too |
| [cve.md](docs/cve.md) | the CVEs hardn checks for |
| [privacy.md](docs/privacy.md) | network requests, the files on the host, your messages |
| [terms.md](docs/terms.md) | the license in plain words, and use of the name |
| [architecture.md](docs/architecture.md) | the packages, a change's path, what hardn depends on |
| [security.md](docs/security.md) | what hardn protects against, and why its design holds |
| [output.md](docs/reference/output.md) | the JSON document and its codes |
| [hardn.linux](ansible_collections/hardn/linux/README.md) | the Ansible collection: roles, report, refusals |
| [roadmap.md](docs/roadmap.md) | planned features |

## FAQ

<details>
<summary>Ansible and scripts exist, why use hardn?</summary>

hardn reads the host first, shows each change with diffs before it happens, refuses an SSH or firewall change it can't show to be safe, and rolls back a lockout-risk change that nobody confirms. It works on one host at a time, from a menu. Use Ansible to apply global settings to many hosts at once: the `hardn.linux` collection runs hardn on each of them. [install.md](docs/install.md#ansible-collection), [GOVERNANCE.md](.github/GOVERNANCE.md#what-hardn-is-not)

</details>

<details>
<summary>Is VPS supported?</summary>

Yes, with a supported distribution: a VPS is a virtual machine. hardn secures the host directly on your VPS provider. [main-menu.md](docs/main-menu.md)

</details>

<details>
<summary>Which Linux distributions are supported?</summary>

Those in [Supported Distributions](#supported-distributions), at the releases listed there. What differs on each: [platforms.md](docs/platforms.md)

</details>

<details>
<summary>What about a distribution or release that isn't listed?</summary>

On an unlisted release of a listed distribution, hardn shows its screens and refuses every change. On any other distribution, it doesn't start. Arch Linux and Fedora Server are on the roadmap, with no date; to ask for another, use the [feature request form](https://github.com/abbott/hardn/issues/new?template=feature_request.yml). [roadmap.md](docs/roadmap.md#platforms)

</details>

<details>
<summary>Does it work on Proxmox VE or TrueNAS?</summary>

Proxmox VE 9 is supported, with a warning on every plan. On a node, hardn makes root's SSH login key-only rather than off, leaves SSH on port 22, and only reads the firewall (pve-firewall). TrueNAS writes its own files back, so hardn shows its screens and refuses every change: use TrueNAS's web UI. [platforms.md](docs/platforms.md#proxmox)

</details>

<details>
<summary>Does it run on ARM, such as a Raspberry Pi?</summary>

On 64-bit ARM, yes: each release has a linux-arm64 build, and 64-bit Raspberry Pi OS is treated as Debian, with warnings. There is no 32-bit ARM build, so 32-bit Raspberry Pi OS and armv7 aren't supported. [platforms.md](docs/platforms.md#raspberry-pi-os)

</details>

<details>
<summary>Can it lock me out, and what if it does?</summary>

hardn refuses an SSH or firewall change it can't show to be safe, such as turning password login off while an admin has a password and no key. If a change still cuts you off, wait: unless `sudo hardn confirm` comes from a new SSH connection within 3 minutes (by default), the change is rolled back, across a reboot too. [safeguards.md](docs/safeguards.md)

</details>

<details>
<summary>Can I undo a change?</summary>

Until a lockout-risk change is confirmed, `sudo hardn rollback <id>` undoes it. Otherwise, most screens undo their own change, such as Kernel's Remove settings or NTP's Remove servers. [safeguards.md](docs/safeguards.md)

</details>

<details>
<summary>Can it run unattended, from a script or cron?</summary>

Yes. Off a terminal hardn never asks: `--yes` applies a change that can't lock you out, and one that could is refused even with it. Exit statuses say what happened, the flags, `check` and `system-details` print JSON with `--output json`, and `hardn check` from cron tells you when a host is no longer as you left it. [help.md](docs/help.md#flags-and-commands)

</details>

<details>
<summary>Does it send data anywhere?</summary>

No: hardn makes no network request unless you turn one on. Two checks are optional (default: off). Once a day, the release check compares the host's hardn version with GitHub.com: [configuration.md](docs/configuration.md#checkreleases-new-releases). And `checkCVEs` fetches your release's vulnerability data from its vendor: [cve.md](docs/cve.md#cves-that-updates-fix).

</details>

<details>
<summary>Is it a compliance tool?</summary>

No: hardn certifies nothing, and it isn't a vulnerability scanner or a substitute for monitoring and audits. `hardn system-details --output markdown` writes a report of each control and its evidence, to hand to an auditor. [GOVERNANCE.md](.github/GOVERNANCE.md#what-hardn-is-not)

</details>

<details>
<summary>How do I check a release is genuine?</summary>

Check its attestation, which shows hardn's workflow built the binary from its tag. `verify.sh` checks it with gh; the page also shows how for a binary already installed, and offline. [verify.md](docs/verify.md#verify-a-release)

</details>

<details>
<summary>What does it cost?</summary>

hardn is free software under the GNU AGPL v3 [LICENSE](LICENSE), with no warranty. 

</details>

## How to Help

I provide `hardn`, and my commitment to it, as a public service. In order of what helps most:

1. **Star** [the repository](https://github.com/abbott/hardn), so others find it.
2. **Share** it with anyone who runs a Linux server.
3. **Request a feature** with the [feature request form](https://github.com/abbott/hardn/issues/new?template=feature_request.yml). Requests shape what's prioritized and built in future releases. Found a bug? Use the [bug report form](https://github.com/abbott/hardn/issues/new?template=bug_report.yml).
4. **Sponsor** through [GitHub Sponsors](https://github.com/sponsors/abbott), to fund continued development and maintenance, and the direct help that schools, clinics and nonprofits receive: [SUPPORT.md](.github/SUPPORT.md#help-for-schools-clinics-and-nonprofits).
5. **Contribute** code: read [contributing.md](docs/contributing.md) before opening a pull request, and [GOVERNANCE.md](.github/GOVERNANCE.md) for the project's mission.

## Origin

hardn began as `hardn.sh`, a script I wrote and used for years to harden containers and VMs. It needed a rewrite to stay maintainable, so I adopted Go and published hardn in March 2025. Enjoy! :tumbler_glass:

Built with the libraries in [acknowledgments.md](docs/acknowledgments.md).

## [License](LICENSE)

GNU AGPL v3

hardn comes with no warranty, and its authors accept no liability for its use: see sections 15 and 16 of the license.

As an end-user, you can use hardn freely. The license’s terms apply when you pass hardn on to others, modified or otherwise, or offer a modified version as a service.

Terms of use, the name "hardn" included: [terms.md](docs/terms.md).

Copyright © 2025-2026 Bruce Abbott
