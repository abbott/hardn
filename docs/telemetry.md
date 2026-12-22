# Telemetry

hardn has no telemetry. There is no account and no cloud service, and nothing about the host is sent to the project.

## The two checks

hardn's own code makes no network request unless one of two checks is on. Both are off by default.

| | Release check | CVE check |
|---|---|---|
| Key | [`checkReleases`](configuration.md#checkreleases-new-releases) | [`checkCVEs`](cve.md#cves-that-updates-fix) |
| To | `https://api.github.com/repos/abbott/hardn/releases/latest` | the distribution's vendor: `security-tracker.debian.org`, `security-metadata.canonical.com` (Ubuntu) or `secdb.alpinelinux.org` |
| When | once a day at most, while the main menu is open | once a day at most, while the main menu is open |
| Sent | nothing about the host | the host's release, in the URL, and the version of the file it already has. Nothing about its packages |
| Seen | the host's address and hardn's version (`User-Agent: hardn/<version>`) | the same |
| Read | the latest release's tag, such as `v0.9.1` | the release's vulnerability data, one file for every host on it (Alpine: three) |
| Then | the main menu says a release is out. hardn never updates itself | Auto Updates lists the CVEs that waiting updates fix. The check installs nothing |

- **hardn asks about the release check.** Before the main menu, on a terminal, as root: "Check for new hardn releases, once a day? [Y/n]:". Enter is yes; n is no. It never asks about the CVE check.
- **On Rocky, Alma, RHEL and Oracle the CVE check makes no request:** it reads the host's own package cache. Proxmox VE and CentOS Stream aren't covered, so it makes none there either.
- **A flag, a subcommand and `hardn check` make no request**, and don't ask.
- **To turn them off,** set `checkReleases: false` and `checkCVEs: false` in `hardn.yml`. With both off, hardn makes no network request of its own.

## Requests the host makes

These are the host's own, to servers it already uses or that you name. hardn starts them; nothing in them goes to the project.

- **Packages.** Where a change needs a package, such as `ufw` or firewalld, hardn runs the host's package manager, which asks the repositories the host already uses.
- **Servers you name.** Set a syslog server and the host's logs go to it. Set NTP servers and the host asks them the time: [NTP and Syslog](ntp-syslog.md).
- **Installing.** The install script and `verify.sh` download from GitHub, before hardn runs: [install.md](install.md), [verify.md](verify.md).

## Check it

- **Read the code.** Two packages hold every request hardn can make: [`pkg/version/github`](../pkg/version/github/github.go) for the release check and [`pkg/cve/fetch`](../pkg/cve/fetch/client.go) for the CVE check. [`cmd/hardn/release.go`](../cmd/hardn/release.go) and [`cmd/hardn/cve.go`](../cmd/hardn/cve.go) start them. No other file uses Go's HTTP client, which [a test](../pkg/cve/fetch/imports_test.go) checks, and none opens a connection of its own.
- **Read the log.** A check that fails leaves its reason in `/var/log/hardn.log`.

What hardn writes on the host, and who can read it: [privacy.md](privacy.md#files-on-the-host), [files.md](files.md).
