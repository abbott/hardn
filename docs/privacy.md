# Privacy

hardn runs on your host and reports to no one. This page lists the network requests hardn can make, the files it writes on the host, what happens to a message you send the project, and what its website records.

## Network requests

- **Nothing, unless you turn it on.** hardn has no telemetry, no account and no cloud service.
- **The release check.** Off unless you answer yes or set `checkReleases`. On, hardn asks `api.github.com` for the latest release's tag, once a day at most. Nothing about the host is sent: GitHub sees the host's address and hardn's version (`User-Agent: hardn/<version>`). See [configuration.md](configuration.md#checkreleases-new-releases).
- **The CVE check.** It lists the known vulnerabilities (CVEs) in your installed packages that a waiting update fixes, so you can see what an update is worth before you install it. Off unless you set `checkCVEs`. On, hardn fetches your release's vulnerability data from its vendor, once a day at most: `security-tracker.debian.org`, `security-metadata.canonical.com` or `secdb.alpinelinux.org`. The vendor sees the host's address, its release and hardn's version (`User-Agent: hardn/<version>`); nothing about your packages is sent. On Rocky, Alma, Oracle and RHEL it makes no request. See [cve.md](cve.md#cves-that-updates-fix).
- **Packages.** Where a change needs a package, such as `ufw` or firewalld, hardn runs the host's package manager, which asks the repositories the host already uses.
- **Servers you name.** Set a syslog server and the host's logs go to it. Set NTP servers and the host asks them the time. See [ntp-syslog.md](ntp-syslog.md).
- **Installing.** The install script and `verify.sh` download from GitHub, before hardn runs: [install.md](install.md), [verify.md](verify.md).

GitHub's own privacy statement covers what GitHub receives.

## Files on the host

hardn reads the host's account names, SSH public keys, addresses, host name and settings, to show them and to plan a change. It writes these on the host, where they stay:

- **Its log and audit log**, which can name the user who ran a command.
- **Backups** of the files a change touches.
- **The record of a change** that is waiting, confirmed or rolled back.

Each file and who can read it: [files.md](files.md). hardn sends none of them anywhere.

`hardn system-details --output json` and `--output markdown` write a report of the host for you to hand over. Read it before you share it.

## Your messages

| Where | What it is for |
|---|---|
| `help@hardn.sh` | details too private for a public post, such as host names and addresses ([SUPPORT.md](../.github/SUPPORT.md)) |
| `security@hardn.sh` | vulnerability reports ([SECURITY.md](../.github/SECURITY.md)) |
| `conduct@hardn.sh` | Code of Conduct reports ([CODE_OF_CONDUCT.md](../.github/CODE_OF_CONDUCT.md)) |
| GitHub | issues, discussions and pull requests, which everyone can read |

- **The maintainer alone reads the three mailboxes.**
- **Used only to answer you** and to fix what you reported. It is not sold or shared.
- **Kept 12 months** after the matter closes, then deleted.
- **To have your mail deleted sooner**, ask at the address you wrote to.
- **We never ask for passwords, keys or remote access.**

## The hardn.sh website

hardn.sh counts its visits with [Umami](https://umami.is), open source analytics on a server the project runs. No one else receives the data.

- **No cookies**, and nothing that follows you to another site.
- **What a visit records:** the page, the site you came from, your browser, operating system, device type, language and country.
- **Your address is not kept.** It is used to work out the country and to tell one visit from another, as a hash with a salt that changes.
- **Clicks and scrolling**, for about 15% of visits: where on a page they happen, as positions only, added up across visits. What you type and what a page shows you are not recorded.
- **No session replay.**

## Local-only processing

hardn is a program you run. Reading a host, planning a change and applying it all happen on that host. The release check and the CVE check are opt-in and apart from that work. The release check uses nothing hardn read from the host; the CVE check sends only the host's release, to fetch that release's data, and compares it with the packages on the host. The project doesn't host hardn, can't reach the hosts it runs on, and processes no data on anyone's behalf. Whoever runs a host stays responsible for its data, under the laws that apply to them.

hardn comes with no warranty: see sections 15 and 16 of the [LICENSE](../LICENSE).
