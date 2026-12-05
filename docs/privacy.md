# Privacy

hardn runs on your host and reports to no one. This page says what leaves a host, what stays on it, and what the project receives when you write to it.

## What leaves a host

- **Nothing, unless you turn it on.** hardn has no telemetry, no account and no cloud service.
- **The release check.** Off unless you answer yes or set `checkReleases`. On, hardn asks `api.github.com` for the latest release's tag, once a day at most. Nothing about the host is sent: GitHub sees the host's address and hardn's version (`User-Agent: hardn/<version>`). See [configuration.md](configuration.md#checkreleases-new-releases).
- **Packages.** Where a change needs a package, such as `ufw` or firewalld, hardn runs the host's package manager, which asks the repositories the host already uses.
- **Servers you name.** Set a syslog server and the host's logs go to it. Set NTP servers and the host asks them the time. See [ntp-syslog.md](ntp-syslog.md).
- **Installing.** The install script and `verify.sh` download from GitHub, before hardn runs: [install.md](install.md), [verify.md](verify.md).

GitHub's own privacy statement covers what GitHub receives.

## What stays on a host

hardn reads the host's account names, SSH public keys, addresses, host name and settings, to show them and to plan a change. It keeps:

- **Its log and audit log**, which can name the user who ran a command.
- **Backups** of the files a change touches.
- **The record of a change** that is waiting, confirmed or rolled back.

Each file and who can read it: [files.md](files.md). hardn sends none of it anywhere.

`hardn system-details --output json` and `--output markdown` write a report of the host for you to hand over. Read it before you share it.

## What the project receives

| Channel | What it is for | Who can read it |
|---|---|---|
| `help@hardn.sh` | details too private for a public post, such as host names and addresses ([SUPPORT.md](../.github/SUPPORT.md)) | the maintainer |
| `security@hardn.sh` | vulnerability reports ([SECURITY.md](../.github/SECURITY.md)) | the maintainer |
| `conduct@hardn.sh` | Code of Conduct reports ([CODE_OF_CONDUCT.md](../.github/CODE_OF_CONDUCT.md)) | the maintainer |
| GitHub issues, discussions and pull requests | bugs, requests, questions, code | everyone |

- **Used only to answer you** and to fix what you reported. It is not sold or shared.
- **Kept 12 months** after the matter closes, then deleted.
- **To have your mail deleted sooner**, ask at the address you wrote to.
- **We never ask for passwords, keys or remote access.**

## Your data is yours

hardn is a program you run. The project doesn't host it, can't reach your hosts, and processes no data on your behalf. You stay responsible for the data on your hosts, under the laws that apply to you.

hardn comes with no warranty: see sections 15 and 16 of the [LICENSE](../LICENSE).
