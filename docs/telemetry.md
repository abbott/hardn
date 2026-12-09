# Telemetry

hardn has no telemetry. There is no account and no cloud service, and nothing about the host is sent to the project or to anyone else.

## The one request

hardn's own code can make one network request: the release check. It is off until someone answers yes to it, or sets [`checkReleases`](configuration.md#checkreleases-new-releases).

| | |
|---|---|
| To | `https://api.github.com/repos/abbott/hardn/releases/latest` |
| When | once a day at most, while the main menu is open |
| Sent | nothing about the host. GitHub sees the host's address and hardn's version (`User-Agent: hardn/<version>`) |
| Read | the latest release's tag, such as `v0.9.1` |
| Then | the main menu says a release is out. hardn never updates itself |

- **hardn asks first.** Before the main menu, on a terminal, as root: "Check for new hardn releases, once a day? [Y/n]:". Enter is yes; n is no.
- **A flag, a subcommand and `hardn check` make no request**, and don't ask.
- **To turn it off,** set `checkReleases: false` in `hardn.yml`. Off, hardn makes no network request at all.

## Requests the host makes

These are the host's own, to servers it already uses or that you name. hardn starts them; nothing in them goes to the project.

- **Packages.** Where a change needs a package, such as `ufw` or firewalld, hardn runs the host's package manager, which asks the repositories the host already uses.
- **Servers you name.** Set a syslog server and the host's logs go to it. Set NTP servers and the host asks them the time: [NTP and Syslog](ntp-syslog.md).
- **Installing.** The install script and `verify.sh` download from GitHub, before hardn runs: [install.md](install.md), [verify.md](verify.md).

## Check it

- **Read the code.** Two files hold every request hardn can make: [`cmd/hardn/release.go`](../cmd/hardn/release.go) and [`pkg/version/github/github.go`](../pkg/version/github/github.go). No other file uses Go's HTTP client, and none opens a connection of its own.
- **Read the log.** A release check that fails leaves its reason in `/var/log/hardn.log`.

What hardn writes on the host, and who can read it: [privacy.md](privacy.md#files-on-the-host), [files.md](files.md).
