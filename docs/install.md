# Installing hardn

## Install script

```sh
curl -fsSL https://raw.githubusercontent.com/abbott/hardn/main/install.sh | sudo sh
```
_When a host uses `doas` (Alpine), pipe to `doas sh` instead of `sudo sh`._

**The script will**:

- Find the latest release through the GitHub API (or take `HARDN_VERSION`, below), and its asset for the system: `hardn-linux-amd64`, `hardn-linux-arm64` or `hardn-darwin-amd64`. There is no armv7 build, so on armv7 it stops.
- Check the asset's SHA-256 against the release's `SHA256SUMS`, and its attestation too when gh 2.68.0 or later is installed and signed in. If a check fails, it installs nothing. Without gh, it installs on the SHA-256 alone and points to [verify.md](verify.md), which has the commands that check the attestation. The SHA-256 shows the download matches the release; only the attestation shows the release was built by hardn's workflow from its tag.
- Install `/usr/local/bin/hardn` and create `/etc/hardn`.

**Its output** marks each step: `[+]` passed, `(x)` stopped, with nothing installed. "See docs/verify.md to check provenance" means the attestation wasn't checked. The closing lines say what was installed and what to run. A terminal shows the marks as ⛛ and ⨳, in colour unless `NO_COLOR` is set.

To pin a version, set `HARDN_VERSION` (v0.4.0 and later; earlier releases have no `SHA256SUMS`):

```sh
curl -fsSL https://raw.githubusercontent.com/abbott/hardn/main/install.sh | sudo env HARDN_VERSION=0.4.0 sh
```

With `HARDN_VERSION`, the script then asks the GitHub API once for the latest release's tag, and says when it is newer, such as "hardn v0.9.1 available (https://github.com/abbott/hardn)". It waits 5 seconds at most; if GitHub doesn't answer, nothing is said and the install stands.

The first time hardn runs **live**, it writes `/etc/hardn/hardn.yml.example`. _On a terminal, a run that finds no hardn.yml offers to create one, except in a dry run._ Its questions, an NTP and a syslog server among them: [configuration.md](configuration.md#1-interactive-creation).

## Install Manually

1. Visit the [Releases](https://github.com/abbott/hardn/releases) page.
2. Download the asset corresponding to your system (e.g., `hardn-linux-amd64`):

   ```sh
   curl -LO https://github.com/abbott/hardn/releases/latest/download/hardn-linux-amd64
   ```

3. [Verify it](verify.md#verify-a-release) (*optional, but recommended*)
4. Install, set permissions, and test:

   ```sh
   sudo install -m 0755 hardn-linux-amd64 /usr/local/bin/hardn
   hardn -h     # help
   ```

## Packages

Releases after v0.12.0 have a `.deb`, an `.rpm` and an `.apk` for each Linux build: `hardn-linux-amd64.deb`, `hardn-linux-arm64.rpm` and so on. A package installs `/usr/bin/hardn` and creates `/etc/hardn`. It runs no script and needs no other package.

```sh
curl -fLO https://github.com/abbott/hardn/releases/latest/download/hardn-linux-amd64.deb
curl -fLO https://github.com/abbott/hardn/releases/latest/download/SHA256SUMS
grep ' hardn-linux-amd64.deb$' SHA256SUMS | sha256sum -c -
sudo apt install ./hardn-linux-amd64.deb
```

| Distribution | File | Install |
|---|---|---|
| Debian, Ubuntu, Proxmox | `.deb` | `sudo apt install ./hardn-linux-amd64.deb` |
| RHEL, Rocky, Alma, CentOS Stream, Oracle | `.rpm` | `sudo dnf install ./hardn-linux-amd64.rpm` |
| Alpine | `.apk` | `doas apk add --allow-untrusted ./hardn-linux-amd64.apk` |

- The packages carry no distribution signature, which is why Alpine needs `--allow-untrusted`. Check `SHA256SUMS` as above, and [the attestation](verify.md#the-linux-packages), before installing.
- There is no package repository yet, so `apt upgrade`, `dnf upgrade` and `apk upgrade` don't update hardn. To update, install the next release's package the same way.
- If the install script was used on the host before, remove `/usr/local/bin/hardn`: it comes first in `PATH`.

## Build from Source

You need Go 1.26 or later ([install Go](https://go.dev/doc/install)), git and make. If your Go is older than 1.27.4, `go` fetches 1.27.4 by default, because releases are built with it (the `toolchain` line in go.mod).

```sh
git clone https://github.com/abbott/hardn.git
cd hardn
make build       # build/hardn, for this machine
make linux       # build/hardn-linux-amd64 (also: `make arm` for linux-arm64, `make darwin`)
sudo cp build/hardn /usr/local/bin/hardn
```

`make build` runs `go build ./cmd/hardn` with the release's flags. A bare `make` runs the project's checks, not a build ([contributing.md](contributing.md)).

## Ansible Collection

The `hardn.linux` collection runs hardn on each host from Ansible ([its README](../ansible_collections/hardn/linux/README.md)). hardn must already be installed on each host. Releases ship it from v0.12.0. Download `hardn-ansible.tar.gz` and `SHA256SUMS` from a release, where `<x.y.z>` is its version, check both the SHA-256 and the attestation ([verify.md](verify.md#the-ansible-collection)), and only then install it:

```sh
curl -fLO https://github.com/abbott/hardn/releases/download/v<x.y.z>/hardn-ansible.tar.gz
curl -fLO https://github.com/abbott/hardn/releases/download/v<x.y.z>/SHA256SUMS
grep ' hardn-ansible.tar.gz$' SHA256SUMS | sha256sum -c -
gh attestation verify hardn-ansible.tar.gz --repo abbott/hardn \
  --cert-identity https://github.com/abbott/hardn/.github/workflows/build.yml@refs/tags/v<x.y.z> \
  --source-ref refs/tags/v<x.y.z> --deny-self-hosted-runners
ansible-galaxy collection install hardn-ansible.tar.gz
```

Or from git, at a release's tag, which neither `SHA256SUMS` nor the attestation covers:

```sh
ansible-galaxy collection install git+https://github.com/abbott/hardn.git#/ansible_collections/hardn/linux/,v<x.y.z>
```

## Troubleshooting

- **Permission issues:** Not run as root, the script stops before downloading anything and prints the command to use, piped to `sudo sh` (or `doas sh`).
- **Missing curl:** If `curl` is not installed, use your package manager to install it (e.g., `sudo apt-get install curl` on Debian/Ubuntu; `doas apk add curl` or `sudo apk add curl` on Alpine).
- **hardn not found:** If `/bin/sh: hardn: not found` appears, `/usr/local/bin` is not in this shell's `PATH`. Run `/usr/local/bin/hardn`, or `export PATH=/usr/local/sbin:/usr/local/bin:$PATH` first.

## Updating

To update, run the  [Install Script](../README.md#install) command again. Where hardn came from a [package](#packages), install the next release's package.

