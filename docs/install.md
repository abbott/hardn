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
- Link `/usr/bin/hardn` to it where `sudo` doesn't look in `/usr/local/bin`, as on RHEL, Rocky, Alma, CentOS Stream and Oracle, so that `sudo hardn` works there. A `/usr/bin/hardn` that is already there is left as it is, and sudoers isn't changed.

**Its output** marks each step: `[+]` passed, `(x)` stopped, with nothing installed. "See docs/verify.md to check provenance" means the attestation wasn't checked. The closing lines say what was installed and what to run. A terminal shows the marks as ⛛ and ⨳, in color unless `NO_COLOR` is set.

To pin a version, set `HARDN_VERSION` (v0.4.0 and later; earlier releases have no `SHA256SUMS`):

```sh
curl -fsSL https://raw.githubusercontent.com/abbott/hardn/main/install.sh | sudo env HARDN_VERSION=0.4.0 sh
```

With `HARDN_VERSION`, the script then asks the GitHub API once for the latest release's tag, and says when it is newer, such as "hardn v0.9.1 available (https://github.com/abbott/hardn)". It waits 5 seconds at most; if GitHub doesn't answer, nothing is said and the install stands.

The first time hardn runs **live**, it writes `/etc/hardn/hardn.yml.example`. _On a terminal, a run that finds no hardn.yml offers to create one, except in a dry run._ Its questions, an NTP and a syslog server among them: [configuration.md](configuration.md#1-interactive-creation).

## Why root

The install script needs `sudo` (or `doas`) for two reasons:

- **hardn changes the system**, so it runs as root: SSH, the firewall, users and updates are root's to change. Commands that only read, such as `hardn status`, run without it.
- **Lockout protection needs a program only root can change.** After a change that could lock you out, a timer runs hardn again, as root, to roll the change back unless you confirm it. If another user could change the program, they would choose what root runs when the timer fires.

So the script installs `/usr/local/bin/hardn`, owned by root, and a package installs `/usr/bin/hardn` the same way.

**hardn checks this before each lockout-risk change.** The program, and every directory above it, must be owned by root and writable by neither its group nor others. Where one is not, such as a copy in a home directory, hardn refuses the change: [safeguards.md](safeguards.md).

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

5. On RHEL, Rocky, Alma, CentOS Stream and Oracle, add the link the script makes, for `sudo hardn`:

   ```sh
   sudo ln -s /usr/local/bin/hardn /usr/bin/hardn
   ```

## Packages

From v0.12.1, releases have a `.deb`, an `.rpm` and an `.apk` for each Linux build, amd64 and arm64. A package installs `/usr/bin/hardn` and creates `/etc/hardn`; from v0.13.0 it also installs the man pages (`man hardn`) and tab completions for bash, zsh and fish. It runs no script and needs no other package.

If the install script was used on the host before, remove `/usr/local/bin/hardn`: it comes first in `PATH`. The package replaces the script's link at `/usr/bin/hardn`, where there is one.

### From the Repository

`pkg.hardn.sh` is a signed repository for each package manager, so `apt upgrade`, `dnf upgrade` and `apk upgrade` update hardn with the rest of the host.

**Debian, Ubuntu, Proxmox**

```sh
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://pkg.hardn.sh/apt/hardn.asc | sudo tee /etc/apt/keyrings/hardn.asc >/dev/null
printf 'Types: deb\nURIs: https://pkg.hardn.sh/apt\nSuites: stable\nComponents: main\nSigned-By: /etc/apt/keyrings/hardn.asc\n' |
  sudo tee /etc/apt/sources.list.d/hardn.sources >/dev/null
sudo apt update && sudo apt install hardn
```

**RHEL, Rocky, Alma, CentOS Stream, Oracle**

```sh
sudo tee /etc/yum.repos.d/hardn.repo >/dev/null <<'EOF'
[hardn]
name=hardn
baseurl=https://pkg.hardn.sh/rpm
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://pkg.hardn.sh/rpm/hardn.asc
EOF
sudo dnf install hardn
```

**Alpine**

```sh
doas wget -O /etc/apk/keys/hardn.rsa.pub https://pkg.hardn.sh/apk/hardn.rsa.pub
echo https://pkg.hardn.sh/apk | doas tee -a /etc/apk/repositories
doas apk update && doas apk add hardn
```

The apt and dnf repositories are signed by one OpenPGP key, `hardn package <pkg@hardn.sh>`. `dnf` shows a fingerprint before it imports the key: the key's on RHEL 10 and its family, the signing subkey's on RHEL 9 and its family.

```
FF0A 11A0 3207 FFEA 14FB  CA9A DD1C 6242 EA25 378B    the key
FA7F 06A6 B7B7 C813 7B2D  AFA8 7533 B7F3 03AE 5B63    its signing subkey, to 2028-12-08
```

More on what is signed, and how to check it: [verify.md](verify.md#the-package-repository).

### From a Release

Each package is also a release asset: `hardn-linux-amd64.deb`, `hardn-linux-arm64.rpm` and so on.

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

- A release's packages carry no distribution signature, which is why Alpine needs `--allow-untrusted`. Check `SHA256SUMS` as above, and [the attestation](verify.md#the-linux-packages), before installing.
- A package installed this way is not updated by `apt upgrade`, `dnf upgrade` or `apk upgrade` unless the host also has [the repository](#from-the-repository). Without it, install the next release's package the same way.

## Build from Source

You need Go 1.26 or later ([install Go](https://go.dev/doc/install)), git and make. If your Go is older than 1.27.5, `go` fetches 1.27.5 by default, because releases are built with it (the `toolchain` line in go.mod).

```sh
git clone https://github.com/abbott/hardn.git
cd hardn
make build       # build/hardn, for this machine
make linux       # build/hardn-linux-amd64 (also: `make arm` for linux-arm64, `make darwin`)
sudo cp build/hardn /usr/local/bin/hardn
```

On RHEL and its family, add the link too: [Install Manually](#install-manually), step 5.

`make build` runs `go build ./cmd/hardn` with the release's flags. A bare `make` runs the project's checks, not a build ([contributing.md](contributing.md)).

`make install` builds, then installs `build/hardn` as `$(DESTDIR)$(PREFIX)/bin/hardn`: `/usr/local/bin/hardn` by default. `PREFIX=/usr` installs to `/usr/bin`, and `DESTDIR` stages the install under another directory, as a package build does. On an SELinux host keep it in a `bin` directory: the revert timer runs only a binary labeled `bin_t`.

## On a First Boot

A new server can install hardn and apply `hardn.yml` as it first boots, with cloud-init: [first-boot.md](first-boot.md).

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
- **sudo: hardn: command not found:** `sudo` doesn't look in `/usr/local/bin` on this host. Run the install script again, which links `/usr/bin/hardn`, or use `sudo /usr/local/bin/hardn`.

## Updating

To update, run the  [Install Script](../README.md#install) command again. Where hardn came from [the repository](#from-the-repository), the host's own upgrade updates it; from a release's [package](#from-a-release), install the next release's package.

## Uninstall

Removing hardn doesn't undo its changes to the host: users, SSH settings, firewall rules and the rest stay. To undo one, use its screen first, such as Kernel's Remove settings ([files.md](files.md) lists each file and what removes it).

1. **Nothing waiting.** If `/var/lib/hardn/pending.json` exists, a change waits for `hardn confirm`: confirm it, or undo it with `sudo hardn rollback <id>`. If `rollback.json` does, a rollback stopped partway, and the same command finishes it. The revert timer and the boot unit run hardn, so they need it installed until then.
2. **The boot unit,** if it is there:

   ```sh
   # systemd
   sudo systemctl disable hardn-boot.service
   sudo rm /etc/systemd/system/hardn-boot.service
   sudo systemctl daemon-reload
   # OpenRC (Alpine)
   doas rc-update del hardn-boot default
   doas rm /etc/init.d/hardn-boot
   ```

3. **The program.** Installed by the script, by hand or by `make install`: `sudo rm /usr/local/bin/hardn`, then the link, if there is one: `[ ! -L /usr/bin/hardn ] || sudo rm /usr/bin/hardn`. From a package: `sudo apt remove hardn`, `sudo dnf remove hardn` or `doas apk del hardn`. The repository, if added, is `/etc/apt/sources.list.d/hardn.sources` and `/etc/apt/keyrings/hardn.asc`, `/etc/yum.repos.d/hardn.repo`, or the `pkg.hardn.sh` line in `/etc/apk/repositories` and `/etc/apk/keys/hardn.rsa.pub`.
4. **hardn's own files,** optionally: the configuration in `/etc/hardn`, the logs (`/var/log/hardn.log*`, `/var/log/hardn/`), the backups (`/var/backups/hardn`, or `backupPath`), its state (`/var/lib/hardn`) and the file `hardn status --save` writes (`/var/lib/hardn-status`). A backup is the only copy of a file as it was before hardn changed it, so keep the backups if you may want one back.

   ```sh
   sudo rm -rf /etc/hardn /var/log/hardn /var/log/hardn.log* /var/lib/hardn /var/lib/hardn-status /var/backups/hardn
   ```
