# First boot (cloud-init)

A new server can install hardn and apply your `hardn.yml` the first time it boots, with nobody logged in. [cloud-init](https://cloud-init.io) does it: most cloud images have it, and a provider takes its file as "user data".

## The file

```yaml
#cloud-config
ssh_pwauth: false            # no password login over SSH
disable_root: true           # no root login over SSH
package_update: true         # a new image may have no package lists
packages: [curl]
write_files:
  - path: /etc/hardn/hardn.yml
    content: |
      kernel: true
      enableAutoUpdates: true
runcmd:
  - curl -fsSL https://hardn.sh/install.sh | sh && /usr/local/bin/hardn -r --yes
```

- **SSH's basics are cloud-init's own**, in the first two settings. They apply to the user and keys cloud-init sets up.
- **`hardn.yml`** takes any key [Run All](run-all.md) reads.
- **Keep `hardn -r --yes` last.** cloud-init only notices when the last command fails.
- **To install one version**, use `| env HARDN_VERSION=<x.y.z> sh`.

## What it applies

| In `hardn.yml` | At first boot |
|---|---|
| `users`, `enableAutoUpdates`, `syslogServers`, `ntpServers`, `kernel` | applied |
| `permitRootLogin`, `sshAllowedUsers`, `sshListenAddress`, `enableUfwSshPolicy` | skipped until you log in and run `sudo hardn -r` |

A change that could lock you out has to be confirmed from a new SSH login, and at first boot nobody is there to do it. If `hardn.yml` asks for one, hardn skips it, applies the rest, and exits 3, which cloud-init reports as an error. Leave those keys out for a clean first boot.

**The firewall needs ufw installed.** Add it to `packages` if the image doesn't have it. On Alpine, add `iproute2` too. On Rocky, Alma, RHEL, CentOS Stream and Oracle, Run All leaves the firewall alone: turn it on from the menu's Firewall screen.

**A user hardn creates has no password**, so `sudo` refuses them until you set one with `sudo passwd <name>`. To let them use `sudo` without one, set `adminNoPassword: true` for that user, or let cloud-init create the admin.

## Check it

```sh
cloud-init status --long                  # done, or what failed
sudo less /var/log/cloud-init-output.log  # what hardn printed
sudo hardn status                         # how the server stands now
```
