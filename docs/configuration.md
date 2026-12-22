# Hardn Configuration

This document explains how to configure `hardn`, the simple hardening tool for Linux.

`8) Configuration` opens a menu of its own:

| Option | Displays | Configures |
|---|---|---|
| 1) hardn.yml | which `hardn.yml` hardn read and each key's value | `hardn.yml` alone: Edit a setting saves one key, after showing the lines that change. [More](#editing-from-the-menu) |
| [2) NTP Settings](ntp-syslog.md#ntp-settings) | the service that keeps the host's time, whether the clock is in sync, the servers it uses and where each is set | makes that service use `hardn.yml`'s servers in place of its own; puts its own back. [More](ntp-syslog.md#ntp-settings) |
| [3) Syslog Settings](ntp-syslog.md#syslog-settings) | the host's logger, the syslog servers it sends logs to, by whose file, and the servers `hardn.yml` names | sends every log to `hardn.yml`'s servers over UDP, TCP or TLS; stops only what hardn set. [More](ntp-syslog.md#syslog-settings) |
| [4) Changed Files](#changed-files) | the files hardn created and the existing files it edited, under the menu item that wrote them | nothing |

## Configuration File Locations

`hardn` searches for a YAML configuration file in the following order:

1. Path specified with `--config` or `-f` flag
2. Environment variable `HARDN_CONFIG` (if set)
3. `/etc/hardn/hardn.yml` (system-wide configuration)
4. `~/.config/hardn/hardn.yml` (XDG Base Directory specification)
5. `~/.hardn.yml` (traditional dot-file in home directory)
6. `./hardn.yml` (the directory `hardn` runs in)

The flags that change the host (`-c`, `-d`, `-w`, `-r`) say which file they read on stderr: "Using configuration from: <path>". The main menu shows nothing before it starts; its `8) Configuration`, then `1) hardn.yml`, shows which file was read, or run `sudo hardn config`.

## Creating a Configuration File

You can create a configuration file in several ways:

### 1. Interactive Creation

On first run, `hardn` will offer to create a default configuration file interactively if no existing config is found.

Say yes and it asks seven things: a username, the SSH port, automatic updates, an SSH key, an NTP server, a syslog server (then its protocol), and last "Check for new hardn releases, once a day? [Y/n]:", Enter yes. The file it writes holds `checkReleases` either way. The username and the key are written as one entry of [`users`](users.md#yml); a key with no username isn't saved.

The NTP and syslog questions take one server each, and Enter skips them. The syslog server is `host` or `host:port`, port 514 (6514 for TLS) unless given. Its protocol is asked next: udp, tcp or tls, Enter tcp; tls asks a CA file and is refused without one. An answer hardn can't set, such as an IPv6 address, is refused and asked again. The answers only fill [`ntpServers`](ntp-syslog.md#ntp) and [`syslogServers`](ntp-syslog.md#syslog): Run All sets them, or Set servers on each screen. On Alpine's default logger a TCP server is refused when it is set: answer udp. At the main menu, say no and it asks that one question next, when it is due: see [`checkReleases`](#checkreleases-new-releases).

### 2. Manual Creation

Copy the example configuration and customize it:

```bash
# For system-wide configuration (as root)
sudo mkdir -p /etc/hardn
sudo cp /etc/hardn/hardn.yml.example /etc/hardn/hardn.yml
sudo nano /etc/hardn/hardn.yml

# For user configuration
mkdir -p ~/.config/hardn
cp /etc/hardn/hardn.yml.example ~/.config/hardn/hardn.yml
nano ~/.config/hardn/hardn.yml
```

### 3. Using the Default Configuration

If you decline, hardn goes on with its defaults and writes no hardn.yml. A live run still writes `/etc/hardn/hardn.yml.example`.
<!-- show/link default values -->

## Editing from the menu

`8) Configuration`, then `1) hardn.yml`, then `1) Edit a setting` changes one key at a time. hardn checks what you type and asks again if it can't be used, shows the lines that would change, and asks before saving. The rest of the file and its comments stay, and the file is backed up first.

- **It edits** `users`, `sshPort`, `permitRootLogin`, `enableUfwSshPolicy`, `syslogServers`, `ntpServers`, `kernel`, `confirmTimeout`, `checkReleases`, `checkCVEs` and `enableAutoUpdates`.
- **`permitRootLogin` is typed:** `no`, `prohibit-password`, `forced-commands-only` or `yes`.
- **Lists take one entry a save:** Add or Remove. A syslog server asks its address, protocol, port and, for TLS, its CA file.
- **`users` has Add user, Remove user, Add key and Remove key.** A name's form is checked as Create User checks it, and it can't be `root` or listed twice. A key is added to one user, and shown by type, comment and fingerprint. `adminNoPassword` is edited by hand.
  - **In a file that still has `username`, `sshKeys` or `adminNoPassword`**, the first save writes that user to `users` and empties the three old keys. The lines are shown before the save.
- **Change protocol** changes one syslog server's protocol. A port left at the default follows the new protocol's; another port is kept.
- **It only saves.** A line after the save says where the key acts: Run All, NTP Settings or Syslog Settings. Saving `sshPort` never changes sshd: change the port under `2) SSH`.
- **Other keys keep their own screen:** the firewall's lists (Firewall), `enableBackups` and `backupPath` (Backup). `dryRun` is edited by hand.
- **`-n` is never saved.** In a dry run the lines are shown and nothing is written.
- **With no hardn.yml there is nothing to edit:** start hardn again to create one.
- **On Alpine,** where the logger is busybox syslogd, a TCP or TLS syslog server gets a line saying it is UDP only, and to use Change protocol.

## Changed Files

`Configuration`, then `Changed Files` lists the files hardn has written on this host:

- **Created by hardn:** files that weren't there before, such as `/etc/sysctl.d/90-hardn.conf`.
- **Edited by hardn:** existing files it changed, such as `/etc/chrony/chrony.conf`.
- **Each file is under the menu item that last wrote it.** A file hardn removed, or put back as it was, isn't listed.
- **hardn's own files aren't listed:** [files.md](files.md#hardns-own-files). Nor are a package's own files.
- **The list starts with this release.** Files written by earlier releases aren't on it.
- **It only reads** `/var/lib/hardn/files.json`. A change that is rolled back takes its files off the list.

## Environment Variable

You can set the `HARDN_CONFIG` environment variable to specify a configuration file location. This is particularly useful in automation scripts or when you want to maintain multiple configurations.

### Using with sudo or doas

`sudo` and `doas` drop most environment variables, `HARDN_CONFIG` among them, so `sudo hardn` doesn't see it. Any of these gets hardn the file:

```bash
# Name the file
sudo hardn -f "$HARDN_CONFIG"
```

```bash
# Pass the variable on sudo's command line (needs a rule for ALL commands, the usual admin rule)
sudo HARDN_CONFIG="$HARDN_CONFIG" hardn
```

```bash
# Under doas
doas env HARDN_CONFIG="$HARDN_CONFIG" hardn
```

Or put the file at `/etc/hardn/hardn.yml`, where hardn looks first.

- **A line an earlier hardn (before the next release) wrote still works.** `/etc/sudoers.d/hardn-env-<user>` keeps `HARDN_CONFIG` under sudo until you delete it: `sudo rm /etc/sudoers.d/hardn-env-<user>`. Under doas, hardn's rule in `/etc/doas.d/zz-hardn-<user>.conf` keeps its `setenv { HARDN_CONFIG }` while User Management changes the rule, and loses it when Remove admin rights removes the rule.

#### **Persistent Across Sessions**
To make configuration persist across reboots and new shell sessions, add it to your shell's startup file by issuing the following command for your respective shell:

##### **For Bash**

```bash
# For persistent configuration, add to your shell profile
echo 'export HARDN_CONFIG=$HOME/.config/hardn/hardn.yml' >> ~/.bashrc
# Reload the file to apply the changes
source ~/.bashrc 
```
##### **For Zsh**

```bash
echo 'export HARDN_CONFIG=$HOME/.config/hardn/hardn.yml' >> ~/.zshrc
# Reload the file to apply the changes
source ~/.zshrc
```

##### **For Fish**

```fish
set -Ux HARDN_CONFIG $HOME/.config/hardn/hardn.yml
```

If the environment variable is unavailable, restart your terminal.

<!-- #### **Temporary (Current Session Only)**
If you just need the variable for the current terminal session, run:

```bash
export HARDN_CONFIG=$HOME/hardn.yml
```

This setting will reset when you close the terminal or log out. -->

## Command Line Flags

You can specify a different configuration file with the `-f` flag or environment variable:

```bash
# Using command line flag
sudo hardn -f /path/to/custom-config.yml
```

## Configuration Options

For a complete list of configuration options, see the example configuration file at `/etc/hardn/hardn.yml.example`.

| Key | Page |
|---|---|
| `users` | [Users](users.md#yml) |
| `sshPort`, `permitRootLogin`, `sshAllowedUsers`, `sshListenAddress` | [SSH](ssh.md#yml) |
| `ufwAppProfiles`, `ufwTrustedInterfaces` | [Firewall](firewall.md#yml) |
| `kernel` | [Kernel](kernel.md#yml) |
| `enableAutoUpdates`, `enableUfwSshPolicy` | [Run All](run-all.md#yml) |
| `enableBackups`, `backupPath` | [Backup](backup.md#yml) |
| `syslogServers`, `ntpServers` | [NTP and Syslog](ntp-syslog.md#yml) |
| `confirmTimeout` | [Safeguards](safeguards.md#yml) |
| `dryRun` | [Dry run](help.md#dry-run) |
| `checkReleases` | [below](#checkreleases-new-releases) |
| `checkCVEs` | [CVEs that updates fix](cve.md#cves-that-updates-fix) |
| `statusGroup` | [hardn status](help.md#hardn-status): the group that reads `hardn status --save`'s file |

**Keys nothing reads are warned.** `dmzSubnet`, the package lists (`linuxCorePackages`, `linuxDmzPackages`, `linuxLabPackages`, `pythonPackages`, `nonWslPythonPackages`, `pythonPipPackages`, `alpineCorePackages`, `alpineDmzPackages`, `alpineLabPackages`, `alpinePythonPackages`), the repository keys (`debianRepos`, `proxmoxSrcRepos`, `proxmoxCephRepo`, `proxmoxEnterpriseRepo`, `proxmoxPackagePatterns`, `alpineTestingRepo`), `useUvPackageManager`, `lang`, `language`, `lcAll`, `tz` and `pythonUnbuffered` are still accepted. Where hardn.yml sets one to other than its default, hardn warns, such as "hardn.yml's dmzSubnet isn't used".

**`ufwAllowedPorts`, `enableAppArmor` and `enableLynis` aren't used.** Where hardn.yml sets one to other than its default, hardn warns, such as "hardn.yml's enableLynis isn't used".

**`logFile` is retired.** hardn always writes and reads `/var/log/hardn.log`. A file that sets `logFile` to another path is still accepted, and hardn warns: "hardn.yml's logFile, <path>, isn't used".

### `checkReleases`: new releases

```yaml
checkReleases: true                 # off unless set or answered yes
```

Off, the default where no one answered, hardn makes no request to GitHub. On, the main menu says when a newer release is out, such as "v0.9.1 available", under the repository link. As root, `hardn --version` says it too, from the last check's answer.

- **One request a day at most**, to `https://api.github.com/repos/abbott/hardn/releases/latest`, while the main menu is open. The menu never waits for it: the answer shows the next time the menu is drawn.
- **Nothing about the host is sent.** GitHub sees the host's address and hardn's version (`User-Agent: hardn/<version>`).
- **Only the release's tag is read**, and shown only where it is a version such as `v0.9.1`.
- **"Release check failed"** means the last check got no answer; `/var/log/hardn.log` has the reason. hardn tries again a day later.
- **No request for a flag or a subcommand.** `--version` only reads the last answer, which root alone can read.
- **In a dry run too.** It changes nothing on the host but its own file. A dry run writes no log, so a check that fails there leaves no reason in it.
- **hardn doesn't update itself.** Install the release with [install.sh](install.md).
- The last answer is kept in `/var/lib/hardn/release.json`, root's alone.

**hardn asks.** Before the main menu, on a terminal, as root: "Check for new hardn releases, once a day? [Y/n]:". Enter is yes, n or no is no, and any other answer is taken as no, which hardn says. The end of the input or Ctrl-C is no answer. A flag, a subcommand and `hardn check` don't ask, nor does `-n`. The one exception: a flag run that creates hardn.yml asks it with the other first-run questions.

- **Creating hardn.yml:** it is the last question, and the file holds your answer.
- **A hardn.yml without the key**, such as one from an older install: hardn asks, then writes your answer to the file, yes or no. The rest of the file and its comments stay. If the file can't be edited in place, hardn says so and writes nothing: set the key by hand.
- **A no hardn wrote there is asked again** after 30 days or 15 opens. A yes then writes `true`; a no keeps `false`. A `false` you set, by hand or with Edit a setting, is never asked about. Nor is one hardn v0.10.3 or older wrote.
- **No hardn.yml:** your answer is kept in `/var/lib/hardn/release-ask.json`, root's alone. A yes turns the check on until a hardn.yml exists; then the file decides. To take a yes back, delete that file or set `checkReleases: false` in a hardn.yml.
- **Otherwise a key that is set is never asked about again**, nor is a yes. After a no with no hardn.yml, or no answer, hardn asks again after 30 days or 15 opens of the main menu, whichever comes first.
- **`dryRun: true` in hardn.yml doesn't stop the question**, and the answer is still written to the file.
- **If `/var/lib/hardn` can't be written, hardn doesn't ask.** It couldn't keep the answer.

## Configuration Recommendations
<!-- 
create configuration definition table with each measure linking to best practices resource (e.g., 
https://linux-audit.com/ssh/audit-and-harden-your-ssh-configuration/#do-not-use-best-practices)
 -->

1. **System Hardening**: For production servers, enable all security features:
   ```yaml
   enableAutoUpdates: true
   enableUfwSshPolicy: true
   ```

2. **Development Environment**: For testing, you may want to use:
   ```yaml
   dryRun: true      # dry run at every start
   enableBackups: true
   ```
   With `dryRun: true`, every start is a dry run, scripts and cron jobs included: `-r`, `-c`, `-d` and `-w` only show their plan. Use `--dry-run=false` to apply.

3. **SSH Security**: Always use key-based authentication:
   ```yaml
   sshPort: 2208                    # Non-standard SSH port (security measure; Default: 22)
   permitRootLogin: "no"
   users:
     - name: george
       sshKeys:
         - "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... george@example.com"
   ```
<!-- provide guide on creating and using SSH keys -->

## Best Practices

1. Keep your configuration file secure with appropriate permissions (0644 or more restrictive)
2. For portable use, maintain configurations in a secure location and explicitly reference them with `--config` or `HARDN_CONFIG`
3. Regularly review and update your configuration
4. Use version control for tracking configuration changes
5. For multi-server deployments, consider using a configuration management tool to distribute configurations

## Troubleshooting

- Run `hardn` with `--dry-run` to preview changes without applying them; if nothing is applied, check `dryRun` in your configuration file
- Check `/var/log/hardn.log` for detailed information
- If you encounter issues, create a backup of your configuration before making changes
