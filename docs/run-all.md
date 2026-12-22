# Run All

## yml

```yaml
enableAutoUpdates: false            # Run All: true turns automatic updates on
enableUfwSshPolicy: false           # Run All: true enables the firewall
```

The main menu's Run All (6) and `hardn -r` plan these keys' changes as one plan:

- **`users`:** creates every listed user who has no account, each with admin rights and their keys, in one plan. A user already there is left to User Management unless they are an admin with every listed key, and the row says so: "Create carol. User Management's: george". Anything else wrong with one user, such as a key that isn't one, refuses the row and names the user. Run All never removes a user or a key.
- **`permitRootLogin`:** sets sshd's `PermitRootLogin`, and only tightens it.
  - `"no"` (or `false`): turns root login off.
  - `"prohibit-password"`: root by key only. `"forced-commands-only"`: root by a key with a forced command only. Each is set where sshd has `yes`. Where sshd has `no` or the other of the two, nothing changes, and the row says so: "Stricter already: root login off", "Left as it is: root key-only".
  - `"yes"` (or `true`): leaves root login as it is. So does a file without the key.
  - `"without-password"`, sshd's old spelling, is read as `"prohibit-password"`, with a warning. Any other value stops hardn at start.
  - On Proxmox VE every value but `"yes"` makes root key-only, which the cluster needs; root login already off is left alone.
  - `"no"` and `"forced-commands-only"` are skipped while you are logged in as root. `"prohibit-password"` is skipped only where root logged in with a password. Each is skipped when the firewall is enabled in the same run: run Run All again.
  - A `Match` block that lets root in more than the value asked skips the row, also where nothing would change. Change the block first.
- **`disableRootSSH`** is deprecated. `true` is read as `permitRootLogin: "no"` where the file has no `permitRootLogin`, with a warning: rename it. Where the file has both, `permitRootLogin` is used. `false` does nothing. **`disableRoot`**, its older name, is read the same way.
- **`enableUfwSshPolicy: true`:** enables the firewall. On Rocky Linux, AlmaLinux, RHEL, CentOS Stream and Oracle Linux the firewall is left to the Firewall screen.
- **`enableAutoUpdates: true`:** turns automatic updates on; false changes nothing. hardn's first-run setup asks "Enable automatic security updates? [y/N]" and sets it.
- **`enableUnattendedUpgrades`**, its old name, is read as `enableAutoUpdates`, with a warning. Rename it.
- **`syslogServers`:** sends the host's logs to them, as Syslog Settings' Set servers. With none the row is not listed. Run All never stops forwarding.
- **`ntpServers`:** sets them on the host's time service, as NTP Settings' Set servers. With none the row is not listed. Run All never removes them.
- **`kernel: true`:** sets the kernel settings below hardn's baseline, as Kernel Settings' Apply settings. When false the row is not listed, and in a container never. Run All never removes them.
- **`sshPort`:** compared with the port sshd listens on; never changed. Saving it from the menu doesn't change sshd either.
- **`sshListenAddress`:** narrows the addresses sshd listens on to its list. Without the key, or with none listed, the row is not listed.
  - **It only narrows.** Where sshd listens on every address of the list and on others too, Run All sets the list: "Listen on 192.0.2.10 alone". Where the list has an address sshd doesn't listen on, nothing changes: "Left as it is: 192.0.2.10". Add an address under SSH, Listen address.
  - **With root login or the allowed users in the same run**, all are one change of `00-hardn.conf`, with one confirm.
  - **It waits for the next Run All** where the firewall is enabled or openssh upgraded in the same run.
  - **Refused** as under SSH, Listen address: a list without the address you are logged in through, an address that is not the host's, `ListenAddress` set in another file.
  - **On Proxmox VE it is never changed**: "Left as it is".
- **`sshAllowedUsers`:** sets who can log in over SSH: its names plus the users in `users` that Run All creates or finds as asked. A listed user left to User Management is not added. With none the row is not listed.
  - **No list in sshd:** Run All sets it. **hardn's list there:** it adds the missing names.
  - **It never removes a name.** A name sshd's list has and hardn.yml lacks stays, and the row says "sshd also allows deploy". Remove it under SSH, Allowed users.
  - **With root login off in the same run**, both are one change of `00-hardn.conf`, with one confirm.
  - **It waits for the next Run All** where the firewall is enabled or openssh upgraded in the same run, and where the list would start with no admin yet who can log in by key and become root: the user this run creates doesn't count until they exist.
  - **Refused** as under SSH, Allowed users: a list that leaves you out, a list set in another file, an entry that is no plain name. Also where `users` is not valid.
- **No key, on Alpine:** where sshd lacks the fix for CVE-2026-123158, upgrades openssh, then reloads sshd. Root login off, the firewall and creating a user refused for the CVE then wait for the next run.
- **`enableBackups` and `backupPath`:** the plan's backups.

A change that is refused, doesn't apply or has nothing to change is skipped, and Run All says why. `hardn -r` also says each change left to the next run, such as "Allowed Users: After the user: run Run All again", and each row it leaves as the host has it, such as "Listen Address: Left as it is: 192.0.2.20". You type the hostname to apply, whatever the plan. When it refused a change or left one to the next run, and nothing waits for `hardn confirm`, it ends by naming them and exits 3 ([exit statuses](help.md#exit-statuses)).
