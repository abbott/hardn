# SSH

The main menu's SSH (2) shows root login, password login, the SSH port, the listen address and who is allowed to log in, as sshd reads them, and changes each.

## The screen

- **It reads sshd, not hardn.yml.** Opening it changes nothing.
- **Each change asks you to type the hostname**, since it could lock you out. Run `sudo hardn confirm` from a new session to keep it; if you don't, it is rolled back.
- **Some changes are refused before anything is asked**, such as turning root login off where no other admin could log in by key. With hardn's old sshd settings, every change but Move old settings is refused until it moves them.
- **SSH keys (item 6) lists every key sshd reads, by account**, from the files its `AuthorizedKeysFile` names. It changes nothing. It marks a weak key (DSA, or RSA under 2048 bits), a key more than one account holds, and a key this sshd refuses. A file it can't read, and lines that are no key, are shown as such. It doesn't read a key file that is a symlink inside the account's own `~/.ssh`, is over 1 MiB, or isn't a regular file. Over 10 keys it shows the keys to review; "All keys" lists the rest. A file a `Match` block names for one user isn't listed. To remove a key, use User Management.
- **Allowed users (item 7) sets who can log in over SSH.** It keeps one `AllowUsers` line in `/etc/ssh/sshd_config.d/00-hardn.conf` and saves the names to `sshAllowedUsers`. Add a user, Remove a user; removing the last name removes the line, and anyone can log in again. Names only: a pattern such as `deploy*` or `alice@10.0.0.0/8` stays a hand edit.
  - **Refused before anything is asked:** a list that leaves you out; a list with no admin who can log in by key and become root; a name in `DenyUsers`. Logged in as root, root may be left out where such an admin is in the list.
  - **Nothing is offered** where `AllowUsers` or `DenyUsers` is set in another file or a `Match` block, or `AllowGroups` or `DenyGroups` is set anywhere. The screen names the file.
  - **The review warns** of accounts with SSH keys that the list leaves out, and where root can no longer log in.
  - **On Proxmox VE root stays in the line**, for the cluster. It is not in hardn.yml.
  - **Use hardn.yml's list** is offered where `sshAllowedUsers` names users and sshd's list isn't those names plus the users in `users` found as asked. It isn't offered where `users` is not valid.
  - **Removing a user listed in `users` doesn't last** where Run All creates them or finds them as asked. Run All adds them again, and the review says so. Remove them from `users` too.
- **Listen address (item 8) sets the addresses sshd listens on.** Type one or more, separated by spaces or commas, or `all` for every address. hardn keeps one `ListenAddress` line for each in `/etc/ssh/sshd_config.d/00-hardn.conf` and saves them to `sshListenAddress`.
  - **sshd stops listening on the other addresses at once.** Your session stays open. Run `sudo hardn confirm` from a new session, which can only come in through an address in the list; if you don't, the old addresses are put back.
  - **Refused before anything changes:** a list without the address you are logged in through; an address that is not one of the host's; `ListenAddress` set in `sshd_config`, another file or a `Match` block, which the screen names; an IPv6 address where `AddressFamily inet` is set.
  - **The plan says one thing hardn can't check:** "If this address comes up late at boot, sshd may not start."
  - **On Proxmox VE it is refused**: the cluster's nodes reach each other over SSH.
- **A user hardn creates joins the list.** Where hardn's `AllowUsers` line is in force, Create User, `-c` and Run All add the new user to it in the same plan, and Create User and `-c` add the name to `sshAllowedUsers`. Adding a name locks no one out, so no hostname is typed and nothing waits for `hardn confirm`. Where the list is one hardn doesn't change, the user is created and the plan says "<name> isn't in Allowed Users".

## On the main menu

- **SSH** is root login, password login and the port in one row.
  - All three set: `+ key-only, no root, port 2020`.
  - Only the port left on 22: `Partial ~ default port (22)`.
  - Root or password login not set: the worse of the two and what is off, with `~ Default port (22)` under it where the port is 22.
  - `hardn check`, the JSON and the report keep the three controls, `ssh.login`, `ssh.auth` and `ssh.port`.

## yml

```yaml
sshPort: 22                         # SSH's default for Change SSH port
permitRootLogin: "no"               # root's SSH login, which Run All sets: "no", "prohibit-password",
                                    # "forced-commands-only", or "yes" to leave it alone
sshAllowedUsers:                    # who can log in over SSH; left out: anyone
  - "george"
sshListenAddress: "192.0.2.10"      # the address sshd listens on, or a list; left out: sshd's stay as they are
sshKeyPath: ".ssh_%u"               # not used
```

- **Run All sets the list** where `sshAllowedUsers` names users: its names plus the users in `users` it creates or finds as asked. It adds names and never removes one. See [What Run All reads](run-all.md#yml).
- **`sshAllowedUsers` is used again.** Earlier releases didn't use it, and a file may still hold an old list. Where hardn.yml sets it, hardn says so at start: "hardn.yml's sshAllowedUsers is used again". Check the list is the one you want before using it. A value that is no list of plain names isn't used, and hardn says why.
- **`sshPort` is Change SSH port's default.**
- **`permitRootLogin` is what Run All sets root login to**, by sshd's own values. See [What Run All reads](run-all.md#yml).
- **`permitRootLogin` is used again.** Earlier releases didn't use it, and every hardn.yml hardn created says `permitRootLogin: false`. Run All's plan shows the change before you type the hostname. To keep root login as it is, write `permitRootLogin: "yes"`.
- **`sshListenAddress` is the addresses sshd listens on**, which Run All narrows to. One address or a list:

  ```yaml
  sshListenAddress: "192.0.2.10"

  sshListenAddress:
    - "192.0.2.10"
    - "2001:db8::10"
  ```

  - **Each is a bare IPv4 or IPv6 address.** A port (that is `sshPort`), a host name, a zone or an IPv6 link-local address stops hardn at start, with the line.
  - **`"0.0.0.0"` is IPv4 only**, as sshd reads it. For every address write `"0.0.0.0"` and `"::"`, or leave the key out.
  - **`sshListenAddress` is used again.** hardn v0.3.x wrote `sshListenAddress: 0.0.0.0` into every hardn.yml. On such a host Run All plans "Listen on 0.0.0.0 alone", which stops SSH over IPv6. Delete the line to leave sshd alone. See [What Run All reads](run-all.md#yml).
- **`sshKeyPath` isn't used.** Where hardn.yml sets it to other than its default, hardn warns: "hardn.yml's sshKeyPath isn't used".
- **`sshConfigFile` isn't used.** It never chose where hardn writes. Where hardn.yml names a file other than `/etc/ssh/sshd_config.d/hardn.conf`, hardn warns: "hardn.yml's sshConfigFile isn't used". Delete the line.

## From the command line

- **`hardn -d` turns root login off as the screen does.** On a terminal it asks you to type the hostname; 0 or q declines, exit status 3. Off one it is refused, exit status 1: run `hardn -d` from a terminal. With `-n` it shows the plan. Root login already off is nothing to change, exit status 0. It is refused where no other admin could log in afterwards, by key, or by password while password login is on, and become root. On Proxmox VE it makes root key-only, which the cluster needs.
