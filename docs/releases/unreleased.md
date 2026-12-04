# hardn (next release)

> **Draft: every line is proposed until the maintainer approves the words.** At the release candidate this file becomes `docs/releases/v<x.y.z>.md`, the release's whole body, and this note is cut.

## Added

- **SSH has item 8, Listen address.** It sets the addresses sshd listens on: type one or more, or `all`. hardn keeps one `ListenAddress` line for each in `00-hardn.conf` and saves them to `sshListenAddress`. The screen has a Listen Address row.
- **A list that would lock you out is refused**: one without the address you are logged in through, or with an address that is not the host's. Inside tmux or screen hardn can't tell that address, and refuses.
- **Run All narrows sshd to `sshListenAddress`**, one address or a list, in the same change as root login and the allowed users. It never adds an address: add one under SSH, Listen address.
- **Edit a setting edits `sshListenAddress`**: Add address, Remove address.
- **SSH has item 7, Allowed users.** It sets who can log in over SSH: Add a user, Remove a user. hardn keeps one `AllowUsers` line in `00-hardn.conf` and saves the names to `sshAllowedUsers`.
- **Removing the last name removes the line**, and anyone can log in again.
- **A list that would lock you out is refused**: one that leaves you out, or has no admin who can log in by key and become root.
- **The review warns** of accounts with SSH keys that the list leaves out.
- **Run All sets the list** where `sshAllowedUsers` names users: its names plus the listed `users` it creates or finds as asked. It adds names and never removes one; a name it leaves is said, "sshd also allows deploy".
- **Run All turns root login off and sets the list in one change**, with one confirm.
- **A user hardn creates joins the list**, where hardn's list is in force: Create User, `-c` and Run All. No hostname to type for it.
- **`permitRootLogin` takes sshd's four values**: `"no"`, `"prohibit-password"`, `"forced-commands-only"` and `"yes"`. Run All sets root login to it, and only tightens: `"yes"` leaves root login as it is.
- **Edit a setting edits `permitRootLogin`**, typed.
- **hardn.yml lists several users.** `users` is a list: each entry has a `name`, its own `sshKeys`, and `adminNoPassword`. Run All and `-c` create every listed user who has no account, in one plan.
- **Edit a setting edits `users`**: Add user, Remove user, Add key, Remove key.
- **Configuration has item 4, Changed Files.** It lists the files hardn created and the existing files it edited, each beside the menu item that wrote it. Files written by earlier releases aren't listed.

## Changed

- **`permitRootLogin` is used again, and every hardn.yml hardn created says `permitRootLogin: false`.** On such a host Run All now plans "Root login off" ("Root key-only" on Proxmox VE) where sshd lets root in. It is in the plan shown, and asks you to type the hostname.
- **To keep root login as it is, write `permitRootLogin: "yes"`**, or take the line out.
- **`hardn -r` off a terminal applies nothing while that row is planned.** Cron and Ansible runs stop until root login is off or the file says `"yes"`.
- **`disableRootSSH` is deprecated.** `true` still turns root login off where the file has no `permitRootLogin`, with a warning: write `permitRootLogin: "no"`. Where the file has both, `permitRootLogin` is used: `disableRootSSH: true` beside `permitRootLogin: "yes"` no longer turns root login off. hardn no longer writes the key.
- **Root key-only is planned from root's own session by key**, off Proxmox VE too. It was refused as root login off is.
- **A `Match` block's `PermitRootLogin` refuses a change only where it lets in more than the value asked.** It was compared with `no`.
- **Run All's SSH Login row is skipped for such a `Match` block where nothing would change too.** It said "Already as asked".
- **`permitRootLogin: "without-password"` is read as `"prohibit-password"`**, with a warning. It stopped hardn at start.
- **Edit a setting no longer toggles `disableRootSSH`.**
- **`username`, `sshKeys` and `adminNoPassword` are deprecated.** A file that sets them works as before, and warns at every start: "username (line 6) is deprecated; write users, a list". Where the file has `users` too, `users` is used. hardn no longer writes them.
- **`hardn -c -u NAME` gives NAME the keys `users` lists for NAME, and no key where NAME isn't listed.** NAME got the file's `sshKeys` before. The Ansible role runs exactly this.
- **`-u` is `-c`'s alone.** `hardn -r -u NAME` no longer creates NAME, nor adds NAME to sshd's allowed users, and `-u` no longer sets Create User's default name.
- **`hardn -c` ends 0, nothing to do, where the listed users are there as asked.** It was refused, exit 1, name taken.
- **Create User's defaults are the first listed user with no account**, and their first key.
- **Edit a setting no longer edits `username` and `sshKeys`.** Its first save of `users` moves that user into `users` and empties the old keys.
- **`sshListenAddress` is used again, and hardn v0.3.x wrote `sshListenAddress: 0.0.0.0` into every hardn.yml.** That is IPv4 only. On such a host Run All now plans "Listen on 0.0.0.0 alone", which stops SSH over IPv6. It is in the plan shown, and asks you to type the hostname.
- **To leave sshd's addresses alone, delete the line.**
- **A `sshListenAddress` hardn can't read stops it at start**, with the line: a host name, or an address with a port. It loaded with a warning before.
- **`hardn -r` off a terminal applies nothing while the Listen Address row is planned**, as for root login.
- **hardn may now make sshd stop listening on an address.** Only for the listen address, only with the guards above, and it is put back unless you run `sudo hardn confirm` from a new session.
- **The listen address is never changed on Proxmox VE.**
- **`sshAllowedUsers` is used again.** Earlier releases ignored it, and your hardn.yml may hold an old list. hardn says so at start where the file sets it. Check the list before Run All.
- **The SSH screen's Allowed Users row names every list**: "george, alice", "Group ssh-users", "Anyone but bob". It said "Anyone" where only a group or deny list was set.
- **`hardn -r` says what it leaves to the next run**, such as "Allowed Users: After the user: run Run All again". It said nothing of these.
- **`-c` and Create User can now change sshd**, for the one line above. Where the list is one hardn doesn't change, the plan says "<name> isn't in Allowed Users".
- **Allowed users is refused where another file sets it**: `AllowUsers` or `DenyUsers` in another file or a `Match` block, or `AllowGroups` or `DenyGroups` anywhere. Edit that file.
- **DNS support is off.** Setting nameservers is a network task, not hardening. There is no DNS Settings screen, no DNS row in Run All or on the main menu, and `hardn check` no longer compares the nameservers.
- **`configureDns` and `nameservers` are no longer used.** A hardn.yml that sets them still loads, and hardn says at start that they aren't used.
- **`-g` is refused**: "DNS support is off.", exit 2. So is the Ansible collection's `dns` control.
- **Hosts hardn already configured keep their resolver files.** hardn no longer reads or changes them.
- **Configuration's NTP Settings and Syslog Settings are items 2 and 3.** Edit a setting's items after `enableUfwSshPolicy` are one lower.

## Fixed

- **On Ubuntu 22.04 a change that could lock you out failed at hardn's boot unit.** Fixed.
