# hardn (next release)

> **Draft: every line is proposed until the maintainer approves the words.** At the release candidate this file becomes `docs/releases/v<x.y.z>.md`, the release's whole body, and this note is cut.

## Added

- **SSH has item 7, Allowed users.** It sets who can log in over SSH: Add a user, Remove a user. hardn keeps one `AllowUsers` line in `00-hardn.conf` and saves the names to `sshAllowedUsers`.
- **Removing the last name removes the line**, and anyone can log in again.
- **A list that would lock you out is refused**: one that leaves you out, or has no admin who can log in by key and become root.
- **The review warns** of accounts with SSH keys that the list leaves out.
- **Run All sets the list** where `sshAllowedUsers` names users: its names plus `username`. It adds names and never removes one; a name it leaves is said, "sshd also allows deploy".
- **Run All turns root login off and sets the list in one change**, with one confirm.
- **A user hardn creates joins the list**, where hardn's list is in force: Create User, `-c` and Run All. No hostname to type for it.

## Changed

- **`sshAllowedUsers` is used again.** Earlier releases ignored it, and your hardn.yml may hold an old list. hardn says so at start where the file sets it. Check the list before Run All.
- **The SSH screen's Allowed Users row names every list**: "george, alice", "Group ssh-users", "Anyone but bob". It said "Anyone" where only a group or deny list was set.
- **`hardn -r` says what it leaves to the next run**, such as "Allowed Users: After the user: run Run All again". It said nothing of these.
- **`-c` and Create User can now change sshd**, for the one line above. Where the list is one hardn doesn't change, the plan says "<name> isn't in Allowed Users".
- **Allowed users is refused where another file sets it**: `AllowUsers` or `DenyUsers` in another file or a `Match` block, or `AllowGroups` or `DenyGroups` anywhere. Edit that file.
