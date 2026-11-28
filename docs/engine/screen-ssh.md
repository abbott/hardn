# The SSH Login screen on the SSH Login control (`pkg/screens/ssh`, `screen.SSH`)

> **ufw sources carried, 2026-11-15** (`next/ssh-port-sources`; [design-ssh-port-sources.md](design-ssh-port-sources.md), adopted). Where ufw lets port 22 in from some sources alone, Change SSH port is no longer refused: the review's ufw step, "ufw: allow 2020/tcp from 22's sources", gives the new port the same rules. [P-33](../refactor/proposals.md#p-33) (2) (a), refuse, is superseded for this case. Item 3 is still refused before its field for a rule hardn can't copy (`SSH_PORT_SOURCE_RESTRICTED`) and where the session's address is in no carried rule, or not read (`SSH_PORT_SESSION_SOURCE`). The record below keeps the old refusal.

> **"SSH", one row, 2026-11-15** (`next/ssh-row`; [gallery-menu-layout.md](gallery-menu-layout.md) §7). The screen's title and main menu item 2 are "SSH". It has one status row, SSH: SSH Login, SSH Auth and SSH Port together, as on the main menu ("+ key-only, no root, port 2020"; "Partial default port (22)"; else login's and auth's state, with "~ Default port (22)" under it). The section's rows and the items are unchanged. The controls keep their names. The record below keeps "SSH Login" for the screen.

> **One row, 2026-11-14** (`next/menu-layout`; [gallery-menu-layout.md](gallery-menu-layout.md), decisions 14 (a) and 16 (a)). The screen has two status rows, SSH Login and SSH Port: SSH Auth is drawn in the SSH Login row, as on the main menu, the worse of the two states and the details of the parts in it ("+ root disallowed, key-only auth", "Not Configured password auth on"). The section's Root SSH Login and Password Login rows say each part. The controls, `ssh.login` and `ssh.auth`, are unchanged.

> **Unit:** refactor plan slice 6, unit (c), `next/s6-screen`, from `aca6a977`. **Status:** built and tested on macOS, in process: the screen through `Run` on `host_test.go`'s fake (the gallery's SSH Login hosts, its `sshSim` and engine fake copied), the control's plans on the real engine. No real terminal, no hardn binary, no VM. *Wired in `next/s6-replace` (unit (d)): main menu 2 runs `Run`, and `-d` plans the control's Disallow root login ([cmd-engine.md](cmd-engine.md) §2.16, §2.17).*

## What it does

*Since 2026-11-13: item 6, SSH keys, opens the read-only SSH Keys screen ([screen-keys.md](screen-keys.md)); its description counts the keys, "Can't read" where sshd -T is not read. Each draw reads every account's key files too, guarded: a FIFO, a device or an oversized file there is not opened ([screen-keys.md](screen-keys.md) §3). Every screen is one line taller: 24 lines at 80 columns, 25 to 27 with a Match block, settings not read or old settings.*

Main menu 2 as the maintainer adopted its mocks on 2026-11-03 ([gallery-ssh.md](gallery-ssh.md) §3 and §5, "Adopt all, start (b)", §6's words), drawn from `sshchange.Read` and the SSH Login, SSH Auth and SSH Port rows (each check through `output.StatusViewOf` and `risk.Assess`, as the gallery mapped them; no engine), writing nothing, under plan only too. Never from hardn.yml.

- **The screen:** the three rows; SSH Configuration (Root SSH Login, Password Login, SSH Port, Allowed Users, Match Block, Old Settings, Logged in as, each value's deciding file its note). *Since 2026-11-15:* Root SSH Login is marked (warn, as Password Login "On") where SSH Login's check is Partial for root's own login (`sshctl.RootPartial`: key only, commands only, disallowed on Proxmox VE, key login blocked), not where a Match block is why, which the Match Block row says; SSH Port is marked where SSH Port's check is Not Configured or Partial. A check that is Unknown marks nothing (`TestRowMarks`). Items by their result (P-12): 1 Disallow root login, Allow root key-only where root login is disallowed, Root key-only on Proxmox VE; 2 Key-only login, or Password login on where passwords don't log in; 3 Change SSH port; 4 Move old settings, only with hardn's old files; *since 2026-11-08*, 5 Upgrade openssh, "Fix CVE-2026-123158", only on Alpine where sshd lacks the fix (`sshchange.Upgrade`, [alpine.md](../safety/alpine.md) §7.1), a plain y/N, its review row the server package, "10.2_p1-r0, to 10.2_p1-r1 or later" (proposed; `TestUpgradeItem`). Every description "Can't read" where sshd -T is not read, but 5's, which reads no sshd setting. With item 5 the alert stands between the rows and the section (the maintainer's drawing and words), "Warning: CVE-2026-123158" over "Select option: 5) Upgrade openssh", the key and label in the menu's styles (`SubMenu.Alert`, DEV-075; `TestSSHAlert`, golden `screen/alpine-unfixed`): SSH Auth with no line of the CVE's, as on the main menu (`output.AlertOf`; *since 2026-11-09*, the maintainer): 27 lines at 80 columns, so at 80×24 the title bar, its blank line and the SSH Login row scroll off.
- **Refusals** are the control's or the engine's, said before asking: each item is planned by the engine first (`NewEngine`, the gallery's `preplan`), its first refusal said in `screenkit.RefusalWords`, a change waiting for hardn confirm in §6's words. Change SSH port reads the host again when chosen and plans the port sshd has, before its field, so that every refusal of any port (Proxmox VE, ufw's source, old files, sshd not read, an Include not first) is said before the field.
- **Each change** is the control's plan (`sshchange.Root`, `Auth`, `Port`, `Migrate`) through `screenkit.Session.Change`, planned again by the engine from a fresh reading: a change whose reading moved since the draw plans nothing or is refused, never applied to the old picture. The review, the plan's findings, the hostname typed (every SSH change is lockout-risk), confirm or revert as the engine arms it. A live change whose hostname can't be read says so before asking; plan only needs none.
- **The port form:** "New SSH port", refused at the field outside 1 to 65535; then the port typed is planned by the engine (`sshchange.Port{To: n}`, as `preplan`), its refusal said at the field in `planWords` (in use, a change pending, ufw's source, Proxmox VE, old files, not read), so "Pick another" returns to the field; an empty plan, a port sshd has, is the warning "sshd listens on <port> already." Its default hardn.yml's `sshPort` where set and sshd does not listen on it (decision 9 (a)), said in its description; a nil `Config` has none. The ports and the default are from item 3's own reading, not the draw's. The change then plans again, fresh, under the run lock.
- **A reading that fails** is a row (Can't read) and every item's refusal, in the control's words: never an empty screen.
- **0** returns (nil), **q** quits (`nav.ErrQuit`), the end of the input and Ctrl-C abort (`prompt.ErrAborted`), from the screen, each question and the form. After a change applies, the screen is drawn again from a fresh reading.

## API

```go
ssh.Run(ctx, ssh.Options{
	Prompter, System, Facts /* detect's */, Session /* revert.ReadSession's */,
	Getenv /* os.Getenv: SUDO_USER, DOAS_USER */, Config /* hardn.yml: sshPort, sshConfigFile; nil for none */,
	NewEngine, ApplyContext, DryRun, LogPath, Now, Ran,
})
```

Required: the Prompter's In and Out, System, Getenv, NewEngine; else an error wrapping `fs.ErrInvalid`, nothing written. `NewEngine` is called once per item chosen (the plan before asking), once per port the port field checks, and once per change; drawing calls it never. No change saves hardn.yml but Allowed users' (below). `pkg/ui/screen/ssh.go` draws only: `SSH`, `SSHRoot`, `SSHChange` and its makers, the item keys, the section's keys and the port form's words; `rows.go` maps the control's reading to the rows.

## Built in `next/s6-replace` (unit (d))

- **Main menu 2** runs `Run` (`MainMenu.SetSSH`, `cmd/hardn/ssh.go`), with `os.Getenv`, the session `engineOptions` holds, and the loaded hardn.yml; under plan only too, every change stopping at its plan. Its label and description are unchanged.
- **`-d`** plans `sshchange.Root{Want: "no"}` through `runControls`, under the control's refusals (exit 1, nothing written). On a terminal: the plan, "Disallow root login?", the hostname typed, confirm or revert. Off one: refused, `PLAN_REFUSED`. `-n` or `dryRun: true`: the plan alone, 3 with changes; no longer refused. Root login already off, on Proxmox VE as elsewhere, or Proxmox VE's root already key-only, is nothing to change, 0: `-d` never loosens root login (Proxmox VE's key-only is the screen's Root key-only item).
- **`-c -d`** is back, `-c` first, so that `-d`'s proof sees the user `-c` created (decision 8 (a)); `hardncmd.RefuseCreateDisableRoot` is gone.
- **hardn.yml** (decision 9 (a)): `sshPort` is the port form's default, `sshConfigFile` Move old settings'. `permitRootLogin`, `sshListenAddress` and `sshKeyPath` set to a value other than the default warn once each. *Since 2026-11-28* `sshAllowedUsers` is used again (below).
- **Deleted** (hard cutover, the maintainer, 2026-11-03): the legacy SSH Login screen (`pkg/menu/disable_root_menu.go`), `-d`'s legacy path and the `DisableRootSSH` chain with origin/main's stub rewrite (P0.8 gate 2), `pkg/characterization`'s `disable_root_ssh` case and Proxmox VE's `hardn -d` record. No freeze, no parity record.

## Built in `next/allowed-users`, part one (2026-11-28)

[design-allowed-users.md](design-allowed-users.md), adopted: §4b, then §4a, then §4. Not built here: Run All, Create and `-c`, the gallery.

- **Item 7, Allowed users** ("Now anyone", "Now george, alice"), opens the Allowed Users screen (`users.go`, `pkg/ui/screen/sshusers.go`): hardn's names, "You" for the session's login, else "Admin"; on Proxmox VE root, "Kept for the Proxmox VE cluster". Items: 1 Add a user, 2 Remove a user (naming up to three), 3 Use hardn.yml's list, only where the key names users and sshd's list differs. Where the control refuses every change (`Reading.UsersRefusal`), the rows say what is set and by which file, a Note says why, and no item is offered.
- **The control** is `sshchange.Users` (`ssh.users`): `UsersAdd`, `UsersRemove`, `UsersSet`. One `AllowUsers` line under "# Set by hardn:", never one with no name: the last name out removes the line (`steps.SSH.Unset`). Every change is lockout-risk, typed, confirmed or reverted. It saves `sshAllowedUsers` after the check (`Save`), and the rollback restores hardn.yml with 00-hardn.conf.
- **Refused before asking:** the lists set outside hardn's line, read from the files (`sshd.ReadAccess`), a Match block's and `Match Group`'s too; AllowGroups or DenyGroups anywhere; a list sshd -T shows that the files don't give; a pattern in hardn's own line; a name in DenyUsers; the session's user left out (root may be, with an admin in the list able by key); no admin able by key on the list as it would be (`loginPath` with the list given); on Proxmox VE, root's own key, and root never removed. Adding to a list that exists shuts no one out, so only the name is checked.
- **Warned in the review** (findings of the write): accounts with SSH keys not in the list; a name with no local account; "root can no longer log in over SSH"; root named while root login is off.
- **The rows:** Allowed Users says each list that is set ("Anyone", "george, alice", "Group ssh-users", "george; group ssh-users", "Anyone but bob", "Anyone but group nossh"; with both kinds, "george; not bob"), with its file, "by 2 files", or a Match block. Root SSH Login notes "not in Allowed Users" where a list leaves root out and root login is not off.
- **25 lines** on most hosts with item 7, so at 80×24 the title bar scrolls off (`TestHeights`).
- **Chosen here, where the design is silent:**
  - Use hardn.yml's list is not offered for an empty key: only Remove a user removes the line.
  - An emptied key is saved as `sshAllowedUsers: []`: `config.Edit` removes no key.
  - With no hardn.yml loaded every change is refused (`CONFIG_NOT_LOADED`), as DNS's.
  - Off Proxmox VE root in the list does not count as the admin: the proof weighs admins besides root, as root login's does.
  - A name chosen for removal is refused at its field, "(x)"; the one name, before asking, as a Warning.
  - After a change is rolled back, hardn.yml is as before and the screen's copy is not: the next save is refused (`CONFIG_CHANGED`) until hardn starts again.
- **Words, proposed:** "Let bob log in over SSH?", "Stop alice logging in over SSH?", "Allow george, alice?" for hardn.yml's list, "User to remove", "bob is in the list already.", "sshd -T shows no allowed users list", the titles "Allow bob", "Stop allowing alice", "Let every account log in", and the refusals not in the mocks (`users.go`'s `wordsUsers*`).
- **Tests:** `pkg/engine/controls/sshchange/users_test.go` (each refusal, warning and plan, Proxmox VE, console, root's session, apply and rollback), `pkg/engine/steps/allowusers_test.go`, `pkg/host/sshd/access_test.go`, `pkg/screens/ssh/users_test.go` and goldens `users/*`. Nothing was run on a host.

## Built in `next/allowed-users`, part two (2026-11-28)

Run All, Create and the gallery; [design-allowed-users.md](design-allowed-users.md) §7 has every choice.

- **Use hardn.yml's list** is `sshAllowedUsers`' names and `username` (`config.AllowedUsersAsked`), as Run All sets it. It was the key's names alone.
- **`sshchange.Users` has `UsersInclude`**, Run All's: every name of `List` the line lacks is added, none removed; with no line, `List` starts it. `Coming` names an account the same plan creates, which is not warned of as having no local account.
- **`sshchange.LoginUsers`** is root login off and the list as one control and one write of `00-hardn.conf`, for Run All ([control-runall.md](control-runall.md)).
- **`sshchange.Create`** is User Management's Create with the new user added to hardn's list ([control-users.md](control-users.md)).
- **`steps.SSH.Widens`** plans an `AllowUsers` change that only adds names as plain: no typed hostname, no confirm. `PlanSSH` holds it to that, or plans nothing.
- **Gallery:** variants `allowed`, `allowed-one`, `allowed-match`, `allowed-groups`, `allowed-pattern`, `allowed-pve`; goldens `play/ssh-users-*` ([gallery-ssh.md](gallery-ssh.md)).

## Decisions

- Every refusal is a control's or the engine's plan; none is decided here. The engine's in-use refusal is said in the screen's words (`planWords`), a pending one in `screenkit.WordsPending` (these words, in `RefusalWords` for every screen since 2026-11-11), the rest as the control words them.
- Items are planned by the engine, not the control alone, before asking: the pending change is the engine's refusal (`revert.ErrPending`), which a control's `Plan` never makes.
- The rows' assessment is `risk.Assess` over the three reports with a zero header: an Unknown row's "Counted as not configured" as the main menu draws it; the header's factors belong to other rows.
- The port's review holds the ports sshd listens on now, as `steps.PlanSSH` holds them (`reload.HoldPorts`): the mock's "22 held until confirmed" was 22 on every host.
- The pending refusal of a port comes at its field, not before it: the engine reads its journal only for a plan with changes, and the port sshd has plans none. On the confirm-window host the port is so refused at the field, where it was refused after it, at the change's plan.
- The facts are detected once per run by the caller, and the engine detects the same host: a host does not become Proxmox VE during a session, and the plan shows the real change.
- The three rows are the main menu's, from the checks, as User Management's User row is: a read apart from the section's, so the two may differ for a moment if sshd changes between them.
- Item 3's change is typed whatever the port: no plan before its field can say its risk, and `PlanSSH` makes every port change lockout-risk.
- A failed reading's rows are the three Can't read rows, as the gallery drew them.

## Words

Decided and used exactly: gallery-ssh.md §6's, the form's two refusals and the pending refusal among them. The adopted mock's, not in §6, kept: the questions ("Disallow root login?", "Allow root to log in by key?", "Make root key-only?", "Turn password login off?", "Turn password login on?", "Change the SSH port?", "Move hardn's old settings?"), "<ports> held until confirmed", "<files>, into 00-hardn.conf", "Now not read", "A port the change adds is in use. Pick another." Proposed here: the port field's "Default: <port>", as Create User's (screen-users.md). Unit (d)'s, proposed: `-d` off a terminal, "Turning root login off here risks a lockout", "run hardn -d from a terminal, which asks you to confirm" (on `-w`'s pattern); the load warning "hardn.yml's <key> isn't used by SSH Login or -d". Approved by the maintainer, 2026-11-11 (`next/alpine-lxc-ssh`): the host-key refusal (`steps.NoHostKeys`, `SSHD_ENV_NO_HOSTKEYS`), said by items 1 to 4, `-d` and Run All's SSH parts where sshd loads no host key: "sshd has no host keys, so hardn can't read its settings." then, where sshd runs or is set to start, "Run ssh-keygen -A, then try again."; where it is off, on Alpine "Run rc-service sshd start, or apk del <packages>, then try again." (the `/etc/apk/world` entries that keep sshd installed, such as "openssh openssh-server-pam"; without them "Run rc-service sshd start, then try again."), on Debian and Ubuntu "Run ssh-keygen -A and systemctl start ssh, or apt remove openssh-server, then try again.", on Rocky Linux, AlmaLinux and RHEL "Run ssh-keygen -A and systemctl start sshd, or dnf remove openssh-server, then try again.", on Proxmox VE "Run ssh-keygen -A and systemctl start ssh, then try again."; with the configuration's own `HostKey` lines, "sshd's HostKey files aren't there, so hardn can't read its settings. Fix the HostKey lines, then try again." Tested: `TestNoHostKeys` (Alpine and Debian, sshd off: the rows "sshd off, no host keys", items 1 to 3 refused before asking, one engine, nothing written). The gallery's unused "Port %d is in use. Pick another." and "Nothing to move." are not carried: an empty plan says "Nothing needs changing." through the flow.

## Not run

Nothing on Linux, as root, or on a terminal: sshd's `-T -C`, its log, ss, ufw, systemctl and OpenRC are the fake's answers, as gallery-ssh.md §8 says of the mock.
