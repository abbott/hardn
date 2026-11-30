# Allowed Users, set from the menu: design

Status: **adopted 2026-11-28, built the same day** (§7). The maintainer adopted §4 as revised by §4a and §4b ("Adopt all"). Where they differ, §4b wins, then §4a, then §4. Nothing here was run on a host (§8).

## 1. What is there

- **The SSH screen shows who sshd lets in and does not change it.** The row "Allowed Users" is `sshd -T`'s AllowUsers, or "Anyone" (`pkg/screens/ssh/rows.go:36`, `:140-144`). Decided 2026-11-03: a form "is one more lockout path (an admin left out)" (`docs/engine/gallery-ssh.md:105`, `:113`).
- **hardn.yml's `sshAllowedUsers` is retired.** Nothing reads it; a non-empty list is warned, "hardn.yml's sshAllowedUsers isn't used" (`pkg/config/retired.go:45`, `cmd/hardn/output.go:245`). So an AllowUsers line is a hand edit today.
- **The row is wrong in three cases.** It says "Anyone" where only AllowGroups, DenyUsers or DenyGroups is set. Its note names the first file alone. A Match block's AllowUsers is not shown (`rows.go:36`, `:110-119`, `:146-152`).

| what | where | for this unit |
|---|---|---|
| sshd's four lists, read | `pkg/host/sshd/effective.go:32-37`, `:246-283`; per user `user.go:50-70` | reused |
| A Match block's own list | `Override`, `effective.go:755-759` | read to refuse (decision 2) |
| Pattern match (`USER@HOST`, `*`, `?`, `!`) | `sshd.Listed`, `user.go:103-156`; a host name is never matched | reused |
| The proof: an admin can log in and become root | `loginPath`, `pkg/engine/controls/sshchange/paths.go:91-181` | reads the installed list only |
| AllowGroups or DenyGroups set | no admin is shown able: "AllowGroups and DenyGroups aren't read" (`paths.go:126-129`) | decision 3 |
| Group membership | `accounts.DB.Member`: primary or listed, `/etc/passwd` and `/etc/group` alone (`pkg/host/accounts/accounts.go:181-199`) | decision 3 |
| The writer of `00-hardn.conf` | `setDirectives` replaces a keyword's lines, keeps the rest (`pkg/engine/steps/dropin.go:39-87`) | reused |
| Removing a keyword | none: an empty list is refused (`dropin.go:170`) | new (decision 7) |
| After the reload | `mismatch` checks port, root and password login only (`pkg/engine/steps/ssh.go:462-517`) | new: the list as a set |
| An SSH change's flow | proof first, plan, typed hostname, confirm from a new connection (`pkg/screens/ssh/actions.go:97-134`) | reused |
| Proxmox VE | `pve.PlanSSH` adds `root` to an AllowUsers that leaves root out (`pkg/host/pve/ssh.go:121-124`) | reused |
| `hardn check` | allowed users is a fact already, `ssh.allowUsers` (`pkg/engine/drift/drift.go:25`, `:64`) | decision 9 |

- **sshd adds the lists up.** Every AllowUsers line of every file counts (`pkg/host/sshd/conflicts.go:8-16`). hardn's line can add to another file's list, never take from it.
- **Stale values are in real files.** v0.3.1 saved `sshAllowedUsers: [sysadmin]` in every file; v0.3.2's example and today's `docs/configuration.md:216-217` show `- "george"`.
- **v0.3.x wrote `AllowUsers ` with no names** where the list was empty, and sshd refused the file (`docs/refactor/phase0/v032-reference.md:294-295`).
- **Create does not know of the list.** With a list in force, a user hardn creates is not in it (`paths.go:112-124` would say "<name> isn't in AllowUsers").

## 2. What is asked for

The maintainer, 2026-11-28: build "Allowed Users, set from the menu"; "we need to support it in the hardn.yml configuration. Assess whether we should include support for `AllowGroups`."

## 3. Mocks

The SSH screen, a new item 7:

```
   -  Allowed Users        Anyone
...
   3) Change SSH port      Now 22
   6) SSH keys             3 keys, 2 to review
   7) Allowed users        Now anyone

    > Option [0-3, 6, 7 or q]: 7
```

Allowed Users, a list in force:

```
# Allowed Users ################################################

  Allowed Users ------------------------------------------------

   -  george               You
   -  alice                Admin

  Select an option

   1) Add a user           Let one more account log in
   2) Remove a user        george or alice

   0) Return
```

Adding the first name (the list starts; lockout risk):

```
  User to allow [0 or q]: bob
  (x) You're logged in as george. Add george first.
  User to allow [0 or q]: george

  SSH Configuration --------------------------------------------

   -  Allowed Users        george alone

  [ ] Lockout risk
      Allow george alone

      /etc/ssh/sshd_config.d/00-hardn.conf
      @@ -1,3 +1,4 @@
       # Managed by hardn.
       # Set by hardn:
       PermitRootLogin no
      +AllowUsers george

  [ ] Lockout risk
      Reload sshd (ssh.service)
  [ ] Lockout risk
      sshd -T shows allowed users george

   -  Save sshAllowUsers
      /etc/hardn/hardn.yml
      +sshAllowUsers:
      +    - george

  Allow george alone? alice and 2 more accounts can't log in.

  Type the hostname [web-01, 0 or q]:
```

A removal that would lock the session's user out:

```
# Warning
# You're logged in as george over SSH. Removing george would
# close the way you came in.
```

Removing the last name (the line goes):

```
      /etc/ssh/sshd_config.d/00-hardn.conf
      @@ -1,4 +1,3 @@
       # Managed by hardn.
       # Set by hardn:
       PermitRootLogin no
      -AllowUsers george

  Let every account log in over SSH?
```

AllowUsers in another file, or in a Match block (items 1 and 2 not shown):

```
  Allowed Users ------------------------------------------------

   -  george               by 10-allow.conf

# Note
# AllowUsers is set in 10-allow.conf. hardn changes its own
# file alone: edit that file, or move the line into
# 00-hardn.conf.
```

Proxmox VE:

```
   -  alice                Admin
   -  root                 Kept for the Proxmox VE cluster

   1) Add a user           Let one more account log in
   2) Remove a user        alice
```

## 4. Decisions for the maintainer

Ordered by what depends on what. 1, 2 and 3 are gates.

1. **The hardn.yml key. GATES 4, 8 and 10.**
   - (a) *Recommended:* a new key, `sshAllowUsers`, a list of account names. `sshAllowedUsers` stays retired and warned, and its warning names the new key. Reason: files hold `[sysadmin]` (every v0.3.1 save) and `[george]` (the docs' example). Under the old name those would become a planned AllowUsers change on the next Run All. The proofs of decision 5 protect the admin at the keyboard; they do not protect a deploy or backup account the stale list leaves out. `sudoNoPassword` to `adminNoPassword` is the precedent (`pkg/config/retired.go:37-40`).
   - Shape: names only, checked by `users.CheckNameForm` (`pkg/engine/controls/users/create.go:55-72`). `USER@HOST` and wildcards stay hand edits: no validator exists, and a host name is never matched (`user.go:139-141`).
   - Empty or absent: no AllowUsers line, anyone. The key is `omitempty`, so a first-run file does not hold it.
   - (b) Un-retire `sshAllowedUsers`. No second name to learn, but stale lists come alive.
   - (c) Another new name, such as `sshLoginUsers`: one letter less like the retired key, but not sshd's word.
2. **Where the line lives, and other files' lines. GATES 5, 6 and 7.**
   - (a) *Recommended:* hardn's line is one `AllowUsers` line in `00-hardn.conf` under "# Set by hardn:". A line already in that file, such as one Move old settings carried under "# From ...", is taken over: it is hardn's file, and the diff shows it. Its patterns are kept as they are. Where AllowUsers is set in any other file, the main `sshd_config` or a Match block, hardn refuses and names the file (§3). Reason: sshd adds the lists up, so hardn could add names there but never remove one; the list in force would no longer be hardn.yml's, and the proof could no longer be done on hardn's line alone.
   - (b) Add only: hardn's names join the other file's. Works, but Remove can't, and two files hold one list.
   - (c) Take over: delete the other file's line. hardn edits no file but its own today.
3. **AllowGroups. GATES 5.** Assessment:
   - For: a group list survives adding users (`usermod -aG`, no sshd change); `AllowGroups ssh-users` or `wheel` is common practice.
   - Against: sshd checks DenyUsers, AllowUsers, DenyGroups, AllowGroups in that order, and every allow list that is set must pass (OpenSSH's sshd_config(5); not from this repo). A host with both needs each person in both. That is a second lockout path. The proof would need: a group matcher in `loginPath` with wildcards, primary and supplementary groups (`DB.Member` does exact names, from files alone), "Unknown" for an LDAP or SSSD group, the both-lists rule, Proxmox VE's root-group rule on the candidate (`pve/ssh.go:140-175`), a second key with its own check, and tests for each.
   - (a) *Recommended:* not now as a setting; read it. hardn refuses to change allowed users where AllowGroups or DenyGroups is set, and says so. The row stops saying "Anyone" there: "Group ssh-users". The proof reads both group lists from `/etc/passwd` and `/etc/group`, so root login off, key-only and the port work on such a host, which they do not today (`paths.go:126-129`). A group not in `/etc/group` stays "not read". Leaves: no `sshAllowGroups` key, no item; a group list is a hand edit.
   - (b) Full support, a second key `sshAllowGroups` and a second item. All of "against" is built.
   - (c) Show only: the row names the groups; the proof still refuses every SSH change there.
4. **What applies the list. GATES 8.**
   - (a) *Recommended:* the SSH screen's item changes sshd and saves `sshAllowUsers` in the same plan (`steps.PlanSave`, as DNS and Firewall save theirs). Run All and `hardn -r` apply a non-empty key as a row "SSH Users", on a terminal only (a lockout-risk plan is refused off one, `cmd/hardn/runall.go:94-107`). Run All never removes the line: an empty key asks nothing. Where the User, SSH Login or Firewall row is planned in the same run, the row waits: "run Run All again", as root login off does after the firewall (`pkg/engine/runall/runall.go:651-664`). The config editor does not edit the key: the SSH screen is its one editor (`design-config-edit.md` decision 1). sshd is the truth for who gets in; hardn.yml is what is asked; where they differ the screen offers "3) Use hardn.yml's list".
   - (b) Run All compares only, as `sshPort` (`runall.go:531-548`): "SSH's: Anyone". No lockout path through Run All, but a hardn.yml alone never sets the list.
   - (c) The config editor edits the key too, save only. Two editors, and a saved list that is not in force.
5. **The proofs before asking.** All on the list as it would be, which decision 2 makes hardn's line alone.
   - (a) *Recommended:* refuse where: the session's user is not in the new list (root too, where root is the login); no admin in the new list can log in and become root (`loginPath`, its AllowUsers step done on the new list); the name is in DenyUsers ("bob is in DenyUsers"); AllowGroups or DenyGroups is set (decision 3). Warn, not refuse, where `/etc/passwd` has no such account (an LDAP account is not there), and where root is named while root login is off ("Root login is off"). On Proxmox VE root is always kept (`pve.PlanSSH`) and is not offered for removal. From a console no session user is known: the admin proof alone.
   - (b) Refuse a name with no account. Stops typos; blocks directory accounts.
6. **The flow.** (a) *Recommended:* as every SSH change: lockout risk, the hostname typed, confirm from a new connection or it reverts; rollback is the backup of `00-hardn.conf` and a reload. Add and Remove take one name a change. (b) No typed hostname where a name is only added to a list. Fewer keys, but the file write and reload are the same risk class (`pkg/engine/steps/ssh.go:348`, `:381`).
7. **Turning it off.** (a) *Recommended:* removing the last name removes the line; no empty `AllowUsers` line is ever written (`setDirectives` gains a remove-keyword path; `render` keeps refusing an empty list). The question says it: "Let every account log in over SSH?". The key is saved as absent. (b) Refuse to remove the last name; turning off is a hand edit.
8. **A user hardn creates.**
   - (a) *Recommended:* Create (User Management, `-c`, Run All) goes ahead and warns: "bob isn't in Allowed Users: add bob under SSH (2)." Run All's own order then adds them where the key names them (decision 4). Reason: adding in the same plan makes every Create a lockout-risk sshd change with a typed hostname.
   - (b) Create adds the name to the list in the same plan.
   - (c) Create refuses until the name is in the list. Then the name must be listed before its account exists, which decision 5 only warns about.
9. **`hardn check`.** (a) *Recommended:* no change. Allowed users is in the baseline already, so hardn's own change shows as drift until `hardn check --accept`, as a port change does. (b) Add AllowGroups as a fact, appended (no new format, `pkg/engine/drift/baseline.go:19-29`).
10. **The words.** (a) *Recommended:* item "Allowed users", about "Now anyone" or "Now george, alice"; title "Allowed Users"; items "Add a user", "Remove a user", "Use hardn.yml's list"; field "User to allow"; row values "Anyone", "george alone", "Group ssh-users"; marks "You", "Admin"; refusals as §3, plus "No admin could log in over SSH afterwards: ..." (the existing `SSH_NO_ADMIN_LOGIN`) and "AllowGroups is set in <file>. hardn doesn't change allowed users there."

## 4a. Revised after review, 2026-11-28

A reviewer checked §4 against the code and OpenSSH. Where a line here differs from §4, this one is the recommendation.

- **R1, the key's shape (decision 1) and a carried line (decision 2).** `sshAllowUsers` holds plain names: no space, `*`, `?`, `!`, `@` or comma; an existing account's name with a dot or a capital is fine. hardn takes over an `AllowUsers` line already in `00-hardn.conf` only where every entry is a plain name. One that holds a pattern (`alice@10.0.0.0/8`, `deploy*`) is refused, naming the entry: hardn would have to drop the pattern or save a key it can't check. Decision 1 (a)'s reason assumes decision 4 (a).
- **R2, other files and Match blocks (decision 2).** The refusal reads the files themselves: `AllowUsers`, `DenyUsers`, `AllowGroups` or `DenyGroups` in the main `sshd_config`, another drop-in, or any Match block's body, `Match Group` too. Probing with `sshd -T -C` misses a block whose list equals the global one and never probes `Match Group` (`pkg/host/sshd/match.go:104-107`). In a Match block the list replaces the global one, so hardn's line would not be the one in force.
- **R3, AllowGroups (decision 3).** Not in this unit, and narrower than 3 (a): hardn shows it and refuses to change allowed users where `AllowGroups` or `DenyGroups` is set anywhere. The existing proof is not widened: on such a host root login, key-only and the port stay refused as today (`pkg/engine/controls/ssh/paths.go:126-129`). Reading groups from `/etc/group` alone would show an admin able who is in a `DenyGroups` group through SSSD or LDAP, and that admin would be locked out. Full support is a follow-up: a group matcher with patterns, primary and supplementary groups, "not known" unless `group:` in nsswitch.conf is `files` alone, the rule that every allow list set must pass, a second key.
- **R4, Run All (decision 4).** Run All and `-r` never remove a name. Where sshd has no list, a non-empty key sets it. Where sshd has hardn's list, missing names are added. Where sshd's list has names the key lacks, they stay and the row says so: "sshd also allows deploy". Removing is the SSH screen's alone. So a hardn.yml copied from another host or restored from a backup can't take a name out.
- **R5, who a new list shuts out (decision 5).** Creating a list is the step that shuts people out. Before asking, the review names every account that has an SSH key sshd reads and is not in the list: "Not in the list, and has SSH keys: deploy, backup". A warning, not a refusal. It also warns where root is left out while root login is key-only: "root can no longer log in over SSH", and the Root SSH Login row notes it.
- **R6, Proxmox VE and the last name (decision 7).** On Proxmox VE root is kept by hardn and is not in hardn.yml. Removing the last name other than root removes the line: no `AllowUsers root` alone is ever left, which would shut every other account out.
- **R7, the row's words (decision 10).** The row says each list that is set: "Anyone"; "george, alice"; "Group ssh-users"; "george; group ssh-users"; "Anyone but bob" for `DenyUsers` alone; "Anyone but group nossh" for `DenyGroups` alone.
- **Mocks.** The prompt joins item numbers (`[0-3, 6-7 or q]`), and the save step is "Save the configuration" with its hunk, as every save.

## 4b. Revised with the maintainer, 2026-11-28

His context: "the primary use case for defining a hardn.yml configuration file and executing Run All, is for when a new VM/container/server is created, so the lockout risk is less of an issue/concern, and similarly, pre-existing lists (groups, etc.) are also less of a concern".

- **B1, the key (replaces decision 1 (a)).** The key is `sshAllowedUsers`, reused: it leaves the retired list and is a list of plain names (R1's shape). No `sshAllowUsers`. For one release hardn says at load, where the file sets it, that the key is used again. Absent or empty: no line, anyone.
- **B2, a root session (replaces decision 5's first refusal).** Root left out of the list is allowed where an admin in the list can log in by key and become root; the review says "root can no longer log in over SSH", and the change is confirmed from a new connection as that admin or it reverts. Any other session user left out is refused.
- **B3, Run All and `username`.** The list Run All sets is the key's names plus hardn.yml's `username`, where set. The review shows the line.
- **B4, one run on a new host.** Create the user, set the list, turn root login off, in one Run All with one confirm, if one plan can hold two changes of `00-hardn.conf`. If it can't, the row waits and says "run Run All again"; the build reports which.
- **B5, a user hardn creates (replaces decision 8 (a)).** Where hardn's list is in force, Create (User Management, `-c`, Run All) adds the new user to `AllowUsers` in the same plan and saves the key. Adding a name to a list that exists only widens access: a normal change, no confirm-or-revert. Where the list is one hardn refuses to change (another file, a Match block, a group list, a pattern), Create goes ahead and warns: "bob isn't in Allowed Users".
- **Unchanged:** R2 to R7; Run All never removes a name (R4); AllowGroups not in this unit (R3); creating the first list and removing a name keep the typed hostname and confirm-or-revert.
- **Not decided here:** `hardn -r` off a terminal refuses a lockout-risk plan, as for root login today.

## 5. Not in this unit

- `USER@HOST` and wildcard entries typed in hardn; `sshAllowGroups`; DenyUsers and DenyGroups as settings.
- Editing another file's AllowUsers line or a Match block.
- LDAP and SSSD groups in the proof.
- One plan for the list and root login off together.
- The stale line `docs/engine/screen-ssh.md:41` is fixed with the docs of this unit, not before.

## 6. Checks when built

- Goldens: the SSH screen with item 7; the Allowed Users screen for no list, a list, another file's line, a Match block, AllowGroups set, Proxmox VE.
- Plays: add the first name; add a second; remove one; remove the last (no `AllowUsers` line in the file, `sshd -t` passes); each refusal of decision 5.
- A test that no path renders `AllowUsers` with no name.
- `mismatch` fails where `sshd -T`'s list is not the list asked for.
- A carried "# From ..." line is replaced, patterns kept.
- hardn.yml: `sshAllowedUsers: [george]` still only warns; `sshAllowUsers` loads, saves, and is absent from a first-run file.
- Run All: the row applied alone; waiting behind User, SSH Login and Firewall; refused off a terminal.
- The proof with AllowGroups: primary group, supplementary group, a group not in `/etc/group`.
- On a real sshd (never run so far): `sshd -T -C` with `AllowUsers USER@HOST` (`gallery-ssh.md:148`); a login refused and confirmed-or-reverted on Debian 13 and Proxmox VE.
- `make check`, on Linux too.

## 7. Built

`next/allowed-users`, 2026-11-28, in two parts. Part one, the control and the SSH screen, is in [screen-ssh.md](screen-ssh.md) with its choices. Part two:

**B4's answer: yes, as one control.** Two controls that each write `00-hardn.conf` can't share a plan: both back the file up and both claim sshd, so the engine refuses them (`engine.ErrConflict`; `TestOneWrite`, `TestAllowedUsersOneWrite`). One control can: `steps.SSH.Set` takes several directives, so `sshchange.LoginUsers` writes `AllowUsers` and `PermitRootLogin` in one change, with one reload, one check and one confirm. §5's "one plan for the list and root login off together" is built.

- **The proof runs on the list as it will be.** Root login off is checked with the new list in place of sshd's: an admin must be in it, log in and become root.
- **A user created in the same run does not count as the admin.** Root login off never counted one: its proof reads the host as it is, and from root's own session it is refused before any proof. Nothing the proof reads exists yet (the account, its keys, its sudo rule), so counting it would be a guess.
- **So a host with root alone takes two runs.** Run one creates the user; the Allowed Users row says "After the user: run Run All again", and root login off is refused from root's session, as before. Run two, logged in as the user, sets the list and turns root login off in one change, where that user can become root.
- **One run does all three** where an admin is already there and in the list: create the user, set the list with them in it, root login off (gallery `runall/allowed-admin`).

**Run All's row.**

- Listed after SSH Port where `sshAllowedUsers` names users. The list is the key's names plus `username` (B3).
- No list in sshd: set. hardn's list there: missing names added. Names the key lacks stay: "sshd also allows deploy" (R4).
- It waits behind the firewall and the openssh upgrade, as root login off does.
- Every change of it is lockout-risk, also one that only adds names: the screen's rule, kept.
- An entry that is no plain name refuses the row (`CONFIG_ALLOWED_USERS_INVALID`).
- Run All saves nothing to hardn.yml, as before.

**Create (B5).** `sshchange.Create` wraps `users.Admin`: the screen, `-c` and Run All's user row.

- Where hardn's line is the list in force and nothing of R2 or R3 refuses, the new user is added in the same plan, after the account is made. The write is plain, the reload a service reload: no typed hostname, no confirm. `sshd -t`, the reload and the check still run, and a failure rolls the file back.
- `steps.PlanSSH` holds the plain path to a change that only adds names (`SSH.Widens`): a name that would go, another setting that would change, or no list in force, and nothing is planned.
- The screen and `-c` save `sshAllowedUsers`. With no hardn.yml loaded the name is added to sshd alone. Where hardn.yml can't be saved, the name is not added and the plan says so.
- Where the name is not added and a list leaves it out, Create goes ahead with "<name> isn't in Allowed Users" (`SSH_USERS_NEW_NOT_LISTED`).
- In Run All, where another planned row changes sshd and the Allowed Users row is not planned, the user is not added: the plan says so.
- On Proxmox VE the name is added where root is key-only already. Where adding it would also make root key-only, it is not added: that is no widening.
- Where sshd's settings can't be read, nothing is added and nothing said.

**Chosen where this page is silent.**

- "Use hardn.yml's list" is the key's names plus `username`, as Run All sets it. Without that the screen offered to remove the user Run All had just added. The screen's `username` is the file's (`config.AllowedUsersFile`); Run All's is the user it creates, `-u`'s too (`AllowedUsersAsked`).
- Run All's refusal for a session user left out says "Add george to hardn.yml's sshAllowedUsers first."
- Run All's words: "Allow george, alice", "Add bob", "sshd also allows deploy", "After the user: run Run All again".
- Titles: "Allow george, carol, root login off"; on Proxmox VE "..., root key-only".
- The one write with root login off still warns "root can no longer log in over SSH".
- Create reads sshd's settings alone, not the session or the firewall: an added name closes no way in.
- `hardn check` is unchanged (decision 9): the fact is `sshd -T`'s list, sorted (`TestAllowUsersFact`).
- hardn has no Delete user, so nothing but Remove a user takes a name out of the list.

**After review, 2026-11-28.**

- **Only Remove a user removes the line.** On Proxmox VE, Add, Use hardn.yml's list and Run All's list that name root alone change nothing, also where the line is `AllowUsers root`: removing it would let every account in.
- **A value of `sshAllowedUsers` that is no list still loads**, as it did while the key was retired. It is not valid: "isn't used: it is not a list", and Run All's row is refused.
- **Create saves the key's names plus the new one**, not sshd's list. Where the key is not valid, the name is not added and the plan says "<name> isn't in Allowed Users". The screen's Add and Remove still save sshd's list, shown in the review.
- **Removing hardn.yml's `username`** warns: "bob is hardn.yml's username: Run All adds bob again" (`SSH_USERS_USERNAME_RETURNS`).
- **Run All warns of a `username` with no account** unless the User row creates it in the same plan.
- **Run All's row on Proxmox VE** says "Add root" where the line leaves root out.

## 8. Run on a host

Alpine 3.24 (OpenRC, doas), a throwaway, 2026-11-28, the build of this branch:

- **Run All as root, root alone:** creates the user with the key and the doas rule; sshd untouched; root login off skipped. `hardn -r` printed nothing for the waiting Allowed Users row; it now says each waiting row on stderr (the maintainer, 2026-11-28; `TestRunAllFlagWaiting`), not run on the host.
- **Run All as root, the user there:** plans "Allow george alone" and warns "root can no longer log in over SSH" (B2). Dry run only.
- **Run All as the user:** "Allow george alone, root login off" in one change, one typed hostname, one `hardn confirm`. After it root's login is refused and the user's works.
- **`hardn -c -u bob`:** bob joins the line and hardn.yml with nothing typed; bob logs in.
- **Remove a user, not confirmed, then `hardn rollback`:** the line and hardn.yml both come back.
- **Remove a user, confirmed; Add a name with no account** (warned, declined); **the last name removed:** the line goes, hardn.yml holds `sshAllowedUsers: []`.
- **`AllowUsers`, then `AllowGroups`, in a second drop-in:** the screen offers nothing and Run All skips the row, each naming the file.

## 9. Not verified

- `make check` on Linux was not run.
- Not run on a host: systemd, sudo, Debian 13 and Proxmox VE; `sshd -T -C` with `AllowUsers USER@HOST`; a `Match` block; "Use hardn.yml's list"; a root session applying the list (planned only).
- §6's "`sshAllowedUsers: [george]` still only warns; `sshAllowUsers` loads" is superseded by B1 and has no test.
- §6's "the proof with AllowGroups" is not built (R3).
- `hardn -r` off a terminal with the row planned: refused as any lockout-risk plan; no test of its own.
- README.md and `hardn.yml.example` are unchanged.
