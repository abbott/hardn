# Root login from hardn.yml, by sshd's values: design

Status: **adopted 2026-11-29, built the same day** (§9). Decisions 1, 3 and 4 as written; 2, 5, 6, 7 and 8 with their (a) answers (the maintainer: "Yes, build"). Read from `next/allowed-users` at `f1fb5fcf`; run on one Alpine host (§10); what is not verified: §8.

## 1. What is there

- **hardn.yml has two keys for root's SSH login.** `permitRootLogin` takes `"no"`, `"prohibit-password"` or `"yes"`, and the old bool. `disableRootSSH` is a bool.
- **Nothing applies `permitRootLogin`.** Any value but `"no"` is warned at start, "hardn.yml's permitRootLogin isn't used". Adopted 2026-11-04 (`docs/engine/legacy-left.md:67-70`, decision 6 (a)): the writers that read it were gone.
- **Run All reads `disableRootSSH` alone.** True plans `PermitRootLogin no`, or `prohibit-password` on Proxmox VE; a host already at `no` is left alone on both. False plans nothing.
- **So hardn.yml can't ask for root key-only** on a host that is not Proxmox VE, and can't ask for `forced-commands-only` anywhere. The maintainer, 2026-11-29: sshd's keyword takes four values, "so a key (`disableRootSSH`) that is limited to a boolean is not a sufficient replacement."
- **The SSH screen can do more than the file.** It offers "Disallow root login" (`no`) and, where root login is off, "Allow root key-only" (`prohibit-password`).
- **Every hardn.yml hardn creates holds `permitRootLogin: false` and `disableRootSSH: false`** (`pkg/config/config.go:503`, `SaveConfig`); the example file holds `"no"`. Both read as `"no"`, and so does a file without the key. So every such host is asked for `"no"` once the key is applied (§5).

| what | where | for this unit |
|---|---|---|
| The key's type: three values, the bool read as yes or no | `pkg/config/rootlogin.go:23-37`, `:253-271` | a fourth value |
| The key written back: a bool, but for prohibit-password | `pkg/config/rootlogin.go:304-327` | the fourth value written as its string too |
| "isn't used" at start, and in the Configuration screen | `cmd/hardn/output.go:292`, `pkg/screens/config/config.go:263` | gone: the key is used |
| The template's two lines | `pkg/config/embed.go:37-38`, `:90`; `hardn.yml.example:25-26`, `:79` | the comments say "no" or "yes" alone: stale |
| Run All's root row from `disableRootSSH` | `pkg/engine/runall/runall.go:277-285` | reads the value too |
| The row with Allowed Users, one write | `pkg/engine/controls/sshchange/create.go:201-259` | `disallow` returns the value asked, not always `no` |
| The control: `Want` is `no` or `prohibit-password`, others refused | `pkg/engine/controls/sshchange/plan.go:391-411` | a third `Want` |
| Its checks before a change | `plan.go:244-273` (`rootRefusal`) | reused; two gaps (§7) |
| Values ranked by what they let root do | `pkg/engine/controls/sshchange/sshchange.go:267` | reused for "never loosens" |
| Proxmox VE: always `prohibit-password`, `no` and `forced-commands-only` refused | `pkg/host/pve/ssh.go:19-21`, `:84-90`, `:142-143` | unchanged |
| `-d`: the flag; `Want: "no"`, hardn.yml not read | `cmd/hardn/main.go:146`; `cmd/hardn/ssh.go:50-57` | decision 6 |
| Edit a setting: toggles `disableRootSSH`, not the string key | `pkg/ui/screen/configedit.go:56-58`, `pkg/screens/config/edit.go:88` | decision 7 |

## 2. What is asked for

hardn.yml can say what sshd's `PermitRootLogin` should be, by sshd's own values, and Run All applies it.

## 3. Mocks

hardn.yml:

```yaml
permitRootLogin: "prohibit-password"  # root's SSH login: "no", "prohibit-password",
                                      # "forced-commands-only", or "yes" to leave it alone
```

Run All's rows (the row is SSH Login, as today):

```
SSH Login        Root login off
SSH Login        Root key-only
SSH Login        Root forced commands only
SSH Login        Already as asked
SSH Login        Stricter already: root login off
SSH Login        Left as it is: root key-only
```

With Allowed Users in the same run, one change: "Allow george alone, root key-only".

At start, a file that still says `disableRootSSH: true`:

```
/etc/hardn/hardn.yml: disableRootSSH (line 79) is deprecated; write permitRootLogin: "no", which means the same
```

## 4. Decisions for the maintainer

Ordered by what depends on what. 1 was the gate.

1. **The key. Adopted 2026-11-29: `permitRootLogin` alone.** Run All acts on the value hardn.yml gives, by sshd's own values, and `disableRootSSH` is deprecated. The maintainer: "hardn **should avoid** replicating standard keys such as `PermitRootLogin` by introducing something like `disableRootSSH`"; "KEEP IT SIMPLE". The draft's other options, `disableRootSSH` kept as a switch beside the value and a new third key, were turned down. What this changes on hosts in use: §5.
2. **`disableRootSSH`, deprecated.**
   - (a) *Recommended:* `disableRootSSH: true` is read as `permitRootLogin: "no"` where the file doesn't set `permitRootLogin`, with a warning to rename it. Where the file sets both, `permitRootLogin` is used and the warning says so. `disableRootSSH: false` says nothing and warns nothing. hardn stops writing the key. This is how `disableRoot` was retired.
   - (b) Not read at all, and warned.
3. **A hardn.yml with no `permitRootLogin` line. Adopted 2026-11-29: (a).** No key is required in hardn.yml, and this one isn't either.
   - (a) No line, no change: Run All touches root login only where the file has the line. `sshAllowedUsers` has the same rule.
   - (b) No line means `"no"`, the built-in default.
4. **Whether Run All opens root login up. Adopted 2026-11-29: (a).** Such as: sshd has `no`, the file says `"prohibit-password"`.
   - (a) Run All only tightens root login:

     | hardn.yml says | sshd has now | Run All |
     |---|---|---|
     | `"no"` | anything but `no` | sets `no` |
     | `"prohibit-password"` | `yes` | sets `prohibit-password` |
     | `"prohibit-password"` | `no` or `forced-commands-only` | changes nothing |
     | `"forced-commands-only"` | `yes` | sets `forced-commands-only` |
     | `"forced-commands-only"` | `no` or `prohibit-password` | changes nothing |
     | `"yes"` | anything | changes nothing |

     So `"yes"` is how a file says "leave root login as it is". Neither middle value is the stricter in every case (§8), so Run All never moves between them. The SSH screen's "Allow root key-only" opens root login up by hand. One exception, as today: on Proxmox VE `forced-commands-only` becomes `prohibit-password`, which the cluster needs.
   - (b) Run All sets what the file says, in either direction, `yes` too.
5. **`forced-commands-only`.**
   - (a) *Recommended:* in the key and in Run All, with the checks `no` has, since it closes root's shell login as `no` does. The SSH screen shows it, as now, and gets no item for it.
   - (b) (a), and an SSH screen item.
   - (c) Left out: the key takes `no`, `prohibit-password` and `yes`, as now.
6. **`-d`.** It says "Disable root SSH access" and doesn't read hardn.yml.
   - (a) *Recommended:* unchanged: `no`, key-only on Proxmox VE.
   - (b) `-d` reads `permitRootLogin` for the value.
7. **Edit a setting.** It toggles `disableRootSSH` today.
   - (a) *Recommended:* it edits `permitRootLogin` in its place: typed, checked against the four values, as a syslog server's protocol is.
   - (b) `permitRootLogin` is edited by hand, and `disableRootSSH` leaves the screen.
8. **`permitRootLogin: "without-password"`**, sshd's old spelling of `prohibit-password`. A hardn.yml that says it is refused at load today.
   - (a) *Recommended:* read as `"prohibit-password"`, with a warning to rename it.
   - (b) Refused, as now.

## 5. What changes on hosts in use

Every hardn.yml hardn created says `permitRootLogin: false`. With decision 1 that is now asked for.

- **Run All gains a "Root login off" row** on each such host whose sshd lets root in. It is in the plan shown, and applied only after the hostname is typed.
- **On Proxmox VE the row is "Root key-only".** Proxmox VE ships with `PermitRootLogin yes`, so root's password login over SSH closes there. The checks stand: refused where root has no key, or where the session is root's by password.
- **The row is skipped, with its reason, at every Run All** where the session is root's over SSH, or no admin could log in afterwards.
- **`hardn -r` off a terminal applies nothing** on a host where the row is planned: a lockout-risk plan is refused whole there. Cron and Ansible runs that applied before stop until root login is off or the file says `"yes"`.
- **To keep root login as it is:** `permitRootLogin: "yes"`.
- **A file with `disableRootSSH: true` and `permitRootLogin: "yes"` or `true`** turns root login off today. Under 2 (a) it is left alone, and the warning says which key is used.
- **No line at start.** hardn can't read sshd at start, so a line would show at every start on every host, also ones already at `no`. Run All's plan, shown before the hostname is typed, is the notice. The release notes say it too.

## 6. Not in this unit

- **Proxmox VE's rule is unchanged.** Root stays key-only there whatever the key says: the cluster's nodes log in to each other as root by key.
- **The old bool** (`permitRootLogin: true` or `false`) is still read as `"yes"` or `"no"`.
- **A Match block's `PermitRootLogin`** is not written. One that lets more in refuses a change, and refuses Run All's row where no change is planned (§9).
- **`docs/engine/design-ansible.md:88`** says the role refuses a `hardn_config` that sets `permitRootLogin`, because it "feeds `-r`'s SSH Login row". Not read further for this page; the role needs the same look once this is built.

## 7. Checks when built

With the recommended answers:

- `permitRootLogin: "no"` or `false`, host at `yes` or `prohibit-password`: "Root login off", one change, the revert timer armed. Host at `no`: already as asked.
- `"prohibit-password"`, host at `yes`: "Root key-only". Host at `no`: "Stricter already: root login off", nothing planned.
- `"forced-commands-only"`, host at `yes`: planned. Host at `no`: stricter already. Host at `prohibit-password`: left as it is, and the other way round.
- `"yes"` or `true`: nothing planned, whatever the host has. No warning.
- The key left out: nothing asked.
- Any value but `"yes"` on Proxmox VE: a host at `yes` or `forced-commands-only` becomes `prohibit-password`; a host at `no` is left alone.
- `disableRootSSH: true` alone: as `permitRootLogin: "no"`, with the warning. With `permitRootLogin` set too: that key is used, and the warning says so. `disableRootSSH: false`: nothing, no warning.
- A hardn.yml hardn creates holds no `disableRootSSH`.
- No "isn't used" warning for `permitRootLogin`, and no Not used entry in the Configuration screen.
- `"without-password"`: read as `"prohibit-password"`, with the warning.
- A root session by key, the file asking `"prohibit-password"`, off Proxmox VE: planned.
- With `sshAllowedUsers` in the same run: one write holding both lines, with the value asked.
- Any other value: hardn.yml is refused at load, as now.
- Saving hardn.yml keeps `"forced-commands-only"` as its string.
- Nothing to change, and a Match block that lets root in more than the value asked (host at `no`, `Match Address ... PermitRootLogin yes`): the row is refused, `SSH_MATCH_LETS_MORE`, naming the block and its file; the rest of Run All goes on. On Proxmox VE the block is compared with `prohibit-password`.
- The same with a block that lets in no more (`"prohibit-password"` asked, host at `no`, Match `prohibit-password`): "Stricter already", as without the block.
- The same with `sshAllowedUsers`: the list is planned alone.
- `-d` on such a host: nothing to change, as before.

Two gaps in the control's checks, to close in the build:

- **`yes` to `prohibit-password` off Proxmox VE is checked as `no` is, which refuses too much.** Any root session is refused, "Turning root login off would close the way you came in", though one by key stays; and an admin besides root is required though root keeps a key (`plan.go:205-206`, `:269-270`). The build gives it Proxmox VE's checks instead (`plan.go:260-267`): refuse a root session by password, and take root's own key as the way in kept, else an admin. `no` and `forced-commands-only` keep today's checks.
- **The Match check compares against `no` whatever is asked** (`plan.go:257`). It compares against the value asked.

## 8. Not verified

- **Run on Alpine alone** (§10). Not on a host with systemd and sudo, not on Debian 13, not on Proxmox VE. No `make check` on Linux.
- How many hosts in use §5 reaches.
- What `forced-commands-only` does to a root session already open, on a host.
- Decision 4 (a)'s reason for leaving the two middle values alone: with `AuthenticationMethods publickey,password`, `prohibit-password` keeps root out and `forced-commands-only` lets a forced command in. From memory of sshd's `auth_root_allowed`, not checked against its source or on a host.
- The Ansible role's handling of the key (§6).
- The fakes print `forced-commands-only` as written. That a real `sshd -T` prints it so, and that `sshd -t` accepts hardn's line, is not checked.

## 9. Built

`next/root-login-key`, 2026-11-29. §7's checks each have a test.

| what | where | tests |
|---|---|---|
| The fourth value; `"without-password"`; whether the file has the line; `disableRootSSH` deprecated | `pkg/config/rootlogin.go` (`RootLoginAsked`, `readDisableRoot`), `edit.go` | `TestPermitRootLogin`, `TestRootLoginAsked`, `TestDisableRoot`, `TestNoDisableRootSSHWritten`, `TestSaveConfigUnchanged` |
| No start line; no "isn't used" | `cmd/hardn/output.go` (`loadWarnings`) | `TestNoRootLoginStartLine`, `TestUnusedKeysWarning`, `TestDisableRootWarning` |
| Run All's row | `pkg/engine/runall/runall.go` (`Asked`, `rootLogin`) | `rootlogin_test.go`: `TestRootLoginRow`, `TestRootLoginPVE`, `TestRootLoginKeyOnlyChecks`, `TestRootLoginMatch`, `TestRootLoginWithAllowedUsers`, `TestRootLoginApplied` |
| The row refused by a Match block where nothing is planned | `runall.go` (`rootLogin`); `sshchange/plan.go` (`RootMatchMore`) | `TestRootLoginMatchNoChange`; `-d` unchanged: sshchange's `TestDisallowMatchNoChange` |
| The control; the two gaps | `pkg/engine/controls/sshchange/plan.go` (`rootRefusal`, `Disallow`, `tight`), `create.go` (`disallow`) | `rootlogin_test.go`: `TestRootWant`, `TestDisallowOnlyTightens`, `TestRootKeyOnlyChecks`, `TestRootKeyOnlyNotByKeyAlone`, `TestRootMatchValueAsked` |
| Edit a setting; no Not used entry | `pkg/screens/config/edit.go`, `config.go`; `pkg/ui/screen/config.go`, `configedit.go` | `TestEditSaves`, `TestDefaultsMarked`, `TestNotUsed`; gallery `config/edit-rootlogin` |

**No start line (§5).** A line was built, shown wherever the file's `permitRootLogin` asked for a change, and removed 2026-11-29: it showed on hosts already at the value, and said "to no" on Proxmox VE, where Run All sets key-only.

**Chosen where this page is silent.**

- **"The file has the line"** is a `permitRootLogin` with a value. `permitRootLogin:` alone, a null, is no line.
- **A hardn.yml hardn creates still holds `permitRootLogin: false`** (§1, §5), and no `disableRootSSH`. The first run reads the file it just wrote as asking `"no"`.
- **Saving `"no"` where the file has no line writes the line.** A save writes no other default; this one is the difference between asked and not asked. A save of another key never adds or removes the line.
- **`disableRoot`, v0.3.2's name, follows `disableRootSSH`:** `true` is `permitRootLogin: "no"`, warned in the same words with its own name; `false` says nothing (it warned "is now disableRootSSH" before). With both old names set, `disableRootSSH` wins and the old warning says so.
- **The warnings:** "disableRootSSH (line 79) is deprecated; write permitRootLogin: "no", which means the same"; with both keys, "disableRootSSH (line 79) is deprecated; permitRootLogin, which this file sets too, is used"; "permitRootLogin: without-password (line 3) is deprecated; write "prohibit-password", which means the same".
- **"Stricter already" and "Left as it is" rows are "already as asked" rows** with other words: nothing planned, nothing refused. "Left as it is: root forced commands only" is the other way round.
- **On Proxmox VE** a host at `prohibit-password` is "Already as asked" whatever value is asked. A host at `no` is "Already as asked" for `"no"` and "Stricter already: root login off" for a middle value.
- **The row does not read sshd where `"yes"` or no line asks nothing:** "Nothing asked".
- **Titles with Allowed Users:** "Allow george alone, root key-only"; "..., root forced commands", cut to fit the title's 41 cells. Alone, the change is "Set PermitRootLogin forced-commands-only", the planner's words for a directive with none of its own.
- **`prohibit-password` off Proxmox VE, root's session by password:** a code of its own, `SSH_ROOT_PASSWORD_SESSION`, in Proxmox VE's words ("Making root key-only would close the way you came in"). Proxmox VE keeps `SSH_PVE_ROOT_PASSWORD_SESSION`. The same code where the session is root's by key but root can't log in by key alone (`AuthenticationMethods password,publickey`): "You logged in as root, and root can't log in by key alone: ...".
- **Off Proxmox VE root's key is enough**, as §7 says: with it no admin is required. Without it a root session is refused (above), and otherwise an admin must be able to log in and become root (`SSH_NO_ADMIN_LOGIN`); Proxmox VE still refuses (`SSH_PVE_NO_ROOT_KEY`).
- **The Match check ranks as before** (`no`, `forced-commands-only`, `prohibit-password`, `yes`). So `forced-commands-only` asked is refused by a Match block's `prohibit-password`, and not the other way round, though §8 says neither is the stricter in every case.
- **On Proxmox VE the Match check compares with `prohibit-password`**, the value written. A Match block's `prohibit-password` no longer refuses there. A block's `yes` refuses as before; a block's `no` or `forced-commands-only` is refused by Proxmox VE's own rule, root's key login kept (§6).
- **A Match block where nothing is planned (§6's finding, fixed 2026-11-29; the maintainer: "fix it in this branch before the commit").** A host at `no` with `Match Address ... PermitRootLogin yes` said "Already as asked", though root could log in from that network. Before the row says "Already as asked", "Stricter already" or "Left as it is", it reads the Match blocks as a planned change does. One that lets root in more than the value asked (on Proxmox VE, than `prohibit-password`) refuses the row in the planned change's code and words; `-r` says "SSH Login skipped: ...". The check is in Run All's row, not in the control: `-d` and the SSH screen's items are unchanged. "Nothing asked" rows are not checked.
- **The SSH screen's "Allow root key-only"** runs the same checks. It is offered only where root login is off, where nothing is checked, so nothing changes there.
- **Edit a setting:** "Enter root login [no]", Enter keeping the value; with no line, "Enter root login, as sshd's PermitRootLogin". A value that is none of the four: "Not no, prohibit-password, forced-commands-only or yes". `without-password` is refused there. Where the file says `without-password`, Enter (or `prohibit-password` typed) saves `prohibit-password` over it, so the warning stops; a save of another key leaves the old spelling. The row says "Not set" where the file asks nothing.
- **The Configuration screen has no row for `disableRootSSH`.** `disableRootSSH: true` alone shows as `permitRootLogin  no`.
- **The gallery's and the tests' hardn.yml** say `permitRootLogin: "no"` where they said `disableRootSSH: true`; the Run All goldens changed in their notes alone. The gallery's `runall/nothing-asked` is labelled "Nothing asked", not "Default hardn.yml": its file has no `permitRootLogin` line, and the file hardn creates has one.

**Not done.**

- The Ansible role (§6): not read, not changed.
- `-d` (decision 6 (a)): unchanged.

## 10. Run on a host

2026-11-29, a throwaway Alpine 3.24 host (x86_64, OpenRC, doas), a build of this tree. sshd was set to `PermitRootLogin yes` by a drop-in first. All of it as the page says:

- **No `permitRootLogin` line:** Run All plans the user alone; nothing for root login.
- **As root, logged in by key, sshd at `yes`:** `"prohibit-password"` is planned, applied with the hostname typed, and confirmed; sshd then runs `prohibit-password`, and root's next login by key works. `"no"`, `false` and `"forced-commands-only"` are skipped, "You're logged in as root over SSH". `"yes"` plans nothing.
- **`disableRootSSH: true` alone:** warned as deprecated, and read as `"no"`. Beside `permitRootLogin: "yes"`: warned, nothing planned. `disableRootSSH: false`: no warning.
- **`without-password`:** warned, and planned as `prohibit-password`. **`maybe`:** hardn.yml refused, exit 1.
- **As an admin:** `"forced-commands-only"` from `yes` is planned. With sshd at `prohibit-password` the screen's row is "Left as it is: root key-only".
- **`"no"` from `prohibit-password`, as an admin:** applied and confirmed; sshd runs `no`. Then `"prohibit-password"` asked: "Stricter already: root login off".
- **A Match block with `PermitRootLogin yes`, sshd at `no`:** `-r` says "SSH Login skipped: Match Address 10.99.0.0/16, in 50-test.conf, lets more in for some connections ...", for `"no"` and for `"prohibit-password"`; the screen's row is "Refused: ...". `"yes"` asked: nothing said. `-n -d`: "Nothing needs changing", as before.
- **Edit a setting:** a value outside the four is refused, "Not no, prohibit-password, forced-commands-only or yes"; `forced-commands-only` is saved as its string.

Seen, and not this unit's: `hardn -r` ends 0 with "Nothing needs changing." where its only row was skipped. The host was put back as found.
