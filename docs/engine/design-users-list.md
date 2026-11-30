# Several users in hardn.yml: design

Status: **adopted 2026-11-30, every decision of §4 with its (a) answer, and built** on `next/users-list` (§9). §1 to §7 are the page as adopted, read from `next/root-login-key` at `453d5333`. Run on one Alpine host (§10); what is not verified: §8.

## 1. What is there

- **hardn.yml describes one user**, with three loose keys: `username` (one name), `sshKeys` (a list, all for that user) and `adminNoPassword` (one bool).
- **Run All and `-c` create that one user**, an admin, with every key.
- **`-u NAME` takes the file's user's place** for `-c`, for Run All's User and Allowed Users rows, and as Create User's default name. `hardn -c -u bob` creates bob with the file's `sshKeys`, the keys listed for the file's user. The Configuration screen and the SSH screen's "Use hardn.yml's list" keep the file's name.
- **More users are made one at a time**, by `-c -u` or in User Management. hardn.yml can't give a second user their own keys.
- **`sshAllowedUsers` is a list of names** and creates no one. Where it names anyone, Run All adds those names and `username` to sshd's list, and removes none.
- **No earlier decision says hardn.yml holds one user.** The shape comes from v0.3.

| what | where | for this unit |
|---|---|---|
| The three keys | `pkg/config/config.go:36`, `:79-80` | a list beside them |
| Who writes the old keys: every save of a new file, and the example file | `pkg/config/config.go:719-729`, `pkg/config/embed.go:18`, `:44`, `hardn.yml.example:6`, `:32-33` | both stop |
| A list of entries, edited in place with comments kept | `pkg/config/logforward.go:12-27` (`syslogServers`), `pkg/config/editor.go:234`, `:295` | reused; an entry that holds a list is `ufwAppProfiles`' case (`config.go:20-24`) |
| An old key read as its successor, warned | `pkg/config/rootlogin.go:96-168` | reused |
| The first-run questions: a username, one key | `pkg/config/config.go:458-486` | decision 6 |
| `-u` overwrites the one name | `cmd/hardn/main.go:333-341` | decision 4 |
| `-c`: one user, the file's keys | `cmd/hardn/users.go:51-64` | decision 4 |
| Run All's User row: one control, one name | `pkg/engine/runall/runall.go:289-294`, `:737-768` | one row for all (decision 3) |
| One plan can't hold the control twice, a change id twice, nor two controls on accounts or sudoers | `pkg/engine/plan.go:141`, `pkg/engine/order.go:19`, `pkg/engine/conflict.go:16-55` | one control plans every user |
| The control's change ids are fixed: create, grant, keys | `pkg/engine/controls/users/plan.go:43-45` | ids, and the order between them, carry the user's name |
| The rights file, one per user | `pkg/host/sudoers/sudoers.go:271-287` | unchanged |
| Allowed Users adds the one username: Run All's row, and the SSH screen's "Use hardn.yml's list" | `pkg/config/allowedusers.go:109-136`, `runall.go:849-859` | decision 5 |
| Removing an allowed user who is `username`: warned | `pkg/engine/controls/sshchange/users.go:502-504` | every listed name |
| Create User's defaults: the name, the first key | `pkg/screens/users/actions.go:369-378` | decision 8 |
| Edit a setting: `username`, and `sshKeys` a key at a time | `pkg/screens/config/edit.go:194-200`, `:376-418` | decision 7 |
| The Ansible role passes one `hardn_username` as `-u` | `ansible_collections/hardn/linux/roles/apply/tasks/main.yml:10-24` | §6 |

## 2. What is asked for

hardn.yml can list several users, each with their own keys, and Run All creates them. The maintainer, 2026-11-30: "the `username` key does not seem to convey the ability to configure multiple users", where `ufwAppProfiles` holds several entries.

## 3. Mocks

hardn.yml:

```yaml
users:
  - name: george
    sshKeys:
      - "ssh-ed25519 AAAA... george@example.com"
  - name: carol
    adminNoPassword: true             # carol's admin rights ask no password
    sshKeys:
      - "ssh-ed25519 AAAA... carol@laptop"
      - "ssh-ed25519 AAAA... carol@desk"
```

Run All's row (one row, User, as today):

```
User             Create george, carol
User             Create carol
User             Already as asked
User             Create carol. User Management's: george
```

Today the row is "Create george, 1 key"; with several users the key counts are in the plan.

The plan under it has each user's changes, as one user's are today:

```
 -  Create user george
 -  Let george use sudo
 -  Add george's key
 -  Create user carol
 -  Let carol use sudo
 -  Add carol's keys
```

At start, a file with the old keys:

```
/etc/hardn/hardn.yml: username (line 6) is deprecated; write users, a list
```

## 4. Decisions for the maintainer

Ordered by what depends on what. 1 and 2 are gates.

1. **The key. GATES all the rest.**
   - (a) *Recommended:* `users`, a list of entries. `username`, `sshKeys` and `adminNoPassword` are deprecated: where the file has no `users`, they are read as one entry, with a warning to rewrite them. Where the file has both, `users` is used and the warning says so. hardn stops writing the three old keys. This is how `disableRootSSH` was retired.
   - (b) `users` beside the old keys, with no warning: the old keys stay as the short way to write one user. Against: two ways to say the same thing.
2. **What an entry holds. GATES 3, 7 and 8.**
   - (a) *Recommended:* `name`, `sshKeys` and `adminNoPassword`, with today's meanings. Every listed user is an admin, as the one user is today.
   - (b) (a), and `admin: false` for a user with no admin rights. Against: a new kind of user for Run All and `-c`, which create admins alone today.
3. **What Run All does with the list.**
   - (a) *Recommended:* it reads the host's users first, and plans the listed users who have no account, all in one plan, with one confirm. A user already there is as asked only as an admin with every listed key; otherwise they are left to User Management and the row says so. Anything else wrong with one user, such as a key that isn't one or a home directory already there, refuses the whole row and names the user. Run All never removes a user or a key. Today's rule, once per user.
   - (b) A user already there and not as asked refuses the whole row too, and none is created.
4. **`-c` and `-u`.** Today `-u` swaps the name for the whole run, Run All too, and `-c -u bob` gives bob the file's keys.
   - (a) *Recommended:* `-c` alone creates every listed user who has no account. A listed user already there as asked is skipped; one there and not as asked refuses `-c`, exit 1, as a name taken does today. `-c -u NAME` creates that one: as listed where NAME is in `users`; with no key where it isn't, with today's warning, "Without a key, NAME can't log in: there's no password". `-u` is `-c`'s alone: it no longer changes Run All, Allowed Users or Create User's default. Against: `-c -u bob` on a file that lists only george no longer gives bob george's keys.
   - (b) `-c -u NAME` is refused where NAME isn't in `users`. Against: `hardn -u george -c` with no hardn.yml stops working.
5. **Allowed Users.** Where `sshAllowedUsers` names anyone, Run All adds those names and `username` to sshd's list today, and the SSH screen's "Use hardn.yml's list" offers the same names.
   - (a) *Recommended:* both add every listed user that Run All creates or finds as asked. A listed admin left out of sshd's list could not log in. A listed name left to User Management is not added: that account may be someone else's.
   - (b) `sshAllowedUsers` alone. Against: "Use hardn.yml's list" would then drop the listed admins from sshd's list.
6. **The first-run questions.** They ask a username and one key.
   - (a) *Recommended:* the same two questions, written as one `users` entry.
   - (b) They ask for more users in turn.
7. **Edit a setting.** It edits `username`, and `sshKeys` a key at a time.
   - (a) *Recommended:* it edits `users`: Add user, Remove user, and Add key and Remove key for one user. `adminNoPassword` stays a hand edit, as now. The larger part of this unit's screen work.
   - (b) `users` is edited by hand, and the screen shows the list alone. Against: the screen edits the name and keys today.
8. **Create User's defaults**, in User Management: the name and the first key today.
   - (a) *Recommended:* the first listed user who has no account, and their first key.
   - (b) No defaults.

## 5. What changes on hosts in use

- **A file with `username` set warns at every start** until it is rewritten (1 (a)). It works as before.
- **`hardn -c -u NAME`, where NAME isn't the file's user, creates NAME with no key** (4 (a)). Today NAME gets the file's keys. The Ansible role runs exactly this (§6).
- **`hardn -r -u NAME` no longer creates NAME, nor adds NAME to sshd's allowed users** (4 (a)): `-u` is `-c`'s alone.
- **`hardn -u NAME` no longer sets Create User's default name** in User Management (4 (a), 8 (a)).
- **`hardn -c` on a host where the file's user is there as asked ends 0, nothing to do** (4 (a)). Today it is refused, exit 1, name taken.
- **Nothing else.** A file with one user plans what it plans today.

## 6. Not in this unit

- **Users who aren't admins**, groups, shells, passwords, and removing a user or a key from the host.
- **The Ansible role.** It passes one `hardn_username` as `-u`, and the keys come from the host's hardn.yml. Under 4 (a) a name not in `users` gets no key, so the role needs its own look once this is built.
- **A limit on the list's length.**

## 7. Checks when built

With the recommended answers:

- Two listed users, neither there: one plan creates both, each with their own keys and their own rights file; one confirm.
- One there as asked, one not: the other alone is created.
- One there and not an admin, or missing a key: left alone, the row says so, the other is created.
- All there as asked: "Already as asked".
- `users` empty or left out, no old keys: "Nothing asked".
- `adminNoPassword: true` on one entry: that user's rule alone asks no password.
- A name given twice, one that isn't a plain name, or `root`: the row is refused and says which; hardn.yml still loads.
- A key that isn't one: the whole row refused, naming the user; no one is created.
- Two users, the second's keys failing at apply: the rollback removes both accounts and their homes, and the report names the change that failed.
- `username` and `sshKeys` with no `users`: one user, as today, with the warning. With `users` too: `users` is used, and the warning says so.
- A hardn.yml hardn creates holds `users`, and none of the three old keys.
- `-c`: every listed user with no account. `-c -u carol`, listed: as listed. `-c -u bob`, not listed: no key, warned.
- `sshAllowedUsers` set: its names are added to sshd's list, with every listed user created or as asked; none removed. "Use hardn.yml's list" offers the same names. A listed name left to User Management is not added.
- Removing a listed user from Allowed Users on the SSH screen: warned, as for `username` today.
- A save of another key keeps `users`, its entries' comments too.

## 8. Not verified

- **Run on Alpine alone** (§10): not on a host with systemd and sudo, not on Debian 13, not on Proxmox VE. No `make check` on Linux. On the host the Allowed Users change was planned, not applied, and no apply was made to fail, so the rollback of several users is held by its Go test alone.
- **The Ansible role is not changed** (§6). It still passes `hardn_username` as `-u`, so a name not in the host's `users` is now created with no key.
- How many hosts §5 reaches.

Since verified: the in-place editor changes a list inside a kept entry and keeps that entry's comments, the user's last key removed too (`pkg/config/users_test.go`, `TestUsersEdit`; `pkg/screens/config/edit_test.go`, `TestEditSaves`).

## 9. Built

### Code, by file

- **`pkg/config/users.go`** (new): `User`, `Users`, `Users.Resolve`, `UsersKey`, `Config.UserList`, `Config.UsersAsked`, `Config.OldUser`, and `readOldUser`, which warns of the three old keys.
- **`pkg/config/config.go`**: the `Users` field; `username`, `sshKeys` and `adminNoPassword` are `omitempty`; the first-run questions write one `users` entry.
- **`pkg/config/rootlogin.go`**: `Deprecation.List` and its words. **`allowedusers.go`**: `AllowedUsersFile` is gone (`sshchange.Reading.FileList`). **`editor.go`**: a field removed from a kept entry goes with its block list's lines. **`fileset.go`**: `FileUsername` is gone.
- **`pkg/config/embed.go`, `hardn.yml.example`**: a commented `users` block in place of the old keys.
- **`pkg/engine/controls/users`**: `Admin.All` and `Admin.Skip` (`users.go`); `ChangeFor` (`plan.go`); `planCreateAll`, `Sorted`, `LeftUser`, `Reading.Sort` (`create.go`).
- **`pkg/engine/controls/sshchange`**: every created name joins AllowUsers in one write, one that `DenyUsers` names left out and said (`create.go`); `Reading.FileList`, the SSH screen's list; the removal warning fires for a listed name Run All adds (`users.go`).
- **`pkg/engine/runall/runall.go`**: the host's users read once; the User row plans `Admin{All}`; the Allowed Users list is `sshAllowedUsers` plus the listed users created or as asked, its row refused where `users` is not valid; `News`.
- **`cmd/hardn/main.go`, `users.go`**: `-u` is `-c`'s alone; `createUsers` and `createAdmin`.
- **`pkg/ui/screen/config.go`, `configedit.go`**: the Users section's one row, `users`; "Edit a setting" lists `users` in place of `username` and `sshKeys`; `ConfigList` has users' Add key and Remove key.
- **`pkg/screens/config/config.go`, `edit.go`**: the row's words; Add user, Remove user, Add key, Remove key; `setUsers`. The `-u` session handling is gone.
- **`pkg/screens/users/actions.go`**: Create's defaults, `firstNew`.
- **`pkg/screens/ssh/users.go`**: "Use hardn.yml's list" is `FileList`'s.
- **`internal/tools/uigallery`**: the config, Run All and User Management fixtures write `users`; mocks `config/edit-users` and `runall/two-users`; `edit-username` and `edit-keys` are gone.
- **`pkg/output/codes.go`**: the registry text of `SSH_USERS_USERNAME_RETURNS`.

### Choices made where the page was silent

Config and the engine:

1. **Change ids.** A several-user Create (Run All, and `-c` alone) names its ids `users.admin/create/<name>`, `/grant/<name>`, `/keys/<name>`, for one listed user too. `-c -u NAME` and the screen's Create keep `users.admin/create`, `/grant`, `/keys`. A trailing `$` in a name is written `.`.
2. **"The file has `users`"** means `users` has an entry. With `users: []`, which every file hardn creates holds, the old keys are still read.
3. **Each old key that is set warns**, on its own line: `username` not empty, `sshKeys` with a key, `adminNoPassword` true. `sshKeys` with no `username` warns and gives no user.
4. **Validity words:** "hardn.yml's users is not valid: entry 2 is not a plain account name", "entry 2 is root", "carol is named twice". A wrong type inside `users` fails the load, as any typed key does.
5. **The example and the template** hold `users` commented out.
6. **First run:** the same two questions. A key with no username is not saved: "No username given: the key isn't saved."
7. **Row words with one user listed stay as they were:** "Create george, 1 key". With several: "Create george, carol", "Create carol. User Management's: george".
8. **Refusals name the user:** "dave's key 2 isn't an OpenSSH public key, such as …".
9. **Allowed Users in Run All** adds a listed user to create only where the User row is planned. Where `users` is not valid, or the accounts can't be read, the row is refused as the User row is: a list from `sshAllowedUsers` alone would leave the listed admins out.
10. **"Use hardn.yml's list"** on the SSH screen reads the host as Run All does (decision 5 (a)): `sshAllowedUsers`' names and the listed users found as asked. It creates no one, so a listed user with no account is not in it. It is not offered where `users` is not valid or the accounts can't be read.
11. **`-c` alone, a listed user there and not as asked:** refused in the words of a name taken, "george already exists".
12. **`-c -u NAME`, not listed:** an admin whose rights ask the password, with no key.
13. **`-u` without `-c`** is ignored without a word.
14. **"As asked"** is an admin with every listed key. `adminNoPassword` is not compared.
15. **The old `username` is used as before** (§5), where the file has no `users`. It is not checked as an entry is: `root` is a name taken, User Management's, and a name that is no plain name is Create's to refuse; neither refuses Allowed Users, "Use hardn.yml's list" or `-c -u NAME`. Run All and "Use hardn.yml's list" add it to the allowed users where it is a plain name, whatever the host has of it, an account left to User Management too. Decision 5 (a)'s "not added" and choice 4's check are for `users`' entries.
16. **Several users created, one in hardn's `DenyUsers`:** the others join `AllowUsers`; the one denied gets "<name> isn't in Allowed Users".
17. **The removal warning**, "Run All adds NAME again", is for a listed name Run All would add: one with no account, one as asked, or the old `username`. Not for one left to User Management, nor where `users` is not valid.
18. **`-c` with no user:** "Name a user with -u, or list users in hardn.yml."

The screens:

19. **The Configuration screen has one row, `users`:** "george (1 key), carol (2 keys, adminNoPassword)", under its key where too long for the row; "None"; "Not valid". The three old keys have no row: their user is read into this one.
20. **`users` is item 1 of "Edit a setting"**, in place of `username` and `sshKeys`, so the items after it are one lower.
21. **The users screen lists a row a user,** "george, 1 key": 1 Add user, 2 Remove user, 3 Add key, 4 Remove key. Add key asks which user where there is more than one. Remove key lists every user's keys, "george: ssh-ed25519 george@laptop-1 SHA256:…".
22. **Add user's refusals:** Create User's words for a name's form (the form alone: a name an account has is taken); "root can't be listed"; "carol is in users already". Add key's: "Not an SSH public key hardn takes"; "george has this key already". A key another user has is taken.
23. **A file with the old keys:** the first save of `users` writes their user as its first entry and empties `username`, `sshKeys` and `adminNoPassword`, in the same save, its lines shown. Removing that one user leaves the old keys emptied and no `users`. Old keys with no user carried stay as written: `sshKeys` or `adminNoPassword` with no `username`, and all three where the file has `users` too.
24. **Create's defaults:** the name is none where `users` is not valid, the accounts can't be read, or every listed user has an account or a group of the name. The key and the password question follow the name typed: that listed user's, or none for a name not listed.
25. **The gallery's other fixtures** (DNS, Backup, Firewall) keep `username: alice`: they show no user.

### Not built

- The Ansible role (§6).
- `docs/engine/control-users.md`, `control-runall.md`, `screen-config.md`, `design-config-edit.md` and `design-allowed-users.md` still describe `username`, `cmd-engine.md` the old words of `-c` with no user too: each is its own unit's record.

## 10. Run on a host

2026-11-30, a throwaway Alpine 3.24 host (x86_64, OpenRC, doas), a build of this tree, as root. All of it as the page says:

- **Two listed users, neither there:** one plan, the hostname typed once, both created. Each has their own rights file (`permit nopass george`, `permit persist carol`) and their own keys: george one, carol two. Each logs in with their own key; george's doas asks nothing, carol's asks a password.
- **Run again:** "Already as asked", nothing to change.
- **A third user added, and carol listed with a key she lacks:** the row is "Create dave. User Management's: carol"; dave alone is created, and carol's keys are as they were.
- **Refused, the rest of Run All going on:** "erin is named twice", "entry 2 is root", "fay's key 1 isn't an OpenSSH public key"; no one is created.
- **The old keys alone:** warned, "username (line 2) is deprecated; write users, a list", and the same plan as before. Beside `users`: warned, `users` used. `username: ""` and `sshKeys: []`: no warning, nothing asked.
- **`-c`:** creates the one listed user with no account; again, "Nothing needs changing", exit 0. With a listed user there and not as asked: "carol already exists", exit 1, no one created.
- **`-c -u george`, listed and there:** exit 1. **`-c -u harry`, not listed:** created with no key, "Without a key, harry can't log in: there's no password". **`-r -u zed`:** zed is not created.
- **Allowed Users, planned and not applied:** "Allow hardnkit, jack, george, tmp-ace1a3": `sshAllowedUsers`' name, the user this run creates, and the two listed users found as asked.
- **Edit a setting:** `root` is refused, "root can't be listed"; Add user shows the one added line and saves it.

The host was put back as found.
