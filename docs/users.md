# Users

The main menu's User (1) shows the users, their admin rights and SSH keys, and changes them.

## The screen

- **Create User offers to set the password.** After yes to "Require password for admin rights?" it asks "Set <name>'s password now?" and runs `passwd <name>` on your terminal once the user is created. The password is typed to `passwd`, never to hardn. `-c` and Run All set none.
- **Grant admin rights asks the user's password too.** For a user with none, the rights wait until `passwd <name>` sets one. Manage User's "Don't ask password" removes the question for one user.
- **Users hardn already created keep their no-password rule.** To tighten one, run `passwd <name>`, then choose Manage User's "Ask for password".

### Account Review

User Management's `3) Account Review` lists accounts to look at. hardn changes none of them: each row is the command to run.

| Section | Lists | Command |
|---|---|---|
| Empty password | accounts whose password field in `/etc/shadow` is empty. A locked account (`!`) or one with `*` isn't listed | `passwd -l NAME` locks it |
| Password never expires | accounts with a password and no expiry date | `chage -M 365 NAME` sets one |
| No login in 90 days | users (uid 1000 or more, a login shell, not expired) with no login in 90 days, or none on record ("Never") | `usermod -e 1 NAME` disables the account |

- **An empty password also shows on the main menu**, as "Empty password" under User, and lowers the security level.
- **"This host keeps no login record"** means hardn found no last-login record (`/var/log/lastlog` or lastlog2's database). It then lists no one: it never guesses.
- **"The login record has no login in 90 days"** means the record is there but may no longer be written. It lists no one then too.
- **"Can't read the login record"** means the record is there but `lslogins` (util-linux) is missing or failed.

## yml

```yaml
users:
  - name: george
    sshKeys:
      - "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... george@example.com"
  - name: carol
    adminNoPassword: true           # carol's admin rights ask no password
    sshKeys:
      - "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... carol@laptop"
      - "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... carol@desk"
```

- **`users` lists the admins Run All and `-c` create**, each with their own keys. Every listed user is an admin. A name must be a plain account name, not `root`, and listed once; otherwise hardn.yml still loads, and Run All and `-c` refuse and say which entry.
- **`username`, `sshKeys` and `adminNoPassword` at the top of the file are deprecated.** Where the file has no `users`, they are read as one user, and hardn warns at each start: "username (line 6) is deprecated; write users, a list". Where the file has both, `users` is used. hardn no longer writes them.
- **In User Management, `users` only gives Create's defaults:** the first listed user with no account, their first key, and their `adminNoPassword`. It never chooses which user a change is about, and no change saves it.
- **Admin rights without a password are opt-in.** By default the rule hardn writes for a new admin asks their password (sudo's plain rule, doas's `persist`). `adminNoPassword: true` on a user's entry makes `-c` and Run All write that user the no-password rule (`NOPASSWD`, `nopass`), and makes no the default of Create User's "Require password for admin rights?".
- **`sudoNoPassword` is retired.** Every hardn.yml an older hardn saved holds `sudoNoPassword: true`, so hardn never takes it as the opt-in. `false` warns: "hardn.yml's sudoNoPassword isn't used".

## From the command line

- **`hardn -c` creates every listed user who has no account**, each an admin with their own keys. A listed user already there as asked is skipped; one there and not as asked refuses `-c`, exit status 1. It asks nothing on a terminal; off one it needs `--yes`, otherwise it shows the plan and exits 2. A new user has no password. Their admin rights ask their password, so they can't use sudo (or doas) until root runs `passwd <name>`. With `-n` it shows the plan. A key that isn't one is refused, exit status 1, and no one is created. `-c -d` creates the users first, then runs `-d`, which goes on if another admin can still log in and become root; a new user counts only with `adminNoPassword: true`.
- **`hardn -c -u <name>` creates that one user:** as listed where `<name>` is in `users`; otherwise an admin with no key, with a warning that they can't log in. `-u` does nothing without `-c`.
- **`-c` changes sshd for one thing only:** where hardn's list of allowed users is in force, it adds the new user to it. See [SSH](ssh.md#the-screen).
