# Commands and flags

## Flags and commands

`hardn` needs root, except `-p` alone, `--version`, `--help`, `completion`, `config`, `status` without `--save`, and `system-details`. Run it with `sudo hardn` or `doas hardn`.

| Flag | What it does |
|---|---|
| `-f, --config <path>` | Read this hardn.yml (otherwise `HARDN_CONFIG`, then the search path in [configuration.md](configuration.md)) |
| `-u, --username <name>` | With `-c`: create this user alone. Listed in hardn.yml's `users`, as listed; otherwise with no key |
| `-c, --create-user` | Create hardn.yml's `users` who have no account, each with admin rights and their own keys. Their admin rights ask a password: set one with `passwd <name>` |
| `-d, --disable-root` | Turn root's SSH login off (key-only on Proxmox). Refused unless another admin can still log in and become root |
| `-w, --configure-ufw` | Enable `ufw` as Firewall does. Refused on Proxmox, Rocky, Alma, RHEL, CentOS Stream and Oracle |
| `-r, --run-all` | Run All's plan from hardn.yml. Can't be combined with `-c`, `-d` or `-w` (exit 2) |
| `-n, --dry-run` | Dry run: show the plan, change nothing |
| `-p, --print-logs` | Print `/var/log/hardn.log`. On its own, it doesn't need root |
| `-v, --version` | Print the version, commit, build date and repository; as root with `checkReleases` on, a newer release too |
| `--yes` | Off a terminal, apply a change that can't lock you out (see below) |
| `--output json` | With one of `-c`, `-d`, `-w` or `-r`: print the result as one JSON document. Nothing is asked (see [JSON](#json)) |
| `--confirm-timeout <time>` | How long a lockout-risk change waits for `hardn confirm`: seconds (`300`) or a duration (`5m`). Default 3m, at least 1m |
| `--color auto\|always\|never` | When to use color. `auto` (the default) colors a terminal unless `NO_COLOR` is set or `TERM` is `dumb` |
| `--ascii` | ASCII symbols only |
| `--plain` | No animation, ASCII symbols, and no color unless `--color=always` |
| `--theme dark\|light\|auto` | Color theme. `auto` asks the terminal for its background. Default dark |
| `-h, --help` | Help for hardn or a command |

With no operation flag, `hardn` opens the main menu. Operation flags can be combined, and run in the order `-c`, `-d`, `-w`, `-p`.

| Command | What it does |
|---|---|
| `hardn check` | Compare the host with its saved baseline: one line for each difference. `--accept` saves the host as the baseline. `--output json` prints the result as JSON. See [hardn check](#hardn-check) |
| `hardn completion <shell>` | Print the tab-completion script for bash, zsh or fish. It completes the commands, the flags, and the values of `--color`, `--theme` and `--output`. A package installs it for each shell; after the install script, load it with `source <(hardn completion bash)`, and `hardn completion --help` says how to install it. bash needs the bash-completion package |
| `hardn config` | Print which hardn.yml hardn reads and each key's value. It doesn't need root, but it shows the file for the user who runs it: use `sudo hardn config` to see what `sudo hardn` reads |
| `hardn confirm` | Keep the change that is waiting for confirmation. Run it from a new SSH connection. At the console, it confirms with a warning. When run from a new SSH connection after a port change, it also closes the old port |
| `hardn rollback <id>` | Undo that change now, or finish a rollback that stopped partway |
| `hardn rollback --abandon <id>` | Give up a rollback that can never finish. The host stays as the rollback left it |
| `hardn rollback --boot` | What hardn's boot unit runs. You don't run it yourself |
| `hardn status` | Print how the host stands, as the main menu shows it: the risk level and each control's state. `--output json` prints it as JSON for a program to read. `--save` also writes the JSON to a file on the host. See [hardn status](#hardn-status) |
| `hardn system-details` | Print the System Details report. `--output json` prints it as JSON; `--output markdown` prints a [report to hand over](system-details.md#markdown-report). Save it with `> file` |

**On a terminal, and off one (scripts, cron).** Off a terminal, hardn never asks a question.

| Flag | On a terminal | Off a terminal |
|---|---|---|
| `-c` | Applies the change, unasked | Applies it only with `--yes` |
| `-w`, `-d` | A change that could lock you out: type the hostname. Any other: applied, unasked | A change that could lock you out: refused (exit 1), even with `--yes`. Any other: only with `--yes` |
| `-r` | Type the hostname, for any plan with changes, `--yes` or not | A change that could lock you out: refused (exit 1), even with `--yes`. Any other: only with `--yes` |

To ask for the hostname, hardn needs stdin and stdout both on a terminal: with the output piped or redirected, a change that could lock you out is refused, and `-r` needs `--yes` for any other. Otherwise only stdin counts.

Where `--yes` is needed and not given, hardn shows the plan, changes nothing, and exits 2. A plan with nothing to change exits 0.

**With nobody logged in** (cron, a service, a [first boot](first-boot.md)), `-r` skips the SSH and firewall changes you would have to confirm. It applies the rest, names what it skipped, and exits 3. Log in and run `sudo hardn -r` for those.

```sh
sudo hardn -n -r                # show Run All's plan
sudo hardn -c                   # create hardn.yml's users
sudo hardn -u george -c         # create george alone, with the keys users lists for him
sudo hardn -c -d                # create the users, then turn root login off
sudo hardn -c --yes             # from cron: create the users
sudo hardn -r --yes             # from cron: Run All, without what you'd have to confirm
sudo hardn system-details --output json > web-01.json
sudo hardn system-details --output markdown > web-01.md
```

## hardn check

`hardn check` tells you when a host is no longer as you left it. It reads the host, changes nothing and makes no network request.

```sh
sudo hardn check --accept       # save the host as it is now: the baseline
sudo hardn check                # compare the host with the baseline
sudo hardn check --output json  # the same, as JSON
```

The baseline is `/var/lib/hardn/baseline.json`, root's alone. Each difference is one line, with what it was and what it is:

```text
SSH password login: was no, is yes
Firewall rule added: allow in 8080/tcp
Admin added: carol
```

| Compared | What |
|---|---|
| Users | who can become root (`sudo`, `doas`), accounts with uid 0, every account's SSH keys (type and fingerprint), accounts with an empty password. A key on any account is a way in, even one with no login shell |
| SSH | root login, password login, the port and listeners, allowed users, as `sshd -T` prints them |
| Firewall | on or off, the incoming policy, whether it starts at boot, every rule (ufw's and their order, or each firewalld zone's) |
| Listening ports | each port the firewall lets in from outside. A port on loopback alone is never counted. It needs `ss`: without it, ports aren't compared, and the result says so. After installing `ss`, run `--accept` again |
| Auto updates | on or off |
| Syslog servers | each server the host forwards its logs to, hardn's or not, with its port and protocol. Connections aren't compared |
| NTP servers | each server the time service uses, and where it is set: by hardn, from DHCP, built in, or another file. Whether the clock is in sync isn't compared |
| Preloaded libraries | each library named in `/etc/ld.so.preload`. Every program loads these first, so a new one can change what any program does |

Not compared: AppArmor, SELinux, sysctl, packages, rules written straight into nftables, a cloud provider's firewall, sshd's `Match` blocks, firewalld's rich rules.

| Status | Meaning |
|---|---|
| `0` | No difference; or, with `--accept`, the baseline is saved |
| `1` | An error, not root, no baseline yet, or a baseline hardn won't read (not root's alone, or from another version of hardn) |
| `2` | A usage error: an operation flag, `-n`, or an `--output` other than `json` |
| `3` | At least one difference |
| `130` | Interrupted |

- **A safer change counts too**, such as the firewall turned on: the host isn't as you left it.
- **What hardn can't read is "not established"**, never assumed. It is a difference only when the baseline had it, or the other way round.
- **A baseline saved by an earlier hardn** lacks the NTP servers or the preloaded libraries: the result says so, and `--accept` adds them.
- **After hardn applies a change**, its result says to run `hardn check --accept`. Until you do, `hardn check` reports that change.
- `hardn check` writes nothing. `--accept` writes the baseline and one line in the audit log, with who ran it.

From cron, every hour. It prints only when the host differs or the check fails, and cron mails what it prints:

```sh
# /etc/cron.d/hardn-check
MAILTO=root
0 * * * * root out=$(/usr/local/bin/hardn check 2>&1) || echo "$out"
```

**Known false alarms:**

- **A change you made on purpose**, until you run `sudo hardn check --accept`.
- **IPv6 switched on**, which gives each ufw rule an IPv6 twin.

## hardn status

`hardn status` shows how a host stands without opening the menu: the risk level, each control's state, and what lowers the level. It reads the host and hardn.yml, changes nothing but the file `--save` writes, and makes no network request.

```sh
hardn status                         # as the main menu shows it
sudo hardn status --output json      # the same, as JSON, with hardn.yml's values and System Details
sudo hardn status --save             # as hardn status, and the JSON kept in a file on the host
ssh web-01 sudo hardn status --output json > web-01.json
```

- **It doesn't need root, but run it as root for a true reading.** As another user, what only root can read shows Unknown and counts as not configured, so a hardened host can read Critical. hardn warns on stderr, and the JSON says `"root": false`.
- **As root, the JSON has `hardn check`'s differences** where a baseline is saved. Without one, a finding says why.
- **It exits 0 whatever it finds.** Use `hardn check` to fail a cron job.
- Without `--save` it writes nothing: no file, no log, no audit line.

**`--save` keeps the JSON on the host**, in `/var/lib/hardn-status/status.json`, so a program can read it over SSH without root. It needs root. It still prints what it prints without `--save`.

- **Who can read it:** root, and the group hardn.yml names, such as `statusGroup: monitor`. Without the key, root alone. No one else. The file is 0640 and its directory 0750, both set again on each save.
- **hardn doesn't run it for you.** Run it from cron, beside `hardn check`'s line:

  ```sh
  # /etc/cron.d/hardn-status
  */15 * * * * root /usr/local/bin/hardn status --save > /dev/null
  ```

  On a host with no cron, a systemd timer does the same:

  ```ini
  # /etc/systemd/system/hardn-status.service
  [Unit]
  Description=Save hardn status

  [Service]
  Type=oneshot
  ExecStart=/usr/local/bin/hardn status --save
  StandardOutput=null
  ```

  ```ini
  # /etc/systemd/system/hardn-status.timer
  [Unit]
  Description=Save hardn status every 15 minutes

  [Timer]
  OnCalendar=*:0/15

  [Install]
  WantedBy=timers.target
  ```

  ```sh
  sudo systemctl daemon-reload
  sudo systemctl enable --now hardn-status.timer
  ```

  A package installs hardn as `/usr/bin/hardn`: use that path in either.

- **Read it as a member of the group**, with no root:

  ```sh
  ssh web-01 cat /var/lib/hardn-status/status.json
  ```

  `read.time` in the JSON says when it was saved.
- **A save that fails** is said on stderr, exit 1, and nothing is printed. So is a `statusGroup` the host has no group of.
- It writes no log and no audit line. Deleting `/var/lib/hardn-status` removes it.

## Dry run

`sudo hardn -n` (or `dryRun: true` in hardn.yml) shows each operational plan and changes nothing. Operation flags exit 3 when there are changes. `--dry-run=false` overrides the file.

- **User Management, SSH, Firewall, Backup, Auto Updates and Run All open.** Each of their changes stops at its plan, adding and removing a Firewall profile too.
- **The flag wins.** `-n` turns dry run on, whatever the file says. `--dry-run=false` turns it off for one run, whatever the file says.
- **Operation flags show their plan** in a dry run, as with `-n`: `-r`, `-c`, `-d` and `-w` exit 3 when there are changes. To apply, add `--dry-run=false`.
- **`hardn confirm` and `hardn rollback` still run** under the file's `dryRun: true`: they keep or undo a change already made. `-n` refuses them.
- **Set it in hardn.yml, not in the menu.** The menu's saves write `dryRun` as the file had it, never the mode of the session.
- **The main menu says so.** Beside "Select an option" it shows "Mode Dry run (hardn.yml)", or "(-n)" when the flag set it.

> **Changed in v0.4.0.** `dryRun` used to be ignored: `hardn` ran live whatever the file said. It is now read. A `dryRun: true` an earlier `hardn` wrote now starts a dry run. The main menu's Dry-Run item (6) wrote one to `./hardn.yml`, as did any menu save made under `-n`. If changes are no longer applied, check the file `hardn` names at start for `dryRun: true`. Set it to `false`, or run with `--dry-run=false`. The Dry-Run item is now removed, and Run All no longer turns dry run on or off.

## Output

### Exit statuses

| Status | Meaning |
|---|---|
| `0` | Done: nothing to change, or every change applied (including one waiting for `hardn confirm`) |
| `1` | An error or a refusal (also: not root, a hardn.yml that doesn't load, `-c` with no user named or listed). Anything the failed change applied is rolled back; if that rollback can't finish, hardn says how to finish it. Changes the other flags in the same command applied stay, and the flags after a refused one still run: in `hardn -c -d`, a refused `-d` leaves the user `-c` created |
| `2` | A usage error (bad flags, or a bad `confirmTimeout` in hardn.yml), or changes that need `--yes` off a terminal |
| `3` | A plan has changes to make (dry run), you declined them, or `hardn -r` did the rest but refused a change, or left one to its next run: it ends by naming them |
| `130` | Interrupted: Ctrl-C, SIGTERM or a hangup. An apply that was running is rolled back first |

### JSON
`hardn system-details --output json`, `hardn check --output json` and `hardn status --output json` each print one JSON document on stdout. So does each operation flag with `--output json`, one flag per call: `sudo hardn -c --yes --output json`. Its exit status is the flag's. With `--output json` nothing is asked, even on a terminal: a change that could lock you out is refused (exit 1), and any other needs `--yes`. `-r` lists each row it skipped in `errors`. A refusal before the plan (not root, a hardn.yml that doesn't load, `-c` with no user named or listed, a change waiting for `hardn confirm` under `-r`) prints no document: stdout is empty and the reason is on stderr. [reference/output.md](reference/output.md) describes its fields and the stable error and finding codes.

### Plain output and color
Output off a terminal is plain: no color, no animation, ASCII symbols. `--color=always` colors it anyway, and wins over `--plain`, `NO_COLOR` and `TERM=dumb` too. hardn's messages go to stderr, so stdout holds only a command's output. The environment variables match the flags: `NO_COLOR` (any non-empty value turns color off), `HARDN_PLAIN=1`, `HARDN_ASCII=1`, `HARDN_THEME=dark|light|auto`. `--color` and `--theme` win over their variables; `--plain` and `--ascii` can only turn plain or ASCII on.

> [!TIP]
> `TERM=linux`, as under Proxmox VE's `pct console`, gets basic colors and ASCII symbols. Where your terminal can show more, add `[ "$TERM" = linux ] && alias hardn='TERM=xterm-256color LANG=C.UTF-8 hardn'` to `/root/.profile`.
