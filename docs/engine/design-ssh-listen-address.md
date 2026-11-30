# sshd's listen address from hardn.yml: design

Status: **adopted 2026-11-30, built the same day** (the maintainer: "Adopt all, build": every (a) of §4, and its "Mine" list). Read from `main` at `1e500c91`. What was built and the choices made while building: §9. What is not verified: §8. Run on Alpine 3.24 (OpenRC) and on Ubuntu 26.04 (`ssh.socket`) on 2026-11-30.

## 1. What is there

- **`sshListenAddress` is a key hardn stopped reading.** It has no field in `config.Config`; `pkg/config/retired.go:46` lists it as retired with the default `0.0.0.0`. Any other value warns at start, "hardn.yml's sshListenAddress isn't used" (`cmd/hardn/output.go:276`).
- **Nothing in hardn sets sshd's `ListenAddress`.** The SSH screen changes the port, root login, password login and the allowed users. Run All applies root login and the allowed users, and compares the port.
- **v0.3.x wrote `sshListenAddress: 0.0.0.0` into every hardn.yml** it created or saved, and `ListenAddress 0.0.0.0:<port>` into sshd's files. hardn.yml files made by v0.4.0 or later don't hold the key. An old file keeps its line through every later save.
- **`0.0.0.0` means IPv4 only to sshd.** With no `ListenAddress` line sshd listens on `0.0.0.0` and `::`.
- **hardn refuses any SSH change that drops a listener** (`docs/safety/reload.md` §2.5, `pkg/host/reload/reload.go:297-316`, `RELOAD_DROPS_LISTENER`). A port change keeps the old port until a new connection confirms the new one. Narrowing the listen address drops a listener by its nature, so it is refused today whoever asks.
- **`ListenAddress` adds up across sshd's files.** hardn can replace the lines in its own file (`/etc/ssh/sshd_config.d/00-hardn.conf`), but a line in another file stays in force.

| what | where | for this unit |
|---|---|---|
| The retired key and its "isn't used" warning | `pkg/config/retired.go:29-46`, `cmd/hardn/output.go:276-290` | a field again; the warning gone |
| The model for a key brought back | `pkg/config/allowedusers.go`, commit `f1fb5fcf` | followed |
| The refusal of a dropped listener | `pkg/host/reload/reload.go:297-316` | decision 1 |
| The session's own address | `pkg/host/revert/session.go:47` (`ParseConn`, `Server`) | the new refusal reads it |
| One SSH write in Run All (root login with allowed users) | `pkg/engine/controls/sshchange/create.go:214-275` | the listen address joins it |
| The check after the reload has no `listenaddress` case | `pkg/engine/steps/ssh.go:616-654` | added |
| The confirm step accepts a connection by address already | `pkg/host/revert/session.go:486-489` | reused |
| Proxmox VE: a narrowed address makes root's key login "can't tell" | `pkg/host/pve/ssh.go:596-622` | decision 4 |
| Hosts on `ssh.socket` (Ubuntu): the socket is restarted, a path written and not run | `docs/safety/reload.md` §2.4, §4 | decision 5 |
| The SSH screen's items, fixed keys 1 to 7 | `pkg/ui/screen/ssh.go:121-129` | item 8 |
| Edit a setting's keys | `pkg/ui/screen/configedit.go:66-69` | one more |

## 2. What is asked for

hardn.yml can say which addresses sshd listens on, by sshd's own keyword, and hardn applies it (the maintainer, 2026-11-30: "let's add support for `sshListenAddress`").

## 3. Mocks

hardn.yml, one address or a list:

```yaml
sshListenAddress: "192.0.2.10"

sshListenAddress:
  - "192.0.2.10"
  - "2001:db8::10"
```

Run All's row, a new row "Listen Address" after SSH Port, shown only where the file has the key:

```
Listen Address   Listen on 192.0.2.10 alone
Listen Address   Already as asked
Listen Address   Left as it is: 192.0.2.10
```

The SSH screen: a section row "Listen Address" with the addresses now ("All" for `0.0.0.0` and `::`), and item 8:

```
8) Listen address        Now all
```

Refusals, each said in the plan before anything changes:

```
You are logged in through 198.51.100.7, which is not in the list.
192.0.2.10 is not an address of this host.
/etc/ssh/sshd_config:14 sets ListenAddress too: remove that line first.
```

## 4. Decisions for the maintainer

Decision 1 gates the rest: without it hardn can compare the address and never set it.

1. **May hardn drop a listener, under the revert timer? GATES 2 to 5.** Today a change that drops a listener is refused outright. A port change gets round that by keeping the old port until the new one is confirmed. That can't be done for an address: Linux does not let sshd bind `192.0.2.10:22` while it still listens on `0.0.0.0:22` (from memory, §8).
   - *(a) Recommended:* allow it for `ListenAddress` alone, with these guards. The sessions already open stay open through sshd's reload. If no new SSH connection confirms within the window (180 s), hardn puts the old file back and reloads, as for every lockout-risk change.
     - refused where the session's own address is not in the list (a remote session);
     - refused where an address in the list is not on the host now;
     - refused where another file sets `ListenAddress`, naming the file and line;
     - confirmed only by a new SSH connection, which can only arrive through an address in the list.
   - *(b)* keep the rule. hardn then never sets the address: Run All compares it and says "sshd's: all", as it does for `sshPort`.
2. **What the value may be.**
   - *(a) Recommended:* one address or a list of them, IPv4 or IPv6, written as sshd writes them. No port (the port is `sshPort`'s), no host name, no routing domain: each is refused at start with the line number.
   - *(b)* one address only, as the old key was.
3. **`0.0.0.0` in an old file.** v0.3.x wrote it into every hardn.yml, so nobody chose it.
   - *(a) Recommended:* read it as sshd does, IPv4 only. On such a host the next Run All plans "Listen on 0.0.0.0 alone", which stops SSH over IPv6 once confirmed. The release notes say so, and say to delete the line to leave sshd alone. This is what `permitRootLogin: false` did in v0.11.
   - *(b)* read `0.0.0.0` alone as nothing asked. Then hardn.yml can't ask for IPv4 only.
   - Either way: no line in the file, nothing asked (as `permitRootLogin`).
4. **Proxmox VE.** The nodes reach each other as root over SSH, and hardn does not read which addresses they use.
   - *(a) Recommended:* the address is never changed there. The row says "Left as it is" and the SSH screen's item is refused, as the port change is.
   - *(b)* changed there too, with a notice that the cluster may lose a node.
5. **Hosts on `ssh.socket` (Ubuntu 24.04, 26.04).** There systemd holds the listeners, and the change restarts `ssh.socket`. That path is written and was never run for an address.
   - *(a) Recommended:* built, and run on a throwaway Ubuntu host before the commit. I would ask for the host then.
   - *(b)* refused on such hosts in this unit.

Mine, said here so they can be overruled:

- **Run All only narrows.** It writes the list where sshd listens on an address outside it. Where sshd listens on fewer addresses than the list, the row says "Left as it is". The SSH screen's item can also widen (back to all), which drops no listener.
- **Run All applies it in the same write as root login and the allowed users**, one change, one confirmation.
- **Edit a setting** gets `sshListenAddress`: add an address, remove an address.
- **The plan says one thing it can't check:** "If this address comes up late at boot, sshd may not start."
- **No start line.** The key is in few files, and Run All's row says what it will do.

## 5. What changes on hosts in use

- **A file from v0.3.x with `sshListenAddress: 0.0.0.0`** (decision 3 (a)): the next Run All plans IPv4 only. From a session that came in over IPv6 it is refused. Nothing changes until Run All is applied and confirmed.
- **A file with another address** stops warning "isn't used" and gets the row.
- **A file with a value hardn can't read** (a host name, an address with a port): hardn stops at start and says the line, where it loaded before with a warning.
- **A file without the key:** nothing changes.

## 6. Not in this unit

- A flag for the address.
- `AddressFamily`.
- The Ansible role.
- Removing `ListenAddress` lines from files that are not hardn's.

## 7. Checks when built

- The refusals of decision 1 (a), each with its own code, tested per init system.
- The address read back from `sshd -T` after the reload, compared as a set.
- A migrated `ListenAddress 0.0.0.0:2020` in hardn's own file: the port it carries is kept, or the change is refused.
- An IPv6 address where another file sets `AddressFamily inet`: refused.
- The rollback: the old file back, sshd listening on the old addresses.
- `make check`; a host run on Alpine (OpenRC), and on Ubuntu if decision 5 (a).

## 8. Not verified

- That Linux refuses `192.0.2.10:22` while `0.0.0.0:22` listens. From memory; the host run will show it.
- What sshd does at boot when its only address is not up yet. From memory, it exits and Debian's unit does not restart it.
- What `sshd -T` prints on a host with IPv6 off.
- Whether a narrowed address breaks a Proxmox VE cluster; hardn does not read the nodes' addresses.
- Run on Ubuntu 26.04 with `ssh.socket` (through sudo) on 2026-11-30, decision 5: the old `0.0.0.0` planned as IPv4 alone; refused from a tmux session; a narrowing rolled back after 3 minutes unconfirmed, and one kept by `hardn confirm` from a new connection; back to all from the SSH screen. All as designed. `systemctl daemon-reload` and `systemctl restart ssh.socket` moved the socket to the one address and back, through the generator's `addresses.conf`.
- Run on Alpine 3.24 (OpenRC, busybox `ip`, IPv4 and IPv6 on) on 2026-11-30: the old `0.0.0.0` planned as IPv4 alone; the refusals (not on the host, not the session's address, a port, a host name, a line in another file); a narrowing rolled back after 3 minutes unconfirmed, and one kept by `hardn confirm` from a new connection; a longer list left as it is; back to all from the SSH screen; Edit a setting's add and remove. All as designed. `rc-service sshd reload` moved the listeners both ways.

## 9. Built

On `next/ssh-listen-address`, 2026-11-30. Tested in process on `hostfake`; no hardn binary ran and nothing ran on a host.

| what | where |
|---|---|
| The key, a field again: one address or a list | `pkg/config/listenaddress.go`, `retired.go` |
| The exception: a listener dropped for `ListenAddress` alone | `pkg/host/reload/reload.go` (`Change.DropAddresses`, `Plan.Drops`), `addrs.go`; [reload.md](../safety/reload.md) §2.5 |
| The write, the guards again, the check after the reload | `pkg/engine/steps/ssh.go` (`SSH.Listen`, `mismatch`) |
| The control, its refusals, the one write | `pkg/engine/controls/sshchange/listen.go` (`Listen`, `OneWrite`) |
| Run All's row | `pkg/engine/runall/runall.go` (`listen`, `oneSSHWrite`) |
| The SSH screen's row and item 8 | `pkg/screens/ssh/listen.go`, `rows.go`; `pkg/ui/screen/ssh.go` |
| The Configuration screen's row, Edit a setting's item 12 | `pkg/screens/config/config.go`, `edit.go`; `pkg/ui/screen/config.go`, `configedit.go` |
| The gallery's hosts and plays | `internal/tools/uigallery/runall.go`, `ssh.go`, `config.go` |
| The codes | [output.md](../reference/output.md) |

Choices made while building, each to be overruled:

1. **A list holding `0.0.0.0` (or `::`) beside an address of that family is refused**, at load and at each field: sshd binds each line in turn, and the second bind would fail (from memory, §8).
2. **An IPv6 link-local address is refused at load.** sshd can't bind one without a zone, and a zone is refused.
3. **An IPv4 session with `::` alone asked is refused**, on `ssh.socket` hosts too.
4. **A migrated `ListenAddress 0.0.0.0:22` is replaced** where the ports sshd listens on are its `Port` lines'. Where they differ the change is refused (`SSH_LISTEN_OWN_PORT`).
5. **"Left as it is" names sshd's addresses joined with ", "**, and "all addresses" for `0.0.0.0` and `::`. On Proxmox VE the row is "Left as it is" whatever sshd listens on, unless it is the list already.
6. **The Listen Address row is before Allowed Users**, both after SSH Port.
7. **Root login and the allowed users alone stay `sshchange.LoginUsers`.** `OneWrite` is used where the address is in the write. Its title, where the parts' words pass 41 cells, is "Set root login, listen address", and its check "Check the values with sshd -T".
8. **The SSH screen's item saves `sshListenAddress`**, as Allowed users saves its key, so Run All doesn't narrow again what the item widened. Without a hardn.yml the item is refused at its field, as Allowed users is. Where sshd listens on the addresses typed already and hardn.yml's line names others (a v0.3.x file's `0.0.0.0` on a host listening on all), the item saves the line alone: no hostname typed, sshd's files left. With no line, or the same addresses, the field says "sshd listens on ... already."
9. **The field takes `all`** for `0.0.0.0` and `::`. Back to all writes those two lines, and saves `[0.0.0.0, '::']`.
10. **A widening from the SSH screen is typed and confirmed too.** It drops no listener, and is still a lockout-risk change.
11. **The field's default is hardn.yml's list, v0.3.x's `0.0.0.0` too.** Enter then plans IPv4 only, shown in the review before the hostname is typed.
12. **A change waiting for `hardn confirm` is refused at the field**, as the port's is, not before it.
13. **The Listen Address row is not drawn where sshd is not read**; item 8 then says "Can't read".
14. **Edit a setting's `sshListenAddress` is item 12, last**, so that items 1 to 11 keep their numbers. On the Configuration screen the row is after `sshPort`.
15. **The examples name the key in a comment alone** (`hardn.yml.example`, `pkg/config/embed.go`).
16. **The confirm hint still names the port alone**: "open a new SSH session on port 22". The confirm itself is held to the addresses.
17. **ufw rules by destination address are not weighed** against the new addresses. Confirm-or-revert covers it.
18. **Run All never adds an address, also beside one it would drop** (review, 2026-11-30). This is narrower than §4's "It writes the list where sshd listens on an address outside it": where the list has an address sshd does not listen on, the row is "Left as it is", whatever else sshd listens on. sshd on `192.0.2.10` and `2001:db8::10` with a v0.3.x file's `0.0.0.0` would otherwise open every IPv4 address of the host. The SSH screen's item writes such a list.
19. **Inside tmux or screen the address is not read** (review, 2026-11-30): with no sshd among the session's ancestors, `SSH_CONNECTION` is the pane's first connection, which may have closed, so the change is refused (`SSH_LISTEN_SESSION_UNREAD`), as `hardn confirm` refuses that session.
20. **Edit a setting says what Run All does with the save** (review, 2026-11-30): an address added, "Run All adds no address. Add it under SSH, Listen address."; one removed with another left, "Run All applies it."; the last removed, nothing.

Not done:

- **The host runs.** §7's Alpine run and the Ubuntu (`ssh.socket`) run of decision 5 (a) were done on 2026-11-30, before the commit: §8.
- **`ip -o addr show`'s layout** (iproute2, busybox) is from memory, in the code and in every fake.
- **`make check`** was not run by the build; `go build`, `go vet` and `go test ./...` were.
