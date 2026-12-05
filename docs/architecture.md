# Architecture

hardn is one Go program, built without cgo. It runs on the host it hardens and needs no service of its own. What a change looks like to you is in the [README](../README.md#how-it-works); this page says how the code is laid out.

## Packages

| Package | What it does |
|---|---|
| `cmd/hardn` | the flags and commands (`confirm`, `rollback`, `check`, `config`, `system-details`); starts the menu |
| `pkg/config` | reads and writes hardn.yml |
| `pkg/screens` | one package for each screen of the menu: reads the host, asks, and runs its changes on the engine |
| `pkg/ui` | the components, layouts, prompts and terminal handling every screen is drawn with |
| `pkg/engine` | plans and applies changes |
| `pkg/engine/controls` | one control for each area: SSH, users, firewall, kernel settings, updates, time, log forwarding, DNS, backups |
| `pkg/host` | the one way to the machine: every command and file goes through it |
| `pkg/host/*` | a reader and writer for each tool (`sshd`, `ufw`, `firewalld`, `sudoers`, `sysctl` and others), detection of the distribution, backups, the revert timer |
| `pkg/output` | the JSON document and its codes, the Markdown report, the audit log |
| `pkg/version` | hardn's version and the release check |
| `pkg/diff` | the diffs a plan shows |
| `ansible_collections/hardn/linux` | the Ansible collection, which runs hardn on each host |

`internal/` holds test harnesses and developer tools. None of it is linked into hardn.

**Calls go one way:** `cmd/hardn` → `pkg/screens` → `pkg/engine` → `pkg/host`. `pkg/ui` knows nothing of the engine or the host. The linter enforces the edges (`.golangci.yml`):

- **The host:** the engine, detection and the output reach it only through `pkg/host`.
- **The terminal:** only `pkg/ui` uses the terminal libraries.

## A change

1. **Plan.** Each control reads its setting (`Check`) and plans what would bring it to what hardn.yml asks (`Plan`). The engine puts every control's changes in one order. Whatever it would refuse, it refuses here, so a dry run, which is the plan alone, shows every refusal.
2. **Review.** The screen or the flag shows the plan with its diffs, and asks.
3. **Apply.** The engine takes the run lock, makes the plan again and compares it with the one you saw. Each file is backed up, and each step is written to the journal before it runs. On a failed step, Ctrl-C or a hangup, every step started is rolled back in reverse.
4. **Confirm or revert.** For a change that could lock you out, the revert timer is started before the first step. `hardn confirm` from a new connection keeps the change; otherwise the timer rolls it back.

## The safety parts

| Part | What it is | Where |
|---|---|---|
| Run lock | one apply on a host at a time | `/run/hardn/engine.lock` |
| Journal | the change under way, step by step, written ahead | `/var/lib/hardn/pending.json` |
| Backups | a copy of each file, with its mode, owner and SHA-256 | `/var/backups/hardn/<run>/` |
| Revert timer | rolls a change back unless it is confirmed | a systemd timer, or a process under OpenRC |
| Boot unit | restarts the timer after a reboot, before sshd starts | `hardn-boot` |
| Audit log | each plan, change, confirm and rollback | `/var/log/hardn/audit.jsonl` |

hardn runs each command as a list of arguments, never through a shell, with a fixed search path and environment. What it refuses: [safeguards.md](safeguards.md). Every file: [files.md](files.md).

## What hardn needs

- **A supported distribution**: the README's [table](../README.md#supported-distributions).
- **systemd or OpenRC**, for a change that could lock you out. Without either, such a change is refused.
- **The distribution's own tools**: sshd, `ufw` or firewalld, the package manager, `sudo` or `doas`. A missing one, such as `ufw`, is installed only as part of a change you approve.
- **Nothing else.** No database, no agent, no network service.

## Dependencies

All are open source Go modules, listed in `go.mod` with their hashes in `go.sum`: [acknowledgments.md](acknowledgments.md). Each release has an SBOM, `hardn-sbom.spdx.json`.

## GitHub

hardn uses GitHub to publish, and never to run. Each use, and how to do without it:

| Use | Without GitHub |
|---|---|
| The source | a clone holds the whole history, and any git host can serve it |
| Releases and the install script | build from source: [install.md](install.md#build-from-source). A rebuild of a tag is byte-identical to the release's binary |
| Release provenance | compare your rebuild with the release, or check a downloaded bundle on a host with no network: [verify.md](verify.md) |
| The checks CI runs | `make check` runs them on your machine: [contributing.md](contributing.md#make-check) |
| The release check | optional, and off unless you turn it on: [privacy.md](privacy.md) |
| Issues and discussions | security reports can come by mail ([SECURITY.md](../.github/SECURITY.md)); other reports have no second channel |
