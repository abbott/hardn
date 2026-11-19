# Ansible: design

Status: **adopted 2026-11-18**; U1 to U4 built and on main, U5 run 2026-11-18 (§4.4). The maintainer adopted every recommended answer of §7, in these words: "Adopt all", after choosing D2's `hardn.linux`. So the first release is §4 with D1 (a), D2 (a), D3 (a), D4 (b) (no `config` role), D5 (a), D6 (a) and D7 (a), and §7 is kept as the record. Two drafts were compared: "thin" (the smallest release, lockout-risk changes stay manual) and "full" (Python modules, more roles, and an opt-in for lockout-risk changes under confirm-or-revert). §3 says what this page takes from each. Facts about hardn cite file:line; claims about Ansible that its docs did not confirm say [unverified].

## 1. What is there

- **The operation flags** are `-c -d -w -g -r`, with `-n`, `--yes`, `--confirm-timeout`, `-f` and `-u` (`cmd/hardn/main.go:141-153`; `docs/usage.md:123-139`). The SSH port and password login have no flag (`docs/usage.md:123-139`).
- **Off a terminal**, `-c`, `-g` and the plain plans of `-w`, `-d` and `-r` apply only with `--yes`; without it the plan is shown and hardn exits 2. A lockout-risk plan is refused, `PLAN_REFUSED`, exit 1, `--yes` or not (`docs/usage.md:154-164`; `cmd/hardn/dns.go:146-149`; `docs/reference/output.md:764`). Whether `--yes` should ever apply one is the maintainer's open question (`docs/reference/output.md:768`).
- **Each run builds a Document** (`schemaVersion` 1, `pkg/output/wire.go:11-16`): `result` (outcome, exitCode, id, risk, confirm, rollback, backup; `pkg/output/wire.go:105-134`), `changes[]` (id, control, target, risk, diff, stateBefore, stateAfter, status; `pkg/output/wire.go:248-274`) and `errors[]` with stable codes (`pkg/output/wire.go:295-305`). Outcomes and exit statuses: `pkg/output/wire.go:152-164`.
- **The flags never print it.** `runControls` hard-codes `FormatHuman` (`cmd/hardn/dns.go:103`), so the Document goes only to the root-only audit log (`cmd/hardn/output.go:58-70`). `output.Emit` already has the JSON branch (`pkg/output/json.go:97-107`), and the policy a JSON case that never asks (`pkg/output/policy.go:71-72`). `--output` beyond `system-details` and `check` is not approved (`pkg/output/doc.go:34-36`).
- **A dry run writes one audit line and nothing else** (`docs/usage.md:273`; `docs/reference/output.md:681`). Nothing is written before flags are parsed (`cmd/hardn/main.go:42-48`); the makefile comment saying otherwise (`makefile:295-296`) is stale.
- **A plan's id is new on every run** (`pkg/engine/plan.go:112`); the apply re-plans and refuses a different plan, `PLAN_CHANGED` (`pkg/engine/apply.go:208-214`).
- **One change is journalled at a time**; a new one is refused while one waits, `CHANGE_PENDING` (`pkg/host/revert/apply.go:24-27`; `pkg/output/codes.go:283`).
- **`hardn confirm`** takes no id (`cmd/hardn/revert.go:125`). It refuses the applying connection, any connection whose sshd was running when the apply finished, a loopback or same-host SSH connection, a multiplexed one, and a session it can't establish; a console session may confirm (`pkg/host/revert/session.go:455-492`, `:459-464`, `:472-474`, `:483-485`; `cmd/hardn/revert.go:115`). Ansible's default transport is OpenSSH with ControlPersist (Ansible docs, connection_details).
- **A hangup during an apply rolls it back** if SIGHUP, SIGINT or SIGTERM reaches hardn (`cmd/hardn/engine.go:30-32`); nothing else stops an apply when the connection closes.
- **ufw's limit rule** can refuse a tool that connects often, Ansible named (`docs/engine/gallery-bruteforce.md:79`).
- **Governance:** "no account" (`.github/GOVERNANCE.md:47`); "Not a fleet manager: it works on one host at a time" (`.github/GOVERNANCE.md:55`).
- **Release:** binaries are attested in `build.yml` for SLSA Build Level 3 (`.github/workflows/build.yml:3-22`, `:114-128`); `ASSETS` (`.github/workflows/release.yml:53-56`) feeds SHA256SUMS (`:207-221`); the verify loop wants 3 binaries (`:346-362`); a rebuild gives the same SHA256SUMS (`:22-28`). `.gitignore` is an allow-list (`docs/contributing.md:20`).

## 2. What is asked for

An Ansible enhancement released with hardn. Ansible does the fleet: inventory, config per group, scheduling, collecting results. hardn stays the per-host change engine, with its plans, refusals and confirm-or-revert.

## 3. The two drafts, per component

| Component | thin | full | First release |
|---|---|---|---|
| Machine output | `--output json` on the flags | the same, plus a Document for refusals before the engine | thin's; the extra Document is L3 |
| Collection form | roles over `ansible.builtin.command` | Python modules, `module_utils`, roles | thin's roles; a module is L1 |
| `--check`, `--diff` | `-n` task with `check_mode: false`; diff by `debug` | native check mode and diff | thin's; native with L1 |
| A lockout-risk refusal in a run | failed | ok, `refused=true` | failed; full's as an option later (D3) |
| hardn.yml per group | opt-in write | `config` role | none at first (D4); full's load check if added |
| Install and upgrade | later | `install` role, SHA256SUMS, attestation | later (L2), with full's pending-change guard |
| Lockout-risk changes | manual | new flag, `confirm --id`, double opt-in | manual; full's shape kept for L5 (D6) |
| Plan fingerprint | none | `--expect-plan` | later (L4) |
| Distribution | release asset | release asset, git install | both agree (D5) |
| Tests | fake hardn, `ansible-playbook`, local | `ansible-test` in CI | thin's; `ansible-test` with L1 |
| Alpine's Python | documented | `raw` bootstrap, opt-in | documented; bootstrap with L2 |

Why roles first: every Ansible module but `raw` needs Python on the target, `command` included (Ansible docs, intro_bsd), so modules add no target dependency. What they add is Python to maintain, `ansible-test`, and CodeQL for Python (`.github/workflows/codeql.yml:48-50`). Roles test with a fake hardn and no container. The cost is the native diff; the `debug` task shows the same unified diff.

Why lockout-risk stays manual: confirm-or-revert over Ansible needs a fresh, non-multiplexed connection, on the new port when it moved, inside the window (`pkg/host/revert/session.go:431-492`; `pkg/host/revert/revert.go:60-68`). Even met, a confirm proves only that Ansible's key and route still get in, not a person's. That is a separate design.

## 4. The first release

| Unit | Delivers | Test | Needs |
|---|---|---|---|
| U1 | `--output json` on the flags (§4.1) | goldens; `make check` | D1 |
| U2 | collection skeleton, `apply` role, `tests/fake-hardn`, `check-collection` | fake-hardn playbook; `make check` and CI | U1, D2, D3 |
| U3 | `check` role, `report` playbook (the `config` role only under D4 (a)) | fake-hardn playbook | U2, D4 |
| U4 | `build.yml` and `release.yml` jobs, `.gitignore`, install docs | `make check`; the release's round-trip and verify loop on the first tag | U3, D5, the `hardn` namespace held (D2) |
| U5 | the live run (§4.4) | the lab VMs | U4 |

### 4.1 hardn: `--output json` on the operation flags (U1)

Built as below, with two additions: `-v` is refused too, since it prints on stdout; and `-w`'s EL refusal carries the host's facts, so its `host` names the distribution.

- `hardn <one of -c -d -w -g -r> [-n] [--yes] --output json` prints one Document on stdout. Exit statuses are unchanged.
- A local flag on `rootCmd` (`Flags()`), not a persistent one like the root's others (`cmd/hardn/main.go:141-153`), so `check`'s and `system-details`' own `--output` stay theirs (`cmd/hardn/check.go:96`; `cmd/hardn/systemdetails.go:112`).
- Refused, exit 2: a format other than `json`; no operation flag (the main menu); `-p`; more than one operation flag, since several give several reports (`cmd/hardn/rootcheck.go:20-34`).
- Code:
  - a form check like `cmd/hardn/check.go:50-61`;
  - `cmd/hardn/dns.go:79`: `typed := live && onTerminal() && !outputJSON`. JSON never reaches `runTyped`, which draws on stdout, so a lockout-risk plan gets `PLAN_REFUSED` even under a pty;
  - `cmd/hardn/dns.go:152` and `:158`: `JSON: outputJSON` into `output.Interaction`;
  - `cmd/hardn/dns.go:103`: `FormatJSON`, after `outFrame.disarm()` as `cmd/hardn/check.go:127` does;
  - `cmd/hardn/firewall.go:82`, `refuseControls`, which refuses `-w` on EL before any plan (`cmd/hardn/firewall.go:52-53`): the same switch, through one helper both call, so `-w --output json` there gives a Document with `FIREWALL_EL_READ_ONLY` (`:64`), exit 1;
  - `-r`'s skipped rows, today only a "`<Row>` skipped:" line on stderr while the rest are planned (`cmd/hardn/runall.go:121-123`, `:129`; `pkg/engine/runall/runall.go:380-387`): `runAllFlag` hands them to `runControls`, which adds each to `errors[]` from its `Err` (`pkg/engine/runall/runall.go:337-338`). The stderr line stays. So a run whose hardening rows were refused never reads as nothing-to-do;
  - under `--output json` the config loads as `loadExisting` does (`pkg/config/config.go:359`), so the first-run question, which asks whenever stdin and stdout are terminals and writes to stdout, is never asked (`pkg/config/config.go:258`, `:415-416`, `:748`, `:763-778`).
- Goldens for each flag, plus `-w` on an EL platform and `-r` with a skipped row; they pin each code.
- No new field, so no schema bump (`pkg/output/wire.go:5-11`; `docs/reference/output.md:12`).
- Refusals before the engine runs (not root, OS refused, a hardn.yml that doesn't load, `-c` without `-u`, usage errors; `cmd/hardn/main.go:218-288`, `:56-61`, `:400-407`), and `-r`'s planner refusal (a change pending, the host unreadable; `cmd/hardn/runall.go:109-119`, `:124-127`), print no Document: stdout empty, the text on stderr, exit 1 or 2. The roles read an empty stdout as failed and show stderr. Chosen to keep U1 small; L3 can add a Document there without a bump.

### 4.2 The collection `hardn.linux` (U2, U3)

At `ansible_collections/hardn/linux/`, the path `ansible-test` and the loader need (Ansible docs, testing_running_locally). `galaxy.yml`'s version is hardn's; `meta/runtime.yml` sets `requires_ansible` to the oldest ansible-core line supported when U2 is built [unverified which]. The name is the product, then the OS, as Ansible's naming guide places a namespace and a collection (Ansible docs, developing_modules_in_groups); it doesn't depend on the repository's owner. Galaxy had no `hardn` namespace on 2026-11-18 (its API, `/api/v3/namespaces/?name=hardn`).

**Role `apply`.** One task per control, one flag per call.
- `hardn_controls`: any of `dns` (-g), `user` (-c), `firewall` (-w), `root_login` (-d), `run_all` (-r). `hardn_username` (-u, needed for `user`), `hardn_config_path` (-f), `hardn_bin` (default `/usr/local/bin/hardn`), `hardn_become` (default true, the roles' `become`).
- Normal run: `hardn <flag> --dry-run=false --yes --output json`. The flag, given, wins over hardn.yml's `dryRun: true`, which would make it a plan (`cmd/hardn/main.go:148`, `:271`, `:396`; `pkg/config/dryrun.go:36-45`). `--check`: `hardn -n <flag> --output json` with `check_mode: false`, and the apply task skipped under `ansible_check_mode` (Ansible docs, playbooks_checkmode). `--diff`: a `debug` task prints each `changes[].diff`.
- Sets `hardn_results[<control>]`: rc, outcome, id, risk, changes, errors.
- A lockout-risk refusal fails the task with "lockout risk: run it on a terminal". So does a `run_all` whose `errors[]` names skipped rows, the rows named. A switch to report refusals as ok, `refused: true`, is D3.
- Never `-tt`, `shell` or `expect` around hardn: a pty could pass `onTerminal` and type the hostname (`cmd/hardn/typed.go:58-63`). The README says so; U1's `!outputJSON` and its config change cover the role's own calls.

**Role `check`.** `hardn check --output json` (`cmd/hardn/check.go:117-153`; `docs/usage.md:175-217`). Drift is `changed` (a switch to fail on it is D3). `hardn_check_accept: true` runs `--accept` (skipped under `--check`); "no baseline" (exit 1) fails with a hint to it.

**Role `config`** (only under D4 (a)). With `hardn_config` set, templates `hardn_config_file` (default `/etc/hardn/hardn.yml`) from group vars, `backup: true`, then runs `hardn -n -g --output json`; a file that doesn't load ends there, exit 1 with no Document (`cmd/hardn/main.go:257-261`). It refuses keys that change safety behaviour:
- `confirmTimeout` above the default 180 s: it has a 60 s floor and no ceiling, and a large value stretches every later revert window on those hosts (`pkg/config/config.go:43-49`; `pkg/host/revert/revert.go:61`, `:210-228`);
- `sshPort`, `permitRootLogin`, `ufwAppProfiles`, `ufwTrustedInterfaces` (`pkg/config/config.go:63-64`, `:79`, `:83`): they feed `-r`'s SSH Port, SSH Login and Firewall rows (`pkg/engine/runall/runall.go:270-274`). The role writes back the host's current values; a `hardn_config` that sets one is refused. They stay a person's edit, and the README says a person who moves `sshPort` and confirms it updates `ansible_port`.

**Playbook `report`.** `hardn system-details --output json`, no root needed (`docs/usage.md:119`). Refuses a `schemaVersion` other than 1. Writes `<hardn_report_dir>/<inventory_hostname>.json` on the controller with the details and any `hardn_results` and `hardn_check` of the play.

**Scheduling** is the user's: cron, AWX or a timer on the controller. The README shows a cron line.

### 4.3 How a run maps to hardn

| Ansible | hardn | Exit and outcome → task |
|---|---|---|
| `apply`, `--check` | `-n <flag> --output json` | 0 nothing-to-do → ok; 3 changes-needed → changed; 1, 2 → failed with `errors[].code` |
| `apply` | `<flag> --dry-run=false --yes --output json` | 0 applied → changed; 0 nothing-to-do → ok; 0 awaiting-confirmation → failed, "run hardn confirm" (can't happen under today's gate); 3 or mode `plan` → failed, "hardn.yml's dryRun" (a guard) |
| `run_all`, rows skipped | same | 0 or 1 with `errors[]` naming them → failed, the rows named; never a plain ok |
| same, lockout-risk plan | same | 1, `PLAN_REFUSED`, `result.risk` `lockout` (`pkg/output/build.go:494-495`) → failed |
| `firewall` on EL | same | 1, `FIREWALL_EL_READ_ONLY` → failed |
| same, a change waits | same | 1, `CHANGE_PENDING` → failed, "a change waits for hardn confirm"; for `run_all`, empty stdout (the "refused before the engine" row) |
| same, the apply failed | same | 1 rolled-back or rollback-incomplete → failed, `result.rollback` shown |
| same, plan moved | same | 1, `PLAN_CHANGED` → failed; run again |
| same, SSH drops | [unverified] rolled back if a hangup reaches hardn (pty sessions); else the apply completes | unreachable; the next run shows the state |
| any, refused before the engine | empty stdout | 1 or 2 → failed, stderr shown |
| `check` | `check --output json` | 0 → ok; 3 → changed; 1, 2, 130 → failed |
| `report` | `system-details --output json` | 0 → facts; else failed |

### 4.4 Release (U4), tests (U2, U3) and the live run (U5)

- **Build and attest.** A `build.yml` job runs `ansible-galaxy collection build`, which names the tarball `hardn-linux-<v>.tar.gz`, renames it to the fixed `hardn-ansible.tar.gz`, so it isn't taken for a binary beside `hardn-linux-amd64` and `hardn-linux-arm64` (`.github/workflows/release.yml:53-56`), attests it with the same pinned `actions/attest` (`.github/workflows/build.yml:114-128`), so the signer stays `build.yml`, and uploads both as an artifact.
- **`release.yml`:** `ASSETS` is a static list (`:53-56`), hence the fixed name: it gains `hardn-ansible.tar.gz` and its `.sigstore.json`. The checksums job downloads every artifact with `merge-multiple` and fails unless the files are exactly `ASSETS` (`:200-219`), so the new artifact must join that download. The verify loop skips `*.sigstore.json` and counts the tarball, so its count goes from 3 to 4 (`:346-362`). `prepare` (`:63-114`) fails when `galaxy.yml`'s version is not the tag. If `ansible-galaxy` won't install a renamed tarball [unverified], `prepare` derives `ASSETS` in its outputs instead.
- **Reproducible:** build twice and compare. If the bytes differ [unverified either way], set the tar's order and mtimes from the commit, as the SBOM's fields are (`.github/workflows/release.yml:165-184`).
- **Install:** the release tarball, or `ansible-galaxy collection install git+https://github.com/abbott/hardn.git#/ansible_collections/hardn/linux/,v<x.y.z>` (Ansible docs, installing from a git repository). A plain https URL to the tarball is [unverified]. `docs/install.md` and `docs/verify.md` gain both, with the attestation command.
- **`.gitignore`** gains allow lines for the collection's YAML, README and `tests/fake-hardn`; without them `git add` skips them silently.
- **Tests, no container:** `tests/fake-hardn` prints Documents recorded from U1's goldens and exits per scenario, `-r` with a skipped row among them; a `connection: local` playbook asserts every row of §4.3. It sets `hardn_become: false` and `hardn_config_file` to a temporary directory, so nothing asks for sudo or writes `/etc/hardn`. It never runs the real hardn.
- **`check-collection`** joins `CHECK_STEPS` (`makefile:342`) and calls `ansible-playbook` from PATH, as every check tool is (`makefile:313-318`): `check_need` and `check-tools` gain it, pinned as `CHECK_ANSIBLE_CORE_VERSION` beside the others (`makefile:322-326`, `:350-352`). `ci.yml` gets the same pin, its version-compare entry and an install step: uv pinned by SHA-256, then `uv tool install ansible-core==<pin>` (`.github/workflows/ci.yml:38-51`). The makefile never calls mise or uv; a developer puts `ansible-playbook` on PATH themselves, for example with `mise exec -- uv tool install ansible-core==<pin>`.
- **Live (U5), run 2026-11-18** on the lab VMs at `365760a5` (`_support/hardn-audit-2026-10-16/vm-runs/u5/`, PLAN.md and README.md there; every host put back and compared as found). All x86_64: there is no arm64 lab host, so arm64 rests on the release's build and attestation (the run plan's ask 3, answered: amd64 only). As planned and found:
  - `ubuntu26-vm` (Ubuntu 26.04, Python 3.14, resolved): dns under `--check` changed, live applied, again nothing to do, names still resolving; `root_login` `--check` changes-needed with risk lockout, live `PLAN_REFUSED`.
  - `deb13-vm` (Debian 13, 3.13): dns `DNS_MANAGED` (a regular resolv.conf beside a running resolved); `root_login` as Ubuntu's. Neither standing VM has its firewall off, so `-w`'s lockout refusal was proven through `-d`, the same gate.
  - `alpine323-vm` (Alpine 3.23, 3.12, doas through `community.general.doas` 14.0.1): dns `--check` changed.
  - `rocky10-test-110` (Rocky 10, 3.12): dns `DNS_EL_READ_ONLY`; `-w` `FIREWALL_EL_READ_ONLY`. `rocky9-test-113` (Rocky 9, 3.9): `root_login` `--check` as Ubuntu's.
  - On all five: `check` no baseline `BASELINE_MISSING`, `--accept` saved, again no difference; with no firewall running (both Rocky hosts) a listener on 2020 was `firewall.ports added: 2020/tcp`, with ufw active (Debian, Ubuntu) no difference; `report` one 0600 file per host.
  - Learned: Alpine's `doas` needs `community.general` (now in the README); hardn rotates its own log mid-run where it is large (`cmd/hardn/console.go:79`), so a compare must allow `hardn.log` moved whole to `hardn.log.1`.

## 5. Later units

- **L1. A `hardn_apply` module:** native check mode, and diff as before/after from `stateBefore`/`stateAfter` (Ansible docs, common_return_values); `ansible-test sanity` and `units` in CI; CodeQL for Python.
- **L2. An `install` role:** checks SHA256SUMS as `install.sh` does (`docs/install.md:5-24`), `gh attestation verify` on the controller (`docs/verify.md:30-48`); refuses to replace hardn while a change waits, since the boot unit leaves a change to a person when the binary's SHA-256 differs (`docs/safety/revert-boot.md:16-31`); opt-in `raw` python3 on Alpine.
- **L3. A Document for refusals before the engine**, with codes added to the registry (`pkg/output/codes.go`; `pkg/output/testdata/codes.golden`).
- **L4. A plan fingerprint** in `result` and `--expect-plan`, refusing with `PLAN_CHANGED`, so "apply what check showed" holds across two runs.
- **L5. Lockout-risk changes from Ansible**, its own design page, only if D6 allows. Full's shape: a new flag rather than a wider `--yes`; the countdown said after the report (today only `runTyped` draws it, `cmd/hardn/dns.go:128-134`); `hardn confirm --id` so Ansible can't confirm a person's change; `hardn confirm --output json` (`docs/engine/confirm-cleanup.md:123`); `serial: 1`; `meta: reset_connection` and `ControlMaster=no` on the confirm task [unverified that it gives a new sshd-session]; `ansible_port` switched to `confirm.via`; a cap on both `--confirm-timeout` and the `confirmTimeout` key, which have none (`pkg/host/revert/revert.go:210-228`); and what a play started from a console login may do, since `hardn confirm` accepts a console session (§1).

## 6. Risks

- **`--check` writes one audit line per plan** (`docs/usage.md:273`). The README says so.
- **Check and apply are two plans** (`pkg/engine/plan.go:112`). The role promises no more than `PLAN_CHANGED` guards.
- **ufw's limit** may refuse a busy play (`docs/engine/gallery-bruteforce.md:79`). The README says keep ControlPersist on and forks low [unverified that it is enough].
- **A pending change fails every apply** on that host until a person resolves it (`pkg/host/revert/apply.go:24-27`).
- **The tarball may not be reproducible** (§4.4), which would break `.github/workflows/release.yml:22-28`'s promise.
- **A new `schemaVersion`** must make the roles refuse, not guess.
- **Fleet-manager creep:** every call is one host and one flag; the fleet stays Ansible's.

## 7. Decisions for the maintainer

In dependency order. All adopted 2026-11-18, each at its recommended option (D2 chosen first).

1. **`--output json` on the operation flags.** About: the flags' Document reaches only the audit log, and `pkg/output/doc.go:34-36` says `--output` elsewhere is not approved. Ansible needs it to tell applied from nothing-to-do (both exit 0) and to read diffs and codes. (a) *Recommended:* approve §4.1, one flag per call, no Document for refusals before the engine (L3 later): the roles get outcome, diff and codes at no schema cost. (b) Refuse: the roles run `-n` first and apply on exit 3, with no diff, no codes, and failures as text. It still ships, weaker. Gates U1 to U3.
2. **The namespace.** *Chosen by the maintainer, 2026-11-18: (a).* About: the collection's name is in its path, every playbook and the tarball's name, and is hard to change once released. (a) `hardn.linux`: the product and the OS, independent of the repository's owner. The `hardn` namespace is to be held on Galaxy by a request on the Ansible forum (Ansible docs, collection_requirements), the maintainer's own, before the first release, even under D5 (a): otherwise someone else can publish a `hardn.linux` that `ansible-galaxy collection install hardn.linux` fetches by name. (b) `abbott.hardn`, after the repository's owner: Galaxy already has an `abbott` namespace, owned by a user named abbott, with no collections [unverified that it is the maintainer's]. Gates U2; the namespace request gates U4.
3. **Switches that turn a failure into ok.** About: full's `hardn_refused_fails: false` (a lockout-risk refusal, or `-r`'s skipped rows, reported as ok with `refused: true` and the rows named, so a fleet run goes on) and `hardn_check_drift_fails` (drift failed rather than changed). With a switch off, or failures not checked, a fleet report can read as hardened where hardn refused. (a) *Recommended:* not in the first release; failures are failures, and Ansible's own `ignore_errors` is there for whoever wants to go on [unverified]. (b) Ship both now, `refused: true` never a plain ok. Gates U2 and U3's variables.
4. **Who writes /etc/hardn/hardn.yml on a host given to Ansible.** About: config per group means hardn.yml's keys (nameservers, sshKeys, the rest of `docs/usage.md:278`), and a person may edit the same file by hand. The file is root-owned and every hand run reads it, and some keys change safety behaviour: `confirmTimeout` sets the revert window, and `sshPort`, `permitRootLogin`, `ufwAppProfiles` and `ufwTrustedInterfaces` feed `-r`'s lockout-risk rows (§4.2). Its `dryRun` turns applies into plans (`pkg/config/dryrun.go:36-45`). (a) The `config` role writes it only when `hardn_config` is set, with a backup, a load check and §4.2's refusal of those keys; hand runs then see the same settings. (b) *Recommended for the first release:* never: settings stay hand-set; Ansible only runs and reports. The release proves apply, check, report and the release path without it, and (a) can follow as its own unit. Gates the `config` role in U3.
5. **Distribution.** About: where the tarball comes from, and how it is trusted. (a) *Recommended:* a release asset beside the binaries, attested in `build.yml`, plus the git install: keeps the token-free release and "no account" (`.github/GOVERNANCE.md:47`). (b) Galaxy too: needs an account and an API token secret, and Galaxy does not sign collections (Ansible docs, collections_verifying). (c) A separate repository: loses the shared tag and attestation. Gates U4.
6. **Lockout-risk changes from Ansible.** About: the open question at `docs/reference/output.md:768`, which the most fleet-worthy changes (`-w`, `-d`, `-r`) hit. (a) *Recommended:* not in this release; if wanted, L5 gets its own design page with a new flag, so "`--yes` never applies a lockout-risk plan off a terminal" (`docs/reference/output.md:764`) stays true. (b) Let `--yes` do it, as the question suggests. (c) Never: the collection applies plain plans only, for good. Gates L5 only; the first release is the same under (a) and (c).
7. **Governance wording.** About: `.github/GOVERNANCE.md:55` says hardn is not a fleet manager, and a shipped collection invites the question. (a) *Recommended:* one clause: "The Ansible collection runs hardn one host and one flag at a time; inventory and scheduling are Ansible's." (b) Leave it. Gates nothing; docs in U2.

## 8. Not in this unit

The SSH port and password login (no flag, `docs/usage.md:123-139`); fleet logic in the Go binary; Galaxy; a Python module; an install role; anything that types the hostname.

## 9. Not verified

No one ran any of this; it was written from the code and the Ansible docs.

- [unverified] Whether the `command` module gives hardn a pipe or a pty on stdin and stdout. U1 keeps JSON runs from the hostname prompt and the first-run question either way; untested.
- [unverified] Whether a hangup reaches hardn when the connection drops: OpenSSH sends one to a pty session's processes; with pipelining or no pty, the apply runs to completion and the next run shows it.
- [unverified] `ansible-playbook` and `ansible-galaxy` from `uv tool install ansible-core` on CI's runner.
- [unverified] `ansible-galaxy collection install` of a tarball renamed to `hardn-ansible.tar.gz`.
- [unverified] The right `requires_ansible` floor.
- [unverified] Byte-reproducibility of `ansible-galaxy collection build`.
- [unverified] `ansible-galaxy collection install` from a plain https URL.
- [unverified] Whether ControlPersist keeps a play under ufw's limit.
- [unverified] For L5: `meta: reset_connection` or `ControlMaster=no` giving a new sshd-session that passes `CONFIRM_OLD_CONNECTION`; a mid-play `ansible_port` change opening a new connection; `become` keeping `SSH_CONNECTION` in an ancestor's environment.
- [unverified] That Galaxy keeps a requested namespace that holds no collection, and whose the existing `abbott` namespace is.
- Not run: `result.risk` on a refused lockout-risk plan, and the codes of `-r`'s skipped rows (U1's goldens pin them); the fake-hardn playbook; any VM run.
- Confirmed in the Ansible docs only: `check_mode: false` and `ansible_check_mode`; OpenSSH with ControlPersist as the default; `meta: reset_connection` exists; the git-subdirectory install; Python needed except for `raw`; Galaxy does not sign.
