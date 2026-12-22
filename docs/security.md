# Security

hardn runs as root and changes how a host is reached. This page says what you can rely on, the threats it is built against, where trust changes hands, and why the design holds. To report a vulnerability: [SECURITY.md](../.github/SECURITY.md).

## What you can rely on

- **Nothing changes unseen.** Each change is shown with its diffs before it is made, and made only on your yes, or on `--yes` off a terminal.
- **No lockout it can foresee.** An SSH or firewall change hardn can't show to be safe is refused. One that could still lock you out rolls back unless `hardn confirm` comes from a new SSH connection in time, across a reboot too: [safeguards.md](safeguards.md).
- **A way back.** The files a change touches are backed up first, and a rollback restores them.
- **No network traffic of its own,** unless you turn on the release check or the CVE check: [privacy.md](privacy.md).
- **A release you can check.** Each has SLSA Build Level 3 provenance and a Sigstore signature, and a rebuild of its tag is byte-identical: [verify.md](verify.md).

## What it doesn't protect against

- **A host already compromised,** or root acting against it. hardn trusts root and the programs root installed.
- **What hardn doesn't manage:** packages' vulnerabilities in general, application settings, and anything [GOVERNANCE.md](../.github/GOVERNANCE.md#what-hardn-is-not) says hardn is not.
- **A change you confirm.** Once kept, a change stays until you undo it.

## Threats, and what counters each

| Threat | Countered by |
|---|---|
| A change cuts off admin access | refusals before the change; the revert timer; the boot unit, which rolls back at boot when the time ran out |
| A change stops partway: a crash, a kill, power loss | files written whole (a temporary file renamed over the old); each step written to a journal before it runs, so that `hardn rollback <id>` can finish a rollback that stopped partway |
| A user other than root changes what root runs or reads | a lockout-risk change is refused when such a user can change the hardn binary; the change records in `/var/lib/hardn` are refused when such a user can change them or one is a link |
| Hostile input: hardn.yml, the host's files, a program's output | hardn.yml's keys are type- and allowlist-checked ([configuration.md](configuration.md)); the change records are decoded strictly, an unknown field refused |
| A value that becomes a command | commands run from an argument list, with no shell built from input, a fixed `PATH` and `LC_ALL=C`; a relative command path is refused |
| A tampered release | provenance and a signature for every file; the install script checks the SHA-256, and the attestation where gh is installed and signed in ([install.md](install.md)) |
| A compromised build | builds on GitHub-hosted runners from the tag; actions pinned by commit; workflows audited by zizmor; `main` and release tags protected |
| A network attacker on the release check or the CVE check | TLS 1.2 or later with Go's certificate checks, never turned off; nothing about the host is sent but its release, for the CVE check |

## Trust boundaries

- **Root and the other users of the host.** hardn runs as root. Its state (`/var/lib/hardn`, `/run/hardn`) and its audit log are root's alone: [files.md](files.md).
- **You and the host.** A lockout-risk change is kept only from a new SSH connection, which shows you can still get in.
- **hardn and the programs it runs:** `sshd`, `ufw`, firewalld, `systemctl`, the package managers. Their output is input, and read as such.
- **The host and GitHub:** the release check, and the install script's download.
- **The host and its distribution's vendor:** the CVE check's vulnerability data.
- **The source and the release:** what is released is built by hardn's workflow from its tag, and [verify.md](verify.md) checks that it was.

## Why the design holds

hardn follows Saltzer and Schroeder's design principles where they apply:

- **Economy of mechanism.** One program. Every command and file goes through one package, `pkg/host` ([architecture.md](architecture.md)).
- **Fail-safe defaults.** A change hardn can't show to be safe is refused, not attempted. The release check and the CVE check are off until you turn them on.
- **Complete mediation.** Every change, from the menu, a flag or Ansible, is planned and checked by the engine, which plans it again when it applies it and compares the two.
- **Open design.** The code, these pages and the build are public; nothing rests on a secret.
- **Least privilege.** `hardn system-details` reads without root, and a dry run (`-n`) changes nothing.
- **Psychological acceptability.** Each plan shows its diffs, and each refusal says why and, in most cases, what to do.

## Common weaknesses countered

| Weakness | How |
|---|---|
| Memory-safety errors (CWE-119 and its kin) | Go, built with `CGO_ENABLED=0` |
| OS command injection (CWE-78) | argument lists, no shell built from input |
| Untrusted search path (CWE-426, CWE-427) | a fixed `PATH`; relative command paths refused |
| Link following (CWE-59) | change records are opened without following a link |
| Incorrect permissions (CWE-732) | hardn's state is root's alone, and refused when it isn't |
| Download without an integrity check (CWE-494) | the install script's SHA-256 and attestation checks |
| Improper certificate validation (CWE-295) | Go's default verification, never turned off |
| Improper input validation (CWE-20) | hardn.yml's type and allowlist checks |

## How it is checked

CodeQL, staticcheck and govulncheck run on every push and pull request, and the tests on each supported distribution's image: [tests.md](tests.md), [contributing.md](contributing.md#make-check).
