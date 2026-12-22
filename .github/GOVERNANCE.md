# Project Governance

## Overview

This document sets out `hardn`'s [mission](#mission), and the governance structure and processes that guide its development and maintenance.

## Project Maintainer

Bruce Abbott ([@abbott](https://github.com/abbott)) owns and maintains hardn.

- **Copyright**: Bruce Abbott holds it. hardn is licensed under the GNU AGPL v3 ([LICENSE](../LICENSE)); a contributor keeps the copyright in what they contribute ([contributing.md](../docs/contributing.md#contributor-agreement)).
- **Repository and domain**: he holds [abbott/hardn](https://github.com/abbott/hardn) and hardn.sh.
- **Name**: "hardn" is an unregistered trademark of Bruce Abbott. Use it freely to refer to the project. A modified version passed on to others must say that it is modified, and must not be presented as hardn's own release ([terms.md](../docs/terms.md#the-name)).

The maintainer makes the project's decisions, and is responsible for:

- Determining the project roadmap and priorities
- Reviewing and accepting contributions
- Making all technical decisions
- Managing releases and versioning
- Maintaining project infrastructure
- Addressing security issues
- Providing support as time allows

## Decision Making Process

Decisions are made in this order:

1. The maintainer evaluates proposed changes against the project's goals, security requirements, and quality standards
2. The maintainer implements accepted changes according to priority and available time
3. For significant changes that affect the user experience, the maintainer may seek community feedback through GitHub issues

## AI Agent

The maintainer works on hardn with an AI agent, Claude Fable 5.2 from Anthropic.

- **Writes**: the agent writes code and documentation with the maintainer, who reads every change.
- **Reviews**: the agent reviews every contribution. The maintainer reviews it too, and approves it.
- **Tests**: before a release, the agent and the maintainer each run host tests on virtual machines. The release notes name them.
- **Decides nothing**: the roadmap, what is accepted and when to release are the maintainer's. Only the maintainer pushes a release's tag.

## Contributing

Contributions from the community are welcome. All contributions are subject to review and approval by the maintainer. Contributors should note:

1. The maintainer has final say on whether contributions are accepted
2. Response times may vary based on the maintainer's availability
3. Contributions must align with the project's design philosophy and security standards
4. PRs may be modified by the maintainer before merging to ensure consistency and quality

## Mission

**Simple, precise hardening for Linux servers.** hardn shows each change before it happens, and reverts it if needed.

hardn lowers the barrier to securing a Linux system: it puts the fundamentals of server security in a single menu.

It is for anyone who administers Linux servers without a security team: homelab enthusiasts, students and people starting out in systems administration, and small organizations that provide public services, such as schools, clinics and nonprofits.

### Sustainable Development Goals

hardn is offered as a digital public good. It serves three of the United Nations' [Sustainable Development Goals](https://sdgs.un.org/goals):

| Goal | How hardn serves it |
|---|---|
| **9. Industry, innovation and infrastructure** | Small organizations run their own servers. hardn makes them harder to break into, at no cost, on hardware they already have. |
| **16. Peace, justice and strong institutions** | Schools, clinics and nonprofits hold records about the people they serve. A hardened server helps keep those records, and the service, in their hands. |
| **4. Quality education** | hardn shows each change, with its diff, before it is made. A student learns what hardening changes, on a host they can roll back. |

### What hardn commits to

- **Reversible**: every change is planned, backed up, and rolled back when a step fails.
- **Local**: no telemetry, no account, no cloud service.
- **Verifiable**: every release has SLSA Build Level 3 provenance and a Sigstore signature ([docs/verify.md](../docs/verify.md)).
- **Current**: hardn changes only the distribution versions in the README's support table, and the latest minor release gets security fixes ([SECURITY.md](SECURITY.md)).
- **Responsive**: a security report is acknowledged within 48 hours ([SECURITY.md](SECURITY.md)).

### What hardn is not

- **Not a compliance scanner**: it certifies nothing.
- **Not a fleet manager**: it works on one host at a time. The Ansible collection runs hardn one host and one flag at a time; inventory and scheduling are Ansible's.
- **Not a vulnerability scanner**: it lists only the CVEs that waiting updates fix, where you turn that on, and checks for a CVE that makes one of its own changes unsafe ([docs/cve.md](../docs/cve.md)).
- **Not a substitute** for monitoring, updates and audits.

## Release Process

Releases follow this general process:

1. The maintainer decides when to create a new release based on accumulated changes
2. Releases follow semantic versioning (`MAJOR.MINOR.PATCH`)
3. All releases undergo SLSA Level 3 compliant builds and Sigstore signing
4. Security issues may prompt accelerated releases

## Future Governance

Governance will grow with the project. When contributors join as maintainers, this document will be updated to reflect the new structure.

## Code of Conduct

Everyone taking part in the project's spaces follows the [Code of Conduct](CODE_OF_CONDUCT.md). The maintainer moderates discussions and removes content that breaks it.

## Changes to Governance

This governance document may change as the project evolves. Significant changes will be announced through GitHub releases and commit messages.

---

Last updated: December 2026
