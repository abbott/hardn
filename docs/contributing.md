# Contributing to hardn

How to build hardn, run its checks, update its goldens and cut a release. For a security problem, don't open an issue: see [SECURITY.md](../.github/SECURITY.md).

## Go and the tools

- **Go 1.26 or later** (go.mod's `go 1.26.0`). Release binaries are built with **Go 1.27.5**, go.mod's `toolchain` line; with Go's default `GOTOOLCHAIN`, `go` fetches it for you. `make check` sets `GOTOOLCHAIN=local` and uses the Go on your `PATH`, so install 1.27.5 to check with the release's Go. CI's checks fail if their Go is not the `toolchain` line's.
- **The check tools**, at the makefile's `CHECK_*_VERSION` values, which CI installs too:

  | Tool | Version |
  |---|---|
  | golangci-lint | 2.14.0 |
  | govulncheck | v1.9.0 |
  | zizmor | 1.32.0 |
  | actionlint | 1.7.12 |
  | shellcheck | 0.11.0 |
  | ansible-core | 2.21.6 |
  | nfpm | 2.49.0 |

  [mise](https://mise.jdx.dev) is one way to install them. `make check` warns when a version differs and stops when a tool is missing.
- **No `replace` directive and no `vendor/`.** go.mod has no `replace`, and the repository commits no `vendor/`; the checks build with `-mod=readonly`. The makefile's older targets that add one or the other (`restore-dev`, `setup-dev`, `dev`, `dev-build`, `dev-test`, `dev-run`, `run`, `vendor`, `fix-vendor`) are not part of the workflow: don't use them.
- **The `.gitignore` is an allow-list:** it ignores everything but the files it names (`*.go`, `*.md` under `docs/`, the scripts, ...). A new kind of file needs a line there before `git add` sees it.

## Building

```sh
git clone https://github.com/abbott/hardn.git
cd hardn
make build          # build/hardn, from ./cmd/hardn
```

`make build`, `make linux`, `make arm` and `make darwin` build with the release's flags (`CGO_ENABLED=0`, `-trimpath`, `-tags=netgo`, the version, commit and commit date in the ldflags), so with go.mod's toolchain a rebuild of a commit is byte-identical to the release's binary. `make collection` builds the Ansible collection's tarball from HEAD as the release does, `build/hardn-ansible.tar.gz`: the release's bytes given the same ansible-core and python3 zlib. `gzip -dc hardn-ansible.tar.gz | sha256sum` compares the tar inside, whatever the zlib.

**Don't run hardn on your development machine.** Run live, it writes under `/etc` and `/var/log`, and it is made for Debian, Ubuntu, Alpine, Rocky Linux, AlmaLinux, RHEL, CentOS Stream and Oracle Linux hosts. Try it on a disposable VM or container. Nothing in `make check` runs the binary.

## make check

`make` with no target is `make check`. It runs fifteen steps in order. `check-tools` comes first and stops everything if a tool is missing; each of the other fourteen runs even when one before it failed, and a summary at the end lists each step as `ok` or `FAIL`. Any one step runs alone as `make <step>`.

| Step | What it does |
|---|---|
| `check-tools` | every tool is on `PATH`; warns when a version is not the makefile's; prints `GOTOOLCHAIN`, `GOWORK` and `GOFLAGS` |
| `check-mod-verify` | `go mod verify`: the downloaded modules match go.sum |
| `check-tidy` | `go mod tidy -diff`: go.mod and go.sum need no tidying |
| `check-build` | `go build ./...`, its output discarded |
| `check-vet` | `go vet ./...` |
| `check-test` | `go test -count=1 ./...`, the goldens compared with the committed files |
| `check-lint` | `golangci-lint run`, with the repository's settings and import rules |
| `check-vuln` | `govulncheck ./...`: known vulnerabilities in code hardn calls |
| `check-cross` | builds the three release targets (linux/amd64, linux/arm64, darwin/amd64) with the release's flags into a temporary directory, then vets the whole module, tests included, for linux/amd64 and linux/arm64, whose files a macOS host's steps don't compile |
| `check-actions` | zizmor's offline audits and actionlint (which runs shellcheck on each `run:` script) over `.github` |
| `check-install` | shellcheck and `sh -n` (`dash -n` too where dash is installed) over install.sh, verify.sh, the scripts under `scripts/` it names and the collection's test scripts, then `scripts/install_test.sh`: install.sh against stubs and fake releases in a temporary directory, with no network; then the release notes' script, and the files this version's notes link to |
| `check-collection` | the Ansible collection's tests, with a fake hardn; then the release tarball, built twice from HEAD: the same bytes, and it installs |
| `check-version` | the collection's `galaxy.yml` version is the makefile's `VERSION` |
| `check-packages` | builds both Linux binaries, writes the man pages and completion scripts twice (`scripts/docs.sh`), and packages each set with nFPM: six packages, the same bytes both times, and the amd64 `.deb` holds the binary built, the man pages and the completions |
| `check-man` | vets and tests the man page generator, which only a build with `-tags mangen` has: a page for each command, their sections and flags, the same bytes for the same date, and `mandoc -T lint` where mandoc is installed |

Every check target runs with `GOTOOLCHAIN=local`, `GOWORK=off` and `GOFLAGS=-mod=readonly`.

CI (`.github/workflows/ci.yml`) runs `make check` on each push to `main` and each pull request, and `go vet` and `go test` on Debian 13 and 12, Ubuntu 26.04 and 24.04, Alpine 3.24 and 3.23, Rocky Linux and AlmaLinux 10 and 9, UBI 10 and 9 (RHEL's), CentOS Stream 10 and 9, and Oracle Linux 10 and 9 images, on x86-64. Debian 13, Alpine 3.24 and Rocky Linux 10 run on arm64 too. A separate job runs `go test -race`, without two slow packages that draw screens. `.github/workflows/zizmor.yml` adds zizmor's online audits.

## Goldens

Many tests compare their output with a committed golden file. After a change that alters the output on purpose, rewrite them and review the diff:

- **One package:** `go test ./<pkg>/ -update`, in a package whose tests define `-update`.
- **Every screen and component golden:** `make golden-update`, which passes `-update` to each package whose tests use the golden harness (`pkg/ui/uitest`).

Say why the goldens changed in the pull request. `make check` compares; it never rewrites.

## Test data and examples

Use synthetic values only, in tests, goldens and docs: user names such as `george`, `alice` and `carol`; host names such as `web-01`; addresses from `192.0.2.0/24`; domains under `example.net`. Never a real host, address, user or key.

## Coding standards

- **Go** follows [Effective Go](https://go.dev/doc/effective_go) and [Go Code Review Comments](https://go.dev/wiki/CodeReviewComments), formatted by gofmt and goimports. `check-lint` fails on any finding from the linters in `.golangci.yml`, the design system's import rules among them.
- **Shell** in install.sh, verify.sh and the scripts `check-install` names is POSIX `sh`, clean under shellcheck and `sh -n`.
- **Workflows** pass zizmor and actionlint (`check-actions`).

## Pull requests

- Branch from `main`, and keep a pull request to one change.
- **Tests:** new behavior comes with tests, and a bug fix with a test that fails without it. A change to what a screen shows updates its [goldens](#goldens).
- `make check` passes before you open it.
- Commit messages start with the package or area changed, or a type: `cmd/hardn: ...`, `pkg/config: ...`, `docs: ...`, `fix(cmd): ...`.
- A change users will notice gets a line in `docs/releases/unreleased.md`.

## Contributor agreement

hardn is licensed under the GNU AGPL v3, and its copyright holder may also offer it under other terms. So before your first pull request is merged, you sign hardn's contributor agreement, once:

- **You keep the copyright** in what you contribute.
- **You grant** the copyright holder the right to license your contribution under the AGPL v3 and under other terms.
- **You confirm** the contribution is yours to give.

<!-- TODO before recruiting contributors: the agreement's text, reviewed by a lawyer, and how it is signed. -->
The agreement's text is not published yet. Until it is, a pull request can be opened and reviewed, but not merged.

## Releases

hardn uses semantic versioning. A release is cut from a tag `v<major>.<minor>.<patch>`; a tag with a suffix (`v1.2.3-rc1`) is not released.

1. **Release notes.** `docs/releases/unreleased.md` becomes `docs/releases/v<x.y.z>.md`, without its heading and its draft note: the file opens with the release's summary, as GitHub and the changelog show the version above it. The release's body is that file at the tagged commit; the release fails before building anything when it is missing or empty. Links stay relative in the file: the release makes them absolute at the tag, and fails when one's file is missing.
2. **The version.** Set `VERSION` (and `VERSION_MAJOR`, `VERSION_MINOR`, `VERSION_PATCH`) in the makefile and `version` in `ansible_collections/hardn/linux/galaxy.yml` (`make bump-patch`, `bump-minor` or `bump-major` sets both; `make check` fails when they differ, and the release when `galaxy.yml`'s is not the tag's), point the `verify.sh` commands in [verify.md](verify.md) and the README's release-notes link at the new tag, and commit.
3. **The tag.** `make tag` makes the annotated tag `v$(VERSION)` locally and prints the command that pushes it, `git push origin refs/tags/v<x.y.z>`. `make release` runs `go test`, builds the three binaries with archives and `.sha256` files under `build/` for a local look, then makes the tag the same way. **Neither pushes anything.**
4. **Pushing the tag** is the maintainer's step, and it starts `.github/workflows/release.yml`:
   - checks the tag's form, `galaxy.yml`'s version and the release notes;
   - runs CI's checks at the tagged commit, `make check`, `go test -race`, and `go test` on each supported distribution's image, and builds nothing if one fails;
   - builds the three binaries, the six Linux packages and the Ansible collection's tarball in `.github/workflows/build.yml`, and attests each one's build provenance (SLSA Build Level 3, a GitHub artifact attestation), keeping the attestation's bundle;
   - writes an SPDX SBOM and `SHA256SUMS`;
   - creates the release as a draft, with the notes as its body, and uploads every file;
   - downloads them back from the draft, checks them against `SHA256SUMS`, and verifies each binary's, each package's and the tarball's attestation, from GitHub's API and then from its bundle as [verify.md](verify.md)'s offline check does;
   - only then publishes it, as the latest release unless a newer version is already out.

   A failure anywhere leaves at most a draft. A draft left by a failed run is deleted by hand before the run is retried.
5. **The package repository.** As its last job, with the release published, the release runs `.github/workflows/repo.yml`: it rebuilds the apt, dnf and apk repositories at `pkg.hardn.sh` from every release's packages, signs them and uploads them. If that job fails, the release stays published; run it again by hand once the cause is fixed (`gh workflow run repo.yml --ref main`).

The release files are `hardn-linux-amd64`, `hardn-linux-arm64`, `hardn-darwin-amd64`, the Linux packages (`hardn-linux-amd64.deb`, `.rpm` and `.apk`, and the same for `arm64`), `hardn-ansible.tar.gz` (the collection), each one's attestation bundle (`hardn-linux-amd64.sigstore.json` and so on), `hardn-sbom.spdx.json` and `SHA256SUMS`. `verify.sh` (or `make verify-release PLATFORM=linux-amd64`) checks a binary against them; [SECURITY.md](../.github/SECURITY.md) says how.

## Issues

Report bugs in the [issue tracker](https://github.com/abbott/hardn/issues), with the steps that show the problem, the OS and its version, and `hardn --version`'s output.
