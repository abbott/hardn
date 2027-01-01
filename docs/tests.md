# Tests

A release ships only after hardn's tests pass on every distribution release it supports that has a container image: 16 of 16.

## Every supported release

CI runs `go vet` and `go test` inside the container image of each release in the [support table](../README.md#supported-distributions), on each push to `main` and each pull request. A release waits for all of them.

| Distribution | Images |
|---|---|
| Debian | 13, 12 |
| Ubuntu | 26.04, 24.04 |
| Alpine | 3.25, 3.24 |
| Rocky Linux | 10, 9 |
| AlmaLinux | 10, 9 |
| RHEL | 10, 9 (Red Hat's UBI) |
| CentOS Stream | 10, 9 |
| Oracle Linux | 10, 9 |

- **On 64-bit ARM too.** The images above run on x86-64. Debian 13, Alpine 3.25 and Rocky Linux 10 also run on arm64.
- **Proxmox VE 9 has no image.** Its support is tested against synthetic Proxmox VE 9 files.
- **Best-effort releases are not tested in CI.** Ubuntu 22.04 and Alpine 3.23 and 3.22 have no image there, and every plan on them carries a warning.
- **Each image is pinned by digest**, so a test runs on the same system each time. CentOS Stream's are pinned by tag: it is rolling, and quay.io deletes its older digests within days.

## On real hosts

A container image is not a running server. Since v0.6.0, the [release notes](releases/) name the real hosts a release was tested on, or say that it changed only wording.

## What the tests are

hardn has more lines of tests than of source: about 118,000 against 80,000.

- **Compared with a committed copy.** Many tests compare their output, and each screen hardn draws, with a file in the repository. A change in either shows as a diff to review.
- **The race detector.** CI runs the Go tests once more with `-race`, which fails when two goroutines use the same memory unsafely. Two packages that draw screens are left out: they are too slow with it.
- **The installer.** `install.sh` runs against stubs and fake releases, with no network, under `sh` and `dash`.
- **The Ansible collection.** Its tests run against a fake hardn, and its tarball is built twice: the same bytes, and it installs.
- **Nothing runs the binary.** No step of `make check` runs hardn on the machine that tests it.

`make check` runs them with the linters, the vulnerability scan and the cross-builds, fifteen steps in all: [contributing.md](contributing.md#make-check).

## Line coverage

hardn publishes no line coverage figure, and no release waits for one. A line that runs in a test is not a line that is right; the tests above are what a release waits for. To measure it:

```bash
go test -count=1 -coverpkg=./... -coverprofile=cover.out ./...
go tool cover -func=cover.out | tail -1
```
