# Verifying a release

Each `hardn` binary has [SLSA](https://slsa.dev) Build Level 3 provenance: a GitHub artifact attestation, signed by `build.yml`, the reusable workflow that builds it, as GitHub's guide to Level 3 has it. It gives:

- **Tamper Protection**: Each binary is signed and includes a provenance attestation
- **Build Integrity**: Builds are performed in GitHub's trusted environment
- **Source Verification**: Binaries are traceable back to their source commit
- **Reproducible**: Rebuilding a tag with go.mod's toolchain gives byte-identical binaries ([contributing.md](contributing.md)); v0.7.0's three were rebuilt and matched

In addition to SLSA provenance, all artifacts are signed using [Sigstore](https://www.sigstore.dev/):

- **Transparency Log**: Every signature is recorded in the public Rekor log
- **Keyless Signing**: Short-lived certificate tied to GitHub's OIDC identity

The workflows that build and sign a release are audited by 🌈 [zizmor](https://docs.zizmor.sh) on every push to main and every pull request; any finding fails the check.

## Verify a Release

Verification is a separate step, and recommended. From v0.4.0, each release has `SHA256SUMS`, an SPDX SBOM (`hardn-sbom.spdx.json`), and the attestation for each binary and, from v0.12.0, the collection's tarball. From v0.7.0, each attestation's bundle is a file of the release too, such as `hardn-linux-amd64.sigstore.json`.

[verify.sh](../verify.sh) downloads a binary and `SHA256SUMS`, checks the SHA-256, and then checks the attestation. It needs curl, sha256sum or shasum, and [gh](https://cli.github.com) 2.68.0 or later, signed in (`gh auth login`):

```sh
curl -fsSLO https://raw.githubusercontent.com/abbott/hardn/v0.13.0/verify.sh
sh verify.sh 0.13.0 linux-amd64      # leaves ./hardn-linux-amd64 only if both checks pass
```

After both checks pass, it asks the GitHub API once for the latest release's tag, and says when it is newer, such as "hardn v0.9.1 available (https://github.com/abbott/hardn)". It waits 5 seconds at most; if GitHub doesn't answer, nothing is said: the binary is verified either way.

To check a binary you already have, such as one installed using [install.sh](../install.sh), use `gh`:

```sh
gh attestation verify /usr/local/bin/hardn --repo abbott/hardn \
  --cert-identity https://github.com/abbott/hardn/.github/workflows/build.yml@refs/tags/v0.13.0 \
  --source-ref refs/tags/v0.13.0 --deny-self-hosted-runners
```

To check a binary on a host with no network, bring three files from a machine that has one: the binary, its bundle from the same release, and Sigstore's trusted root, from `gh attestation trusted-root > trusted_root.jsonl`. Then, with gh 2.68.0 or later, signed in or not:

```sh
gh attestation verify hardn-linux-amd64 --repo abbott/hardn \
  --bundle hardn-linux-amd64.sigstore.json --custom-trusted-root trusted_root.jsonl \
  --cert-identity https://github.com/abbott/hardn/.github/workflows/build.yml@refs/tags/v0.13.0 \
  --source-ref refs/tags/v0.13.0 --deny-self-hosted-runners \
  --format json --jq '.[].verificationResult.signature.certificate.sourceRepositoryIdentifier'
```

It prints the ID of the repository that signed the bundle, which must be `941701082`, abbott/hardn's. Offline, `--repo` is checked only against the names in the bundle, so a bundle from another repository that has had the name would pass; its ID would differ. Online, `gh api repos/abbott/hardn --jq .id` shows the ID.

> [!NOTE]
> To check the SHA-256 alone, download `SHA256SUMS` from the same release, then run `grep ' hardn-linux-amd64$' SHA256SUMS | sha256sum -c -`.

## The Linux Packages

From v0.12.1, releases have six packages, `hardn-linux-amd64.deb`, `.rpm` and `.apk` and the same for `arm64`. Each is in `SHA256SUMS` and has an attestation signed by `build.yml` as the binaries' are, with its bundle beside it, such as `hardn-linux-amd64.deb.sigstore.json`. verify.sh checks binaries only; with a package and `SHA256SUMS` from the same release, where `<x.y.z>` is that release's version:

```sh
grep ' hardn-linux-amd64.deb$' SHA256SUMS | sha256sum -c -
gh attestation verify hardn-linux-amd64.deb --repo abbott/hardn \
  --cert-identity https://github.com/abbott/hardn/.github/workflows/build.yml@refs/tags/v<x.y.z> \
  --source-ref refs/tags/v<x.y.z> --deny-self-hosted-runners
```

Offline, add `--bundle hardn-linux-amd64.deb.sigstore.json` and the rest of the offline check above. A release's packages have no GPG or apk signature: these two checks are the ones there are.

## The Package Repository

`pkg.hardn.sh` ([install.md](install.md#from-the-repository)) is built from the packages above, after their attestations are checked. The package manager checks its signatures on every install and upgrade:

| | Signed | Key |
|---|---|---|
| apt | `InRelease`, which lists the SHA-256 of each index, which lists each `.deb`'s | OpenPGP, `/apt/hardn.asc` |
| dnf | each `.rpm`, and `repomd.xml` | the same key, `/rpm/hardn.asc` |
| apk | each `.apk`, and `APKINDEX.tar.gz` | RSA, `/apk/hardn.rsa.pub` |

The OpenPGP key is `hardn package <pkg@hardn.sh>`. The key certifies a signing subkey, which makes every signature:

```
FF0A 11A0 3207 FFEA 14FB  CA9A DD1C 6242 EA25 378B    the key
FA7F 06A6 B7B7 C813 7B2D  AFA8 7533 B7F3 03AE 5B63    its signing subkey, to 2028-12-08
```

`dnf` on RHEL 9 and its family shows the subkey's fingerprint when it imports the key; RHEL 10 and its family show the key's. A new subkey has a new fingerprint, and this page then lists it; the key's stays.

To check the key a host has against both:

```sh
gpg --show-keys --with-subkey-fingerprint /etc/apt/keyrings/hardn.asc
```

A `.deb` from the repository is the release's own file, so its SHA-256 is in that release's `SHA256SUMS`. An `.rpm` and an `.apk` there carry a signature the release's don't, so their SHA-256 differs from `SHA256SUMS`; without the signature they are the same package.

## The Ansible Collection

From v0.12.0, the collection's tarball, `hardn-ansible.tar.gz`, is in `SHA256SUMS` and has an attestation signed by `build.yml` as the binaries' are, with its bundle in `hardn-ansible.tar.gz.sigstore.json`. verify.sh checks binaries only; with the tarball and `SHA256SUMS` from the same release, where `<x.y.z>` is that release's version:

```sh
grep ' hardn-ansible.tar.gz$' SHA256SUMS | sha256sum -c -
gh attestation verify hardn-ansible.tar.gz --repo abbott/hardn \
  --cert-identity https://github.com/abbott/hardn/.github/workflows/build.yml@refs/tags/v<x.y.z> \
  --source-ref refs/tags/v<x.y.z> --deny-self-hosted-runners
```

Offline, add `--bundle hardn-ansible.tar.gz.sigstore.json` and the rest of the offline check above.

