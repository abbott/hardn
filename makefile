.PHONY: build clean test all linux darwin update-deps

BINARY_NAME=hardn
BUILD_DIR=build
# The same ldflags as .github/workflows/release.yml's build: HEAD's full commit
# and its commit date in UTC, not the clock. build, linux, darwin and arm also
# build as release.yml and check-cross do (GO_BUILD below: CGO_ENABLED=0,
# -trimpath, -tags=netgo), so with go.mod's toolchain a rebuild of a commit is
# byte-identical.
BUILD_DATE=$(shell TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ HEAD 2>/dev/null || echo "unknown")
GIT_COMMIT=$(shell git rev-parse HEAD 2>/dev/null || echo "unknown")
LDFLAGS=-ldflags "-X main.Version=$(VERSION) -X main.GitCommit=$(GIT_COMMIT) -X main.BuildDate=$(BUILD_DATE)"

# Version
VERSION_MAJOR=0
VERSION_MINOR=12
VERSION_PATCH=1
VERSION=0.12.1

.PHONY: release release-artifacts

# Make the annotated tag v$(VERSION) locally. Nothing is pushed: pushing the
# tag starts .github/workflows/release.yml, so it is the maintainer's step, by
# explicit refspec, never --tags.
tag:
	git tag -a v$(VERSION) -m "Release v$(VERSION)"
	@echo "Tagged v$(VERSION) locally. To release it:"
	@echo "  git push origin refs/tags/v$(VERSION)"

# Generate checksums: one .sha256 for each binary and each of this version's
# archives, by name, so that an earlier run's archives and .sha256 files are
# not hashed again; a file missing fails the target.
checksums:
	cd $(BUILD_DIR) && \
	for file in $(BINARY_NAME)-linux-amd64 $(BINARY_NAME)-darwin-amd64 $(BINARY_NAME)-linux-arm64 \
		$(BINARY_NAME)-$(VERSION)-linux-amd64.tar.gz $(BINARY_NAME)-$(VERSION)-darwin-amd64.tar.gz \
		$(BINARY_NAME)-$(VERSION)-linux-arm64.tar.gz; do \
		sha256sum "$$file" > "$$file.sha256" || exit 1; \
	done

# Create release archives
archives:
	cd $(BUILD_DIR) && \
	tar -czvf $(BINARY_NAME)-$(VERSION)-linux-amd64.tar.gz $(BINARY_NAME)-linux-amd64 && \
	tar -czvf $(BINARY_NAME)-$(VERSION)-darwin-amd64.tar.gz $(BINARY_NAME)-darwin-amd64 && \
	tar -czvf $(BINARY_NAME)-$(VERSION)-linux-arm64.tar.gz $(BINARY_NAME)-linux-arm64

release-artifacts: cross-compile archives checksums

release: test release-artifacts tag
	@echo "v$(VERSION) tagged locally; nothing was pushed."


.PHONY: bump-major bump-minor bump-patch

# The bump targets rewrite this makefile's version lines, under the name make
# read it by, and the Ansible collection's galaxy.yml version, which is
# hardn's (check-version): plain sed into a temporary file, then mv, as sed -i
# takes a different argument on GNU and BSD sed and this doesn't.
SELF := $(firstword $(MAKEFILE_LIST))
GALAXY_YML = ansible_collections/hardn/linux/galaxy.yml

# set_version writes major $(1), minor $(2) and patch $(3) into $(SELF) and
# $(GALAXY_YML).
define set_version
	sed -e 's/^VERSION_MAJOR=.*/VERSION_MAJOR=$(1)/' -e 's/^VERSION_MINOR=.*/VERSION_MINOR=$(2)/' \
		-e 's/^VERSION_PATCH=.*/VERSION_PATCH=$(3)/' -e 's/^VERSION=.*/VERSION=$(1).$(2).$(3)/' $(SELF) >$(SELF).tmp
	mv $(SELF).tmp $(SELF)
	sed -e 's/^version: .*/version: $(1).$(2).$(3)/' $(GALAXY_YML) >$(GALAXY_YML).tmp
	mv $(GALAXY_YML).tmp $(GALAXY_YML)
	@echo "Version bumped to $(1).$(2).$(3)"
endef

bump-major:
	$(call set_version,$(shell echo $$(($(VERSION_MAJOR)+1))),0,0)

bump-minor:
	$(call set_version,$(VERSION_MAJOR),$(shell echo $$(($(VERSION_MINOR)+1))),0)

bump-patch:
	$(call set_version,$(VERSION_MAJOR),$(VERSION_MINOR),$(shell echo $$(($(VERSION_PATCH)+1))))

all: clean build

# Default build flags (can be overridden from environment)
GO_BUILD_FLAGS?=
# release.yml's build and check-cross's flags.
GO_BUILD=CGO_ENABLED=0 go build -trimpath -tags=netgo

build:
	mkdir -p $(BUILD_DIR)
	$(GO_BUILD) $(GO_BUILD_FLAGS) $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/hardn

linux:
	mkdir -p $(BUILD_DIR)
	GOOS=linux GOARCH=amd64 $(GO_BUILD) $(GO_BUILD_FLAGS) $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-linux-amd64 ./cmd/hardn

darwin:
	mkdir -p $(BUILD_DIR)
	GOOS=darwin GOARCH=amd64 $(GO_BUILD) $(GO_BUILD_FLAGS) $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-darwin-amd64 ./cmd/hardn

# linux/arm64 only: armv7 is not a release target (decision 6).
arm:
	mkdir -p $(BUILD_DIR)
	GOOS=linux GOARCH=arm64 $(GO_BUILD) $(GO_BUILD_FLAGS) $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME)-linux-arm64 ./cmd/hardn

cross-compile: linux darwin arm

# The Ansible collection's release asset, as build.yml builds it: HEAD's
# commit, re-packed with its time stamps the commit's date
# (scripts/collection-tarball.sh). Needs ansible-galaxy and python3 on PATH.
.PHONY: collection
collection:
	mkdir -p $(BUILD_DIR)
	sh scripts/collection-tarball.sh $(BUILD_DIR)/hardn-ansible.tar.gz

clean:
	rm -rf $(BUILD_DIR)

# Updated test target to handle vendoring properly
test:
	@echo "Running tests with standard Go modules..."
	go test -v ./...

deps:
	go get -v -u ./...
	go mod tidy

update-deps:
	@echo "Updating Go dependencies..."
	go get -u ./...
	go mod tidy
	@echo "Checking for outdated direct dependencies..."
	go list -u -m -json all | go-mod-outdated -update -direct

# The GNU variables: `make install PREFIX=/usr` installs to /usr/bin, and
# DESTDIR stages the install under another root, as a package build does.
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin

install: build
	install -d $(DESTDIR)$(BINDIR)
	install -m 0755 $(BUILD_DIR)/$(BINARY_NAME) $(DESTDIR)$(BINDIR)/$(BINARY_NAME)

# For preparing a release by removing the replace directive
prepare-release:
	@echo "Preparing for release..."
	@if grep -q "replace github.com/abbott/hardn" go.mod; then \
		echo "Removing replace directive from go.mod..."; \
		go mod edit -dropreplace=github.com/abbott/hardn; \
		go mod tidy; \
	fi
	@echo "Verifying build..."
	@make build
	@echo "Build successful. Ready for release!"


# For restoring development configuration
restore-dev:
	@echo "Restoring development configuration..."
	@if ! grep -q "replace github.com/abbott/hardn" go.mod; then \
		echo "Adding replace directive to go.mod..."; \
		go mod edit -replace=github.com/abbott/hardn=./; \
		go mod tidy; \
		echo "Development environment restored."; \
	else \
		echo "Replace directive already exists in go.mod."; \
	fi

.PHONY: packages

# The Linux packages, as build.yml builds them for a release: a .deb, an .rpm
# and an .apk for each of linux/amd64 and linux/arm64, from nfpm.yaml
# (scripts/packages.sh), with the man pages and completion scripts
# scripts/docs.sh writes into $(BUILD_DIR)/docs. Needs nfpm
# $(CHECK_NFPM_VERSION) on PATH.
packages: linux arm
	VERSION=$(VERSION) sh scripts/docs.sh $(BUILD_DIR)/docs
	VERSION=$(VERSION) sh scripts/packages.sh $(BUILD_DIR) $(BUILD_DIR)/docs $(BUILD_DIR)

# Verify a release binary with verify.sh: its SHA-256 against the release's
# SHA256SUMS, then its SLSA Build Level 3 provenance (gh attestation verify,
# signed by .github/workflows/build.yml from the tag v$(VERSION)). Releases
# v0.4.0 and later. Needs curl, gh 2.68.0 or later (signed in), and sha256sum
# or shasum. Leaves the verified binary as ./hardn-$(PLATFORM).
# Usage: make verify-release PLATFORM=linux-amd64 [VERSION=0.4.0]
#   PLATFORM  linux-amd64, linux-arm64 or darwin-amd64
#   VERSION   defaults to this makefile's VERSION
.PHONY: verify-release
verify-release:
	@if [ -z "$(PLATFORM)" ]; then \
		echo "Usage: make verify-release PLATFORM=linux-amd64 [VERSION=$(VERSION)]" >&2; \
		exit 2; \
	fi
	sh ./verify.sh "$(VERSION)" "$(PLATFORM)"

# Add a vendor target
.PHONY: vendor

vendor:
	@echo "Syncing vendor directory with go.mod..."
	go mod vendor
	@echo "Vendor directory synced successfully."

# Fix vendor target
.PHONY: fix-vendor
fix-vendor:
	@echo "Fixing vendor directory..."
	@if [ -d "vendor" ]; then \
		echo "Removing existing vendor directory..."; \
		rm -rf vendor; \
	fi
	@echo "Running go mod vendor..."
	go mod vendor
	@echo "Running go mod tidy..."
	go mod tidy
	@echo "✅ Vendor directory fixed and synced with go.mod"

dev: setup-dev
	mkdir -p $(BUILD_DIR)
	go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/hardn

run: dev
	$(BUILD_DIR)/$(BINARY_NAME)

# Setup local development environment
setup-dev:
	@bash scripts/wf-dev-mode.sh

# Prepare codebase for CI
prepare-ci:
	@bash scripts/wf-prepare-build.sh

# Clean development artifacts
clean-dev:
	@echo "Cleaning development artifacts..."
	@if grep -q "replace github.com/abbott/hardn" go.mod; then \
		echo "Removing replace directive from go.mod..."; \
		sed -i '/replace github.com\/abbott\/hardn/d' go.mod; \
		go mod tidy; \
	fi
	@echo "✅ Development artifacts cleaned"

# Add these new simple development targets

# Run build in development mode (without modifying go.mod)
.PHONY: dev-build
dev-build:
	@bash scripts/wf-dev-mode.sh go build -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/hardn

# Run tests in development mode (without modifying go.mod)
.PHONY: dev-test
dev-test:
	@bash scripts/wf-dev-mode.sh go test ./...

# Run any command in development mode with local module
.PHONY: dev-run
dev-run:
	@if [ -z "$(CMD)" ]; then \
		echo "Usage: make dev-run CMD='go run ./cmd/hardn'"; \
		exit 1; \
	fi
	@bash scripts/wf-dev-mode.sh $(CMD)

# ---------------------------------------------------------------------------
# Local check (refactor plan P0.4; brief Phase 6 "local check script")
#
#   make check          run every step in order, print a per-step summary and
#                       exit non-zero if any step failed. check-tools runs first
#                       and stops everything if a tool is missing.
#   make check-<step>   run one step: check-tools, check-mod-verify, check-tidy,
#                       check-build, check-vet, check-test, check-lint,
#                       check-vuln, check-cross, check-actions, check-packages,
#                       check-man
#   make golden-update  rewrite the golden files after an intended change
#                       (pkg/ui/uitest's -update), in every package whose
#                       tests link uitest. Not part of check: check-test
#                       compares against the committed files.
#
# Nothing here executes the hardn binary: main() writes under /var/log and /etc
# before it parses flags. check-build discards its output and check-cross builds
# into a temporary directory, so nothing touches $(BUILD_DIR). Container and VM
# tests are the separate it-containers and it-vm targets.
#
# Environment, set for the check targets and golden-update only (other
# targets are unchanged):
#   GOTOOLCHAIN=local       use the Go on PATH; never download a toolchain.
#   GOWORK=off              ignore any go.work in a parent directory.
#   GOFLAGS=$(CHECK_GOFLAGS)  default -mod=readonly. The committed vendor/ is
#                           incomplete (the allow-list .gitignore drops its .s,
#                           .c and .h files), so Go's default vendor mode cannot
#                           build a clean checkout. -mod=readonly ignores vendor/
#                           and, unlike -mod=mod, never rewrites go.mod or
#                           go.sum. It is also Go's default once vendor/ is gone,
#                           so it needs no change when vendor/ stops being
#                           committed. Override: make check CHECK_GOFLAGS=...
#
# Tools come from PATH: go, golangci-lint, govulncheck, zizmor, actionlint,
# shellcheck (actionlint runs it on every run: script; check-install runs it
# on install.sh, verify.sh, scripts/install_test.sh and the collection's test
# scripts), ansible-core's ansible-playbook (check-collection; for example
# mise exec -- uv tool install ansible-core==<version>) and nfpm
# (check-packages; for example go install
# github.com/goreleaser/nfpm/v2/cmd/nfpm@v<version>).
# check-tools fails if one is missing and warns when a version differs from
# the CHECK_*_VERSION values below. CI's check job (.github/workflows/ci.yml)
# installs the same versions and fails if these values differ from its own.
# ---------------------------------------------------------------------------

CHECK_GOFLAGS ?= -mod=readonly
CHECK_GOLANGCI_LINT_VERSION ?= 2.14.0
CHECK_GOVULNCHECK_VERSION ?= v1.9.0
CHECK_ZIZMOR_VERSION ?= 1.32.0
CHECK_ACTIONLINT_VERSION ?= 1.7.12
CHECK_SHELLCHECK_VERSION ?= 0.11.0
CHECK_ANSIBLE_CORE_VERSION ?= 2.21.6
CHECK_NFPM_VERSION ?= 2.49.0
# The release targets: .github/workflows/release.yml's build matrix, built
# with its env and flags.
CHECK_CROSS_TARGETS ?= linux/amd64 linux/arm64 darwin/amd64
# Targets check-cross also vets the whole module for, test files included
# (go vet type-checks them), with the same env and tags (next/p1d-lint). The
# other steps compile only the host's files and the builds above only what
# cmd/hardn links, so on a darwin host a Linux-only test file, such as
# pkg/ui/prompt's pty_linux_test.go, and the Linux side of every package
# cmd/hardn does not link are compiled here or nowhere. The list assumes a
# darwin development host, whose files the other steps compile: on a Linux
# host, a darwin-only test file, such as pkg/ui/prompt's pty_darwin_test.go,
# is compiled by no step. No file in the module is constrained by
# architecture, and the fallbacks for neither linux nor darwin
# (pkg/ui/prompt's *_other.go) are compiled by no target here.
CHECK_CROSS_VET_TARGETS ?= linux/amd64 linux/arm64
CHECK_STEPS = check-mod-verify check-tidy check-build check-vet check-test \
	check-lint check-vuln check-cross check-actions check-install \
	check-collection check-version check-packages check-man

check check-%: export GOTOOLCHAIN = local
check check-%: export GOWORK = off
check check-%: export GOFLAGS = $(CHECK_GOFLAGS)

# $(call check_need,<tool>,<step>): fail with a clear message if <tool> is not on PATH.
check_need = command -v $(1) >/dev/null 2>&1 || { \
	echo "$(2): '$(1)' not found on PATH. Install go, golangci-lint $(CHECK_GOLANGCI_LINT_VERSION), govulncheck $(CHECK_GOVULNCHECK_VERSION), zizmor $(CHECK_ZIZMOR_VERSION), actionlint $(CHECK_ACTIONLINT_VERSION), shellcheck $(CHECK_SHELLCHECK_VERSION), ansible-core $(CHECK_ANSIBLE_CORE_VERSION) and nfpm $(CHECK_NFPM_VERSION) (for example with mise) and retry." >&2; \
	exit 1; }

.PHONY: check check-tools $(CHECK_STEPS)

check: check-tools
	@results=; failed=; \
	for s in $(CHECK_STEPS); do \
		if $(MAKE) --no-print-directory $$s; then results="$$results ok:$$s"; \
		else results="$$results FAIL:$$s"; failed="$$failed $$s"; fi; \
	done; \
	echo; echo "check summary:"; \
	for r in $$results; do printf '  %-5s %s\n' "$${r%%:*}" "$${r#*:}"; done; \
	if [ -n "$$failed" ]; then echo "check: FAILED:$$failed" >&2; exit 1; fi; \
	echo "check: all steps passed"

check-tools:
	@echo "==> $@"
	@$(call check_need,go,$@)
	@$(call check_need,golangci-lint,$@)
	@$(call check_need,govulncheck,$@)
	@$(call check_need,zizmor,$@)
	@$(call check_need,actionlint,$@)
	@$(call check_need,shellcheck,$@)
	@$(call check_need,ansible-playbook,$@)
	@$(call check_need,nfpm,$@)
	@go version
	@v=$$(golangci-lint version --short 2>/dev/null); echo "golangci-lint $$v"; \
	[ "$$v" = "$(CHECK_GOLANGCI_LINT_VERSION)" ] || \
		echo "$@: warning: expected golangci-lint $(CHECK_GOLANGCI_LINT_VERSION)" >&2
	@v=$$(go version -m "$$(command -v govulncheck)" | awk '$$1 == "mod" && $$2 == "golang.org/x/vuln" { print $$3 }'); \
	echo "govulncheck $$v"; \
	[ "$$v" = "$(CHECK_GOVULNCHECK_VERSION)" ] || \
		echo "$@: warning: expected govulncheck $(CHECK_GOVULNCHECK_VERSION)" >&2
	@v=$$(zizmor --version 2>/dev/null | awk '{ print $$2 }'); echo "zizmor $$v"; \
	[ "$$v" = "$(CHECK_ZIZMOR_VERSION)" ] || \
		echo "$@: warning: expected zizmor $(CHECK_ZIZMOR_VERSION)" >&2
	@v=$$(actionlint --version 2>/dev/null | sed -n 1p); echo "actionlint $$v"; \
	[ "$$v" = "$(CHECK_ACTIONLINT_VERSION)" ] || \
		echo "$@: warning: expected actionlint $(CHECK_ACTIONLINT_VERSION)" >&2
	@v=$$(shellcheck --version 2>/dev/null | sed -n 's/^version: //p'); echo "shellcheck $$v"; \
	[ "$$v" = "$(CHECK_SHELLCHECK_VERSION)" ] || \
		echo "$@: warning: expected shellcheck $(CHECK_SHELLCHECK_VERSION)" >&2
	@v=$$(ansible-playbook --version 2>/dev/null | sed -n '1s/^ansible-playbook \[core \(.*\)\]$$/\1/p'); \
	echo "ansible-core $$v"; \
	[ "$$v" = "$(CHECK_ANSIBLE_CORE_VERSION)" ] || \
		echo "$@: warning: expected ansible-core $(CHECK_ANSIBLE_CORE_VERSION)" >&2
	@v=$$(nfpm --version 2>/dev/null | awk '$$1 == "GitVersion:" { print $$2 }'); \
	[ "$$v" != dev ] || v=$$(go version -m "$$(command -v nfpm)" | awk '$$1 == "mod" { print $$3 }'); \
	v=$${v#v}; echo "nfpm $$v"; \
	[ "$$v" = "$(CHECK_NFPM_VERSION)" ] || \
		echo "$@: warning: expected nfpm $(CHECK_NFPM_VERSION)" >&2
	@echo "GOTOOLCHAIN=$$GOTOOLCHAIN GOWORK=$$GOWORK GOFLAGS=$$GOFLAGS"

check-mod-verify:
	@echo "==> $@"
	go mod verify

check-tidy:
	@echo "==> $@"
	go mod tidy -diff

check-build:
	@echo "==> $@"
	go build ./...

check-vet:
	@echo "==> $@"
	go vet ./...

check-test:
	@echo "==> $@"
	go test -count=1 ./...

check-lint:
	@echo "==> $@"
	@$(call check_need,golangci-lint,$@)
	golangci-lint run

check-vuln:
	@echo "==> $@"
	@$(call check_need,govulncheck,$@)
	govulncheck -show version ./...

check-cross:
	@echo "==> $@"
	@out=$$(mktemp -d "$${TMPDIR:-/tmp}/hardn-check-cross.XXXXXX") || exit 1; \
	trap 'rm -rf "$$out"' EXIT; \
	for t in $(CHECK_CROSS_TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; \
		echo "CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -tags=netgo -o <tmp>/hardn-$$os-$$arch ./cmd/hardn"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch \
			go build -trimpath -tags=netgo -o "$$out/hardn-$$os-$$arch" ./cmd/hardn || exit 1; \
	done
	@for t in $(CHECK_CROSS_VET_TARGETS); do \
		os=$${t%/*}; arch=$${t#*/}; \
		echo "CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go vet -tags=netgo ./..."; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch \
			go vet -tags=netgo ./... || exit 1; \
	done

# check-actions (p7-actions) runs zizmor's offline audits and actionlint over
# the workflows in .github. zizmor reads .github/zizmor.yml and fails on any
# finding; its online audits need a GitHub token and run in CI's zizmor
# workflow instead (.github/workflows/zizmor.yml). actionlint also runs
# shellcheck on each run: script. It skips that check silently when
# shellcheck is not on PATH, so this step requires shellcheck.
check-actions:
	@echo "==> $@"
	@$(call check_need,zizmor,$@)
	@$(call check_need,actionlint,$@)
	@$(call check_need,shellcheck,$@)
	zizmor --offline --no-progress .github
	actionlint

# check-install (p7-install) runs shellcheck and sh -n (dash -n too, where
# dash is on PATH) over install.sh, verify.sh, scripts/install_test.sh,
# scripts/collection-tarball.sh, scripts/docs.sh, scripts/packages.sh, scripts/repo.sh and the collection's tests/run.sh and
# tests/fake-hardn, then scripts/install_test.sh:
# install.sh against stubs and fake releases in a temporary directory, under
# sh and dash (and busybox sh where it is on
# PATH, unless it runs its own applets ahead of PATH, as Ubuntu's
# busybox-static does). It uses no network, writes nothing outside that
# directory and never runs a hardn binary; it takes about 20 seconds on a Mac.
COLLECTION_TESTS = ansible_collections/hardn/linux/tests
INSTALL_SCRIPTS = install.sh verify.sh scripts/install_test.sh \
	scripts/collection-tarball.sh scripts/docs.sh scripts/packages.sh scripts/repo.sh \
	$(COLLECTION_TESTS)/run.sh $(COLLECTION_TESTS)/fake-hardn

check-install:
	@echo "==> $@"
	@$(call check_need,shellcheck,$@)
	shellcheck $(INSTALL_SCRIPTS)
	@for f in $(INSTALL_SCRIPTS); do \
		echo "sh -n $$f"; sh -n "$$f" || exit 1; \
		if command -v dash >/dev/null 2>&1; then echo "dash -n $$f"; dash -n "$$f" || exit 1; fi; \
	done
	sh scripts/install_test.sh

# check-collection (design-ansible U2, U4) runs the hardn.linux collection's
# test playbooks with tests/fake-hardn, never a real hardn, then builds the
# release tarball twice from HEAD (scripts/collection-tarball.sh), compares
# the bytes, and installs it. tests/run.sh sets ANSIBLE_COLLECTIONS_PATH and
# ANSIBLE_CONFIG itself and needs ansible-core, git and python3 on PATH.
check-collection:
	@echo "==> $@"
	@$(call check_need,ansible-playbook,$@)
	sh $(COLLECTION_TESTS)/run.sh

# check-version (design-ansible U4) fails when the collection's galaxy.yml
# version is not this makefile's VERSION: the bump targets set both, and
# release.yml's prepare refuses a tag that galaxy.yml's version is not.
check-version:
	@echo "==> $@"
	@v=$$(sed -n 's/^version: *//p' $(GALAXY_YML)); \
	[ "$$v" = "$(VERSION)" ] || { \
		echo "$@: $(GALAXY_YML)'s version is '$$v', not the makefile's VERSION $(VERSION)" >&2; \
		exit 1; }; \
	echo "$(GALAXY_YML): version $$v, the makefile's VERSION"

# check-packages builds the two Linux binaries into a temporary directory,
# writes the man pages and completion scripts twice (scripts/docs.sh), packages
# each set (scripts/packages.sh) and compares the bytes, then reads back the
# amd64 .deb: its control file's Package, Version and Architecture, that
# /usr/bin/hardn in it is the binary built, and that it holds the man pages and
# the three completion scripts. It installs nothing. scripts/docs.sh runs a
# hardn built for this machine, for gen-man and completion alone, which read
# nothing and write only their output.
check-packages:
	@echo "==> $@"
	@$(call check_need,nfpm,$@)
	@out=$$(mktemp -d "$${TMPDIR:-/tmp}/hardn-check-packages.XXXXXX") || exit 1; \
	trap 'rm -rf "$$out"' EXIT; \
	for arch in amd64 arm64; do \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch \
			go build -trimpath -tags=netgo -o "$$out/bin/hardn-linux-$$arch" ./cmd/hardn || exit 1; \
	done; \
	for d in a b; do \
		VERSION=$(VERSION) sh scripts/docs.sh "$$out/docs-$$d" || exit 1; \
		VERSION=$(VERSION) sh scripts/packages.sh "$$out/bin" "$$out/docs-$$d" "$$out/$$d" >/dev/null || exit 1; \
	done; \
	n=0; \
	for f in "$$out"/a/*; do \
		cmp "$$f" "$$out/b/$${f##*/}" || exit 1; \
		echo "$${f##*/}: the same bytes twice"; n=$$((n + 1)); \
	done; \
	[ "$$n" -eq 6 ] || { echo "$@: $$n packages, not 6" >&2; exit 1; }; \
	mkdir "$$out/deb" && cd "$$out/deb" && ar x ../a/hardn-linux-amd64.deb || exit 1; \
	want=$$(printf 'Package: hardn\nVersion: $(VERSION)-1\nArchitecture: amd64\n'); \
	got=$$(tar -xzOf control.tar.gz ./control | grep -E '^(Package|Version|Architecture): '); \
	[ "$$got" = "$$want" ] || { \
		printf '%s: the .deb control file has\n%s\nnot\n%s\n' "$@" "$$got" "$$want" >&2; exit 1; }; \
	tar -xzOf data.tar.gz ./usr/bin/hardn | cmp - ../bin/hardn-linux-amd64 || exit 1; \
	echo "hardn-linux-amd64.deb: hardn $(VERSION)-1, amd64, /usr/bin/hardn the binary built"; \
	list=$$(tar -tzf data.tar.gz); \
	for f in ./usr/share/man/man1/hardn.1.gz ./usr/share/man/man1/hardn-check.1.gz \
		./usr/share/bash-completion/completions/hardn ./usr/share/zsh/vendor-completions/_hardn \
		./usr/share/fish/vendor_completions.d/hardn.fish; do \
		printf '%s\n' "$$list" | grep -qxF "$$f" || { echo "$@: the .deb has no $$f" >&2; exit 1; }; \
	done; \
	echo "hardn-linux-amd64.deb: the man pages and the bash, zsh and fish completions"

# check-man vets and tests the man page generator, cmd/hardn/mangen.go, which
# only a build with -tags mangen has, so that no other step compiles it: the
# pages written through the root command, their sections and flags, the same
# bytes for the same SOURCE_DATE_EPOCH, and mandoc -T lint where mandoc is
# installed (_internal/docs/engineering/release/man-page-and-completions.md,
# unit B). It runs no hardn binary.
check-man:
	@echo "==> $@"
	go vet -tags mangen ./cmd/hardn
	go test -tags mangen -count=1 -run '^(TestManPages|TestGenManDate)$$' ./cmd/hardn

# golden-update (refactor plan P1A, next/p1a-golden) rewrites testdata/golden
# from the current render in every package of the module whose tests use the
# golden harness: pkg/ui's and the dev-only gallery's (next/p1d-lint); review
# the diff and give its reason in the review description. pkg/ui/uitest
# defines -update, and a test binary that does not link uitest fails on the
# unknown flag, so -update goes only to the packages whose test binaries link
# uitest, directly or through another package. go list -test lists each test
# binary as <pkg>.test with all its dependencies; one recompiled for the test
# reads "<path> [<pkg>.test]", whose first word is still the path. pkg/ui's
# packages run first, the others after them: the gallery's tests compare its
# output with pkg/ui's golden files, which one go test of all of them could
# be rewriting while those tests read them. Four goldens write outside
# testdata/golden: pkg/screens/dns's, pkg/screens/backup's,
# pkg/screens/systemdetails' and
# pkg/screens/firewall's TestParity (slices 2, 3, 1 and 4, unit (b2)) also
# rewrite the marked region of their package's testdata/parity.md;
# review those diffs too.
# Its harness, internal/parity, links uitest, so every package whose tests
# use it is among those listed.
UI_PKG = github.com/abbott/hardn/pkg/ui
UITEST_PKG = $(UI_PKG)/uitest

.PHONY: golden-update
golden-update: export GOTOOLCHAIN = local
golden-update: export GOWORK = off
golden-update: export GOFLAGS = $(CHECK_GOFLAGS)
golden-update:
	@echo "==> $@"
	@list=$$(go list -test -f '{{.ImportPath}} {{join .Deps " "}}' ./...) || exit 1; \
	pkgs=$$(printf '%s\n' "$$list" | awk '$$1 ~ /\.test$$/ { for (i = 2; i <= NF; i++) if ($$i == "$(UITEST_PKG)") { sub(/\.test$$/, "", $$1); print $$1; next } }'); \
	[ -n "$$pkgs" ] || { echo "$@: no package's tests use $(UITEST_PKG)" >&2; exit 1; }; \
	ui=$$(printf '%s\n' $$pkgs | awk 'index($$0, "$(UI_PKG)/") == 1'); \
	rest=$$(printf '%s\n' $$pkgs | awk 'index($$0, "$(UI_PKG)/") != 1'); \
	status=0; \
	for p in "$$ui" "$$rest"; do \
		[ -n "$$p" ] || continue; \
		echo go test $$p -update; \
		go test $$p -update || status=1; \
	done; \
	exit $$status

# Container and VM integration tests need a disposable host and never run on a
# development machine. Placeholders until those suites exist.
.PHONY: it-containers it-vm
it-containers it-vm:
	@echo "$@: run on the VM host (see _internal/docs/engineering/refactor)"

# Safety gate (refactor plan P0.4): the first target in this file is `tag`,
# which makes a git tag, so the default goal is `check` instead. `make tag`
# and `make release` work when invoked explicitly; neither pushes (p7-release).
.DEFAULT_GOAL := check
