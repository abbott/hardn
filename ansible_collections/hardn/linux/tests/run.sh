#!/bin/sh
# Runs the hardn.linux collection's tests from any directory. Needs
# ansible-core (ansible-playbook, ansible-galaxy), git and python3 on PATH,
# and a git checkout. tests/fake-hardn stands in for hardn: nothing
# here needs root or changes the host. Exits non-zero if anything fails.
set -eu

tests=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$tests/../../../.." && pwd)

if ! command -v ansible-playbook >/dev/null 2>&1; then
	echo "run.sh: ansible-playbook isn't on PATH" >&2
	exit 1
fi

# Each Document but the hand-* ones is a copy of a golden and must match
# it: output-<name> pkg/output/testdata/json/<name>, any other
# cmd/hardn/testdata/json/<same name>. The golden must exist.
status=0
for doc in "$tests"/documents/*.json; do
	name=$(basename -- "$doc")
	case $name in
	hand-*) continue ;;
	output-*) golden=pkg/output/testdata/json/${name#output-} ;;
	*) golden=cmd/hardn/testdata/json/$name ;;
	esac
	if [ ! -f "$root/$golden" ]; then
		echo "run.sh: tests/documents/$name has no golden $golden: remove it, or name it hand-*" >&2
		status=1
	elif ! cmp -s "$doc" "$root/$golden"; then
		echo "run.sh: tests/documents/$name differs from $golden: copy it again" >&2
		status=1
	fi
done
if [ "$status" -ne 0 ]; then
	exit 1
fi

# Keep the user's own Ansible settings out.
for name in $(env | sed -n 's/^\(ANSIBLE_[A-Za-z0-9_]*\)=.*/\1/p'); do
	unset "$name"
done

tmp=$(mktemp -d "${TMPDIR:-/tmp}/hardn-collection.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

ANSIBLE_CONFIG=$tests/ansible.cfg
ANSIBLE_COLLECTIONS_PATH=$root
ANSIBLE_HOME=$tmp/ansible
HARDN_TEST_TMP=$tmp
# report.yml runs ansible-playbook itself, once per case.
HARDN_TEST_PLAYBOOK=$(command -v ansible-playbook)
export ANSIBLE_CONFIG ANSIBLE_COLLECTIONS_PATH ANSIBLE_HOME HARDN_TEST_TMP HARDN_TEST_PLAYBOOK

play() {
	echo "run.sh: ansible-playbook $*"
	if ! ansible-playbook "$@"; then
		status=1
	fi
}

play "$tests/apply.yml"
play --check --diff "$tests/check.yml"
play --diff "$tests/diff.yml"
play "$tests/drift.yml"
play --check "$tests/drift.yml"
play "$tests/report.yml"

# The release tarball, built twice from HEAD by scripts/collection-tarball.sh
# as build.yml builds it: the same bytes, the same tar once decompressed (the
# comparison that doesn't depend on zlib), and it installs, under its release
# name, with every checksum ansible-galaxy keeps.
echo "run.sh: the release tarball, built twice from HEAD"
mkdir "$tmp/a" "$tmp/b"
tarball=$tmp/a/hardn-ansible.tar.gz
if ! sh "$root/scripts/collection-tarball.sh" "$tarball" ||
	! sh "$root/scripts/collection-tarball.sh" "$tmp/b/hardn-ansible.tar.gz"; then
	status=1
elif ! cmp "$tarball" "$tmp/b/hardn-ansible.tar.gz"; then
	echo "run.sh: two builds of the release tarball differ" >&2
	status=1
elif ! gzip -dc "$tarball" >"$tmp/a/hardn-ansible.tar" ||
	! gzip -dc "$tmp/b/hardn-ansible.tar.gz" >"$tmp/b/hardn-ansible.tar" ||
	! cmp "$tmp/a/hardn-ansible.tar" "$tmp/b/hardn-ansible.tar"; then
	echo "run.sh: two builds of the release tarball hold different tars" >&2
	status=1
elif ! ANSIBLE_COLLECTIONS_PATH=$tmp/installed ansible-galaxy collection install "$tarball" -p "$tmp/installed" ||
	! ANSIBLE_COLLECTIONS_PATH=$tmp/installed ansible-galaxy collection verify --offline hardn.linux; then
	echo "run.sh: the release tarball doesn't install" >&2
	status=1
fi

if [ "$status" -ne 0 ]; then
	echo "run.sh: FAILED" >&2
	exit 1
fi
echo "run.sh: all passed"
