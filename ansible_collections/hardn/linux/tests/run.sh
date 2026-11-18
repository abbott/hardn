#!/bin/sh
# Runs the hardn.linux collection's tests from any directory. Needs only
# ansible-playbook on PATH. tests/fake-hardn stands in for hardn: nothing
# here needs root or changes the host. Exits non-zero if anything fails.
set -eu

tests=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH='' cd -- "$tests/../../../.." && pwd)

if ! command -v ansible-playbook >/dev/null 2>&1; then
	echo "run.sh: ansible-playbook isn't on PATH" >&2
	exit 1
fi

# Each Document but the hand-* ones is a copy of a golden and must match
# cmd/hardn/testdata/json/<same name>, which must exist.
status=0
for doc in "$tests"/documents/*.json; do
	name=$(basename -- "$doc")
	case $name in hand-*) continue ;; esac
	golden=$root/cmd/hardn/testdata/json/$name
	if [ ! -f "$golden" ]; then
		echo "run.sh: tests/documents/$name has no golden cmd/hardn/testdata/json/$name: remove it, or name it hand-*" >&2
		status=1
	elif ! cmp -s "$doc" "$golden"; then
		echo "run.sh: tests/documents/$name differs from cmd/hardn/testdata/json/$name: copy it again" >&2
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
export ANSIBLE_CONFIG ANSIBLE_COLLECTIONS_PATH ANSIBLE_HOME HARDN_TEST_TMP

play() {
	echo "run.sh: ansible-playbook $*"
	if ! ansible-playbook "$@"; then
		status=1
	fi
}

play "$tests/apply.yml"
play --check --diff "$tests/check.yml"
play --diff "$tests/diff.yml"

if [ "$status" -ne 0 ]; then
	echo "run.sh: FAILED" >&2
	exit 1
fi
echo "run.sh: all passed"
