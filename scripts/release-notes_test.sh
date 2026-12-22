#!/bin/sh
# Tests release-notes.sh on notes and pages it writes in a temporary
# directory. No network, and nothing is written outside that directory.
# Run from anywhere: sh scripts/release-notes_test.sh. Exits 1 if any case
# fails. make check-install runs it.

set -eu

script=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)/release-notes.sh

work=$(mktemp -d "${TMPDIR:-/tmp}/hardn-release-notes-test.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

# The checkout, and a file beside it.
repo=$work/repo
mkdir -p "$repo/docs/releases" "$repo/docs/reference" "$repo/.github"
echo outside >"$work/outside.md"
for f in docs/install.md docs/reference/output.md docs/releases/v1.1.0.md .github/SUPPORT.md README.md; do
	echo page >"$repo/$f"
done

n=0
failed=0
fail() {
	printf 'FAIL %s\n' "$1"
	failed=$((failed + 1))
}

# run <notes>: the script on v1.2.0's notes, into $work/out, $work/err and $status.
run() {
	n=$((n + 1))
	printf '%s\n' "$1" >"$repo/docs/releases/v1.2.0.md"
	status=0
	sh "$script" v1.2.0 "$repo" >"$work/out" 2>"$work/err" || status=$?
}

# prints <case> <notes> <body>: the notes give exactly that body.
prints() {
	run "$2"
	printf '%s\n' "$3" >"$work/want"
	if [ "$status" -ne 0 ] || ! cmp -s "$work/want" "$work/out" || [ -s "$work/err" ]; then
		fail "$1: exit $status"
		diff "$work/want" "$work/out" || true
		cat "$work/err"
	fi
}

# refuses <case> <notes> <text>...: exit 1, nothing printed, each text in the error.
refuses() {
	what=$1
	run "$2"
	shift 2
	[ "$status" -eq 1 ] || fail "$what: exit $status, not 1"
	[ ! -s "$work/out" ] || fail "$what: it printed a body"
	for text in "$@"; do
		grep -qF -- "$text" "$work/err" || {
			fail "$what: the error doesn't say: $text"
			cat "$work/err"
		}
	done
}

at=https://github.com/abbott/hardn/blob/v1.2.0

prints 'a page' '[a](../install.md).' "[a]($at/docs/install.md)."
prints 'a page and an anchor' '[a](../install.md#from-the-repository)' "[a]($at/docs/install.md#from-the-repository)"
prints 'a page in a folder' '[a](../reference/output.md)' "[a]($at/docs/reference/output.md)"
prints "another release's notes" '[a](v1.1.0.md), [b](./v1.1.0.md#fixed)' \
	"[a]($at/docs/releases/v1.1.0.md), [b]($at/docs/releases/v1.1.0.md#fixed)"
prints 'a file outside docs' '[a](../../.github/SUPPORT.md)' "[a]($at/.github/SUPPORT.md)"
prints "a path from the repository's root" '[a](/README.md)' "[a]($at/README.md)"
prints 'a folder' '[a](../reference/)' "[a]($at/docs/reference)"
# shellcheck disable=SC2016 # the backquotes are Markdown's
prints 'several on a line, with code and a title' \
	'- **x**: [`hardn`](../install.md), [b](../reference/output.md "Output") and (c).' \
	"- **x**: [\`hardn\`]($at/docs/install.md), [b]($at/docs/reference/output.md \"Output\") and (c)."
prints 'angle brackets' '[a](<../install.md>)' "[a](<$at/docs/install.md>)"
prints 'a link definition' '[a]: ../install.md#x' "[a]: $at/docs/install.md#x"

same='## Added

[a](https://hardn.sh/docs/), [b](http://example.org/../x.md), [c](#added), [d](mailto:a@example.org)
[e]: https://github.com/abbott/hardn/blob/v1.1.0/docs/gone.md
[^1]: ../gone.md is a footnote. Brackets [x] (../gone.md) are not a link.'
prints 'absolute links, anchors and text stay' "$same" "$same"

refuses 'a missing file' 'one

[a](../install.md) [b](../gone.md#x)' 'docs/releases/v1.2.0.md:3: ../gone.md#x: no docs/gone.md at v1.2.0'
refuses 'every missing file is named' '[a](../gone.md)
[b]: v0.0.1.md' 'v1.2.0.md:1: ../gone.md:' 'v1.2.0.md:2: v0.0.1.md: no docs/releases/v0.0.1.md'
refuses 'a path out of the repository' '[a](../../../outside.md)' 'no ../outside.md at v1.2.0'

# usage <case> <status> <argument>...: that exit status, and nothing printed.
usage() {
	what=$1
	want=$2
	shift 2
	n=$((n + 1))
	status=0
	sh "$script" "$@" >"$work/out" 2>/dev/null || status=$?
	[ "$status" -eq "$want" ] || fail "$what: exit $status, not $want"
	[ ! -s "$work/out" ] || fail "$what: it printed a body"
}

usage 'no tag' 2
usage 'a pre-release tag' 2 v1.2.0-rc1 "$repo"
usage 'a tag with a path' 2 ../v1.2.0 "$repo"
usage 'no notes for the tag' 1 v9.9.9 "$repo"
: >"$repo/docs/releases/v1.3.0.md"
usage 'empty notes' 1 v1.3.0 "$repo"

if [ "$failed" -ne 0 ]; then
	echo "release-notes_test.sh: $failed failed"
	exit 1
fi
echo "release-notes_test.sh: $n cases passed"
