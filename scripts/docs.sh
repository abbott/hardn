#!/bin/sh
# Writes what the Linux packages ship beside the binary: the man pages and
# the shell completion scripts. build.yml's docs job runs it for a release;
# make packages and make check-packages run it locally.
#
# Usage: VERSION=<x.y.z> sh scripts/docs.sh <out-dir>
# <out-dir> gets man/hardn.1.gz, man/hardn-check.1.gz and the other pages
# (hardn gen-man), and completions/hardn.bash, completions/_hardn and
# completions/hardn.fish (hardn completion).
# Needs: go, git and gzip on PATH.
#
# It builds hardn for this machine with -tags mangen, the one build that has
# gen-man, and runs it twice: gen-man and completion read nothing and write
# only their output. The pages are dated HEAD's commit time and gzipped with
# no name or time stamp, so the same commit gives the same bytes.

set -eu

[ "$#" -eq 1 ] || { echo "usage: VERSION=<x.y.z> $0 <out-dir>" >&2; exit 2; }
outdir=$1

for t in go git gzip; do
	command -v "$t" >/dev/null 2>&1 || { echo "docs.sh: $t isn't on PATH" >&2; exit 1; }
done

# Checked before it reaches the pages' header: a release's version only.
if ! printf '%s\n' "${VERSION:-}" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+'; then
	echo "docs.sh: VERSION '${VERSION:-}' is not <major>.<minor>.<patch>" >&2
	exit 1
fi

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
epoch=$(git -C "$repo" log -1 --format=%ct HEAD)
case $epoch in
'' | *[!0-9]*) echo "docs.sh: HEAD's commit time '$epoch' is not a number" >&2; exit 1 ;;
esac

mkdir -p "$outdir/man" "$outdir/completions"
outdir=$(CDPATH='' cd -- "$outdir" && pwd)

tmp=$(mktemp -d "${TMPDIR:-/tmp}/hardn-docs.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

(cd "$repo" && CGO_ENABLED=0 go build -trimpath -tags 'netgo mangen' \
	-ldflags "-X main.Version=$VERSION" -o "$tmp/hardn" ./cmd/hardn)

SOURCE_DATE_EPOCH=$epoch "$tmp/hardn" gen-man "$tmp/man"
n=0
for f in "$tmp"/man/*.1; do
	gzip -9 -n -c "$f" >"$outdir/man/${f##*/}.gz"
	n=$((n + 1))
done
[ "$n" -gt 0 ] || { echo "docs.sh: hardn gen-man wrote no page" >&2; exit 1; }

"$tmp/hardn" completion bash >"$outdir/completions/hardn.bash"
"$tmp/hardn" completion zsh >"$outdir/completions/_hardn"
"$tmp/hardn" completion fish >"$outdir/completions/hardn.fish"
