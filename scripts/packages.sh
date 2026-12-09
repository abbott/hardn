#!/bin/sh
# Builds hardn's Linux packages from binaries already built: a .deb, an .rpm
# and an .apk for each of linux/amd64 and linux/arm64, as nfpm.yaml describes
# them. build.yml runs it for a release; make packages runs it locally.
#
# Usage: VERSION=<x.y.z> sh scripts/packages.sh <bin-dir> <docs-dir> <out-dir>
# <bin-dir> holds hardn-linux-amd64 and hardn-linux-arm64. <docs-dir> holds
# the man pages and completion scripts, as scripts/docs.sh writes them. <out-dir> gets
# hardn-linux-<arch>.deb, .rpm and .apk: the binary's name and the format, so
# a release's assets keep one name from version to version.
# Needs: git and nfpm on PATH.
#
# Every time stamp in a package is HEAD's commit time: nFPM takes it from
# SOURCE_DATE_EPOCH, which is set here, so one in the environment is ignored
# and the same binaries at the same commit give the same bytes.

set -eu

[ "$#" -eq 3 ] || { echo "usage: VERSION=<x.y.z> $0 <bin-dir> <docs-dir> <out-dir>" >&2; exit 2; }
bindir=$1
docsdir=$2
outdir=$3

for t in git nfpm; do
	command -v "$t" >/dev/null 2>&1 || { echo "packages.sh: $t isn't on PATH" >&2; exit 1; }
done

# Checked before it reaches a file's version field: a release's version only.
if ! printf '%s\n' "${VERSION:-}" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+'; then
	echo "packages.sh: VERSION '${VERSION:-}' is not <major>.<minor>.<patch>" >&2
	exit 1
fi

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
epoch=$(git -C "$repo" log -1 --format=%ct HEAD)
case $epoch in
'' | *[!0-9]*) echo "packages.sh: HEAD's commit time '$epoch' is not a number" >&2; exit 1 ;;
esac

bindir=$(CDPATH='' cd -- "$bindir" && pwd)
docsdir=$(CDPATH='' cd -- "$docsdir" && pwd)
for f in man/hardn.1.gz completions/hardn.bash completions/_hardn completions/hardn.fish; do
	[ -f "$docsdir/$f" ] || { echo "packages.sh: $docsdir/$f is missing: run scripts/docs.sh" >&2; exit 1; }
done
mkdir -p "$outdir"
outdir=$(CDPATH='' cd -- "$outdir" && pwd)

# nfpm.yaml's description. An .apk gets the first line alone: its .PKGINFO
# holds one line for each field. An .rpm gets the paragraph alone: the first
# line is its summary, which nfpm.yaml repeats as rpm.summary.
synopsis='Simple, precise hardening for Linux servers'
long="hardn shows a risk level for a host's users, SSH, firewall, kernel settings
and automatic updates, and a menu to change each. It shows what a change
will do before making it, and rolls back a change that could lock you out
unless you confirm it."

tmp=$(mktemp -d "${TMPDIR:-/tmp}/hardn-packages.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

# nfpm.yaml names the binary, the licence, the man pages and the completion
# scripts by their paths from here.
cp "$repo/LICENSE" "$tmp/LICENSE"
cp -R "$docsdir/man" "$docsdir/completions" "$tmp/"
cd "$tmp"
for arch in amd64 arm64; do
	bin=$bindir/hardn-linux-$arch
	[ -f "$bin" ] || { echo "packages.sh: $bin is missing" >&2; exit 1; }
	cp "$bin" hardn
	for fmt in deb rpm apk; do
		case $fmt in
		apk) desc=$synopsis ;;
		rpm) desc=$long ;;
		*) desc="$synopsis
$long" ;;
		esac
		SOURCE_DATE_EPOCH=$epoch GOARCH=$arch VERSION=$VERSION DESCRIPTION=$desc \
			nfpm package --config "$repo/nfpm.yaml" --packager "$fmt" \
			--target "$outdir/hardn-linux-$arch.$fmt"
	done
done
