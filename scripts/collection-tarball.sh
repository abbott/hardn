#!/bin/sh
# Builds the hardn.linux collection's release asset, hardn-ansible.tar.gz,
# from HEAD's commit, byte-reproducibly (_internal/docs/engineering/engine/design-ansible.md §4.4).
# build.yml runs it for a release; make collection runs it locally.
#
# Usage: sh scripts/collection-tarball.sh <out-file>
# Needs: git, ansible-galaxy and python3 on PATH. Every file is stamped with
# HEAD's commit time; SOURCE_DATE_EPOCH in the environment is ignored, so a
# shell that exports one still gets the release's bytes.
#
# ansible-galaxy collection build alone gives new bytes on every run (2.21.6,
# galaxy/collection/__init__.py): MANIFEST.json and FILES.json get the clock
# as their mtime, every other file keeps its own, the gzip header holds the
# clock, and files are listed in os.listdir order, which is the filesystem's.
# So its tarball is re-packed with Python's tarfile: FILES.json's list and the
# members sorted by name (MANIFEST.json and FILES.json first, as
# ansible-galaxy puts them), MANIFEST.json's checksum of FILES.json updated,
# every mtime HEAD's commit time, and a gzip header with that time and no file
# name. Modes, owners and contents are ansible-galaxy's. The collection comes
# from git archive, so files git does not track are never in it.

set -eu

[ "$#" -eq 1 ] || { echo "usage: $0 <out-file>" >&2; exit 2; }
out=$1

for t in git ansible-galaxy python3; do
	command -v "$t" >/dev/null 2>&1 || { echo "collection-tarball.sh: $t isn't on PATH" >&2; exit 1; }
done

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
epoch=$(git -C "$repo" log -1 --format=%ct HEAD)
case $epoch in
'' | *[!0-9]*) echo "collection-tarball.sh: HEAD's commit time '$epoch' is not a number" >&2; exit 1 ;;
esac

tmp=$(mktemp -d "${TMPDIR:-/tmp}/hardn-collection-tarball.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

mkdir "$tmp/src" "$tmp/build"
git -C "$repo" archive --format=tar HEAD ansible_collections/hardn/linux | tar -xf - -C "$tmp/src"
ANSIBLE_HOME=$tmp/ansible ansible-galaxy collection build \
	"$tmp/src/ansible_collections/hardn/linux" --output-path "$tmp/build"
set -- "$tmp"/build/hardn-linux-*.tar.gz
if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
	echo "collection-tarball.sh: ansible-galaxy built no hardn-linux-*.tar.gz" >&2
	exit 1
fi

python3 -I - "$1" "$tmp/out.tar.gz" "$epoch" <<'PY'
import gzip, hashlib, io, json, sys, tarfile

src, dst, epoch = sys.argv[1], sys.argv[2], int(sys.argv[3])
with tarfile.open(src, "r:gz") as t:
    members = [(m, t.extractfile(m).read() if m.isfile() else None) for m in t.getmembers()]
data = {m.name: b for m, b in members}

files = json.loads(data["FILES.json"])
files["files"].sort(key=lambda f: f["name"])
data["FILES.json"] = json.dumps(files, indent=True).encode()
manifest = json.loads(data["MANIFEST.json"])
manifest["file_manifest_file"]["chksum_sha256"] = hashlib.sha256(data["FILES.json"]).hexdigest()
data["MANIFEST.json"] = json.dumps(manifest, indent=True).encode()

first = {"MANIFEST.json": 0, "FILES.json": 1}
members.sort(key=lambda mb: (first.get(mb[0].name, 2), mb[0].name))
with open(dst, "wb") as f, gzip.GzipFile(filename="", mode="wb", fileobj=f, mtime=epoch) as z, \
        tarfile.open(fileobj=z, mode="w", format=tarfile.PAX_FORMAT) as t:
    for m, _ in members:
        n = tarfile.TarInfo(m.name)
        n.type, n.mode, n.linkname, n.mtime = m.type, m.mode, m.linkname, epoch
        n.uid = n.gid = 0
        n.uname = n.gname = ""
        b = data[m.name]
        if b is None:
            t.addfile(n)
        else:
            n.size = len(b)
            t.addfile(n, io.BytesIO(b))
PY

mv "$tmp/out.tar.gz" "$out"
echo "collection-tarball.sh: wrote $out (mtime $epoch, HEAD's commit time)"
