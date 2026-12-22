#!/bin/sh
# Prints a release's body: docs/releases/<tag>.md with its relative links made
# absolute at the tag, https://github.com/abbott/hardn/blob/<tag>/docs/...
# They work in the repository, but on the release page GitHub resolves
# ../install.md to /blob/install.md, a 404. release.yml runs it for a
# release; make check-install runs it on the makefile's VERSION.
#
# Usage: sh scripts/release-notes.sh <tag> [<dir>]
# <dir> is the checkout that holds the notes and the files they link to: this
# one unless given. In release.yml that is the tagged commit.
# Needs: python3 on PATH.
#
# It rewrites the target of every Markdown link, [text](target) and
# [label]: target, in code samples too, and leaves links with a scheme and
# in-page anchors (#section) as they are. A link whose file isn't in <dir> is
# an error: it is named, nothing is printed, and the exit status is 1.

set -eu

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
	echo "usage: $0 <tag> [<dir>]" >&2
	exit 2
fi
tag=$1

command -v python3 >/dev/null 2>&1 || { echo "release-notes.sh: python3 isn't on PATH" >&2; exit 1; }

# Checked before it reaches a file name or a URL: a release's tag only.
if ! printf '%s\n' "$tag" | grep -Eqx 'v[0-9]+\.[0-9]+\.[0-9]+'; then
	echo "release-notes.sh: tag '$tag' is not v<major>.<minor>.<patch>" >&2
	exit 2
fi

dir=${2:-$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)}
[ -s "$dir/docs/releases/$tag.md" ] || {
	echo "release-notes.sh: docs/releases/$tag.md is missing or empty" >&2
	exit 1
}

python3 -I - "$tag" "$dir" <<'PY'
import os, posixpath, re, sys

tag, root = sys.argv[1], sys.argv[2]
folder = "docs/releases"
name = f"{folder}/{tag}.md"
with open(os.path.join(root, name), "rb") as f:
    text = f.read().decode()

errors = []


def absolute(m):
    before, target = m.groups()
    if re.match(r"#|//|[A-Za-z][A-Za-z0-9+.-]*:", target):
        return m[0]
    path = re.split(r"[?#]", target)[0]
    # A leading / is the repository's root, as GitHub reads it in a file.
    file = path.lstrip("/") if path.startswith("/") else posixpath.join(folder, path)
    file = posixpath.normpath(file)
    if file.startswith("..") or not os.path.exists(os.path.join(root, file)):
        line = text.count("\n", 0, m.start(2)) + 1
        errors.append(f"release-notes.sh: {name}:{line}: {target}: no {file} at {tag}")
    return f"{before}https://github.com/abbott/hardn/blob/{tag}/{file}{target[len(path):]}"


# The text before a target, then the target: ](target, ](<target>, or, at the
# start of a line, [label]: target. A footnote, [^1]: text, is not a link.
link = re.compile(r"(\]\(\s*<?|^ {0,3}\[[^\]^][^\]]*\]:[ \t]*<?)([^\s)>]+)", re.M)
text = link.sub(absolute, text)
if errors:
    sys.exit("\n".join(errors))
sys.stdout.buffer.write(text.encode())
PY
