#!/bin/sh
# Builds one of hardn's signed package repositories, as static files to serve
# over HTTPS, from release packages that scripts/packages.sh built.
#
# Usage: sh scripts/repo.sh apt|rpm|apk <pkg-dir> <out-dir>
# <pkg-dir> is searched at every depth for *.deb, *.rpm or *.apk, so it can
# hold one directory for each release. <out-dir> gets apt/, rpm/ or apk/:
#
#   apt/hardn.asc                               the OpenPGP public key
#   apt/dists/stable/{InRelease,Release,Release.gpg}
#   apt/dists/stable/main/binary-<arch>/Packages[.gz]
#   apt/pool/main/h/hardn/hardn_<version>_<arch>.deb
#
#   rpm/hardn.asc                               the same public key
#   rpm/hardn-<version>-<release>.<arch>.rpm    signed here
#   rpm/repodata/                               repomd.xml and repomd.xml.asc
#
#   apk/hardn.rsa.pub                           the RSA public key
#   apk/<arch>/hardn-<version>.apk              signed here
#   apk/<arch>/APKINDEX.tar.gz                  signed
#
# Each kind runs on its own family, with that family's own tools:
#   apt: Debian or Ubuntu, with apt-ftparchive (apt-utils), dpkg-deb and gpg
#   rpm: a RHEL-family host, with createrepo_c, rpmsign (rpm-sign) and gpg
#   apk: Alpine, with abuild-sign (abuild), apk, openssl and python3
#
# Keys, which this script reads and never writes:
#   apt, rpm: HARDN_GPG_KEY, the signing key's fingerprint; its secret key is
#             in gpg's keyring (GNUPGHOME).
#   apk:      HARDN_APK_KEY, the path of the RSA private key, as PEM.
#
# A .deb is not signed itself: apt checks it against InRelease. An .rpm and an
# .apk carry their own signature, so the ones here differ from a release's
# assets by that signature and nothing else.

set -eu

usage() {
	echo "usage: $0 apt|rpm|apk <pkg-dir> <out-dir>" >&2
	exit 2
}

[ "$#" -eq 3 ] || usage
kind=$1
pkgdir=$(CDPATH='' cd -- "$2" && pwd)
mkdir -p "$3"
outdir=$(CDPATH='' cd -- "$3" && pwd)

die() {
	echo "repo.sh: $*" >&2
	exit 1
}

need() {
	for t in "$@"; do
		command -v "$t" >/dev/null 2>&1 || die "$t isn't on PATH"
	done
}

tmp=$(mktemp -d "${TMPDIR:-/tmp}/hardn-repo.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

# The packages of one format under <pkg-dir>, one path a line, in a file: a
# repository of none is an error, not an empty repository.
find_packages() {
	find "$pkgdir" -type f -name "*.$1" | LC_ALL=C sort >"$tmp/list"
	[ -s "$tmp/list" ] || die "no .$1 under $pkgdir"
}

gpg_key() {
	[ -n "${HARDN_GPG_KEY:-}" ] || die "HARDN_GPG_KEY is not set"
	gpg --batch --list-secret-keys "$HARDN_GPG_KEY" >/dev/null 2>&1 ||
		die "gpg has no secret key for $HARDN_GPG_KEY"
}

repo_apt() {
	need apt-ftparchive dpkg-deb gpg gzip
	gpg_key
	find_packages deb
	root=$outdir/apt
	rm -rf "$root"
	pool=$root/pool/main/h/hardn
	mkdir -p "$pool"
	arches=
	while IFS= read -r f; do
		v=$(dpkg-deb -f "$f" Version)
		a=$(dpkg-deb -f "$f" Architecture)
		[ "$(dpkg-deb -f "$f" Package)" = hardn ] || die "$f is not a hardn package"
		[ ! -e "$pool/hardn_${v}_$a.deb" ] || die "two packages are hardn $v $a"
		cp "$f" "$pool/hardn_${v}_$a.deb"
		case " $arches " in *" $a "*) ;; *) arches="${arches:+$arches }$a" ;; esac
	done <"$tmp/list"

	cd "$root"
	for a in $arches; do
		d=dists/stable/main/binary-$a
		mkdir -p "$d"
		apt-ftparchive --arch "$a" packages pool >"$d/Packages"
		[ -s "$d/Packages" ] || die "no package for $a"
		gzip -9nk "$d/Packages"
	done
	apt-ftparchive \
		-o APT::FTPArchive::Release::Origin=hardn \
		-o APT::FTPArchive::Release::Label=hardn \
		-o APT::FTPArchive::Release::Suite=stable \
		-o APT::FTPArchive::Release::Codename=stable \
		-o "APT::FTPArchive::Release::Architectures=$arches" \
		-o APT::FTPArchive::Release::Components=main \
		release dists/stable >"$tmp/Release"
	mv "$tmp/Release" dists/stable/Release
	gpg --batch --yes --local-user "$HARDN_GPG_KEY" --digest-algo SHA512 \
		--clearsign --output dists/stable/InRelease dists/stable/Release
	gpg --batch --yes --local-user "$HARDN_GPG_KEY" --digest-algo SHA512 \
		--armor --detach-sign --output dists/stable/Release.gpg dists/stable/Release
	gpg --batch --armor --export "$HARDN_GPG_KEY" >hardn.asc
}

repo_rpm() {
	need createrepo_c rpm rpmsign gpg
	gpg_key
	find_packages rpm
	root=$outdir/rpm
	rm -rf "$root"
	mkdir -p "$root"
	# The newest creation time among the key and its subkeys.
	made=$(gpg --batch --with-colons --list-keys "$HARDN_GPG_KEY" |
		awk -F: '$1 == "pub" || $1 == "sub" { if ($6 > m) m = $6 } END { print m }')
	case $made in '' | *[!0-9]*) die "can't read the key's creation time" ;; esac
	while IFS= read -r f; do
		[ "$(rpm -qp --qf '%{NAME}' "$f" 2>/dev/null)" = hardn ] || die "$f is not a hardn package"
		n=$(rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm' "$f" 2>/dev/null)
		[ ! -e "$root/$n" ] || die "two packages are $n"
		cp "$f" "$root/$n"
		# The signature's time is the package's build time, or the key's
		# creation if that is later (gpg signs nothing older than its key),
		# so signing a package again gives the same bytes and a published
		# file never changes under a client's cached index.
		t=$(rpm -qp --qf '%{BUILDTIME}' "$f" 2>/dev/null)
		[ "$t" -ge "$made" ] || t=$made
		rpmsign --define "_gpg_name $HARDN_GPG_KEY" --define '_gpg_digest_algo sha512' \
			--define "_gpg_sign_cmd_extra_args --faked-system-time $t!" \
			--addsign "$root/$n" >/dev/null
	done <"$tmp/list"

	# Each package is checked against the key before it is indexed.
	gpg --batch --armor --export "$HARDN_GPG_KEY" >"$root/hardn.asc"
	mkdir "$tmp/rpmdb"
	rpm --dbpath "$tmp/rpmdb" --import "$root/hardn.asc"
	for f in "$root"/*.rpm; do
		rpm --dbpath "$tmp/rpmdb" -K "$f" | grep -q 'signatures OK' || die "$f did not verify"
	done

	createrepo_c --quiet "$root"
	gpg --batch --yes --local-user "$HARDN_GPG_KEY" --digest-algo SHA512 \
		--armor --detach-sign --output "$root/repodata/repomd.xml.asc" "$root/repodata/repomd.xml"
}

# Writes an .apk's two gzip members, the control and the data segment, to
# <dir>/control.tar.gz and <dir>/data.tar.gz: apk signs the first alone. Prints
# the time stamp of the control segment's first entry, the package's build
# time (nFPM writes no builddate).
apk_split() {
	python3 - "$1" "$2" <<'PY'
import sys, zlib

buf = open(sys.argv[1], "rb").read()
parts = []
while buf:
    d = zlib.decompressobj(31)
    d.decompress(buf)
    if not d.eof:
        sys.exit("repo.sh: %s: a gzip member is cut short" % sys.argv[1])
    parts.append(buf[: len(buf) - len(d.unused_data)])
    buf = d.unused_data
if len(parts) != 2:
    sys.exit("repo.sh: %s has %d segments, not an unsigned package's 2" % (sys.argv[1], len(parts)))
for name, part in zip(("control.tar.gz", "data.tar.gz"), parts):
    open("%s/%s" % (sys.argv[2], name), "wb").write(part)
print(int(zlib.decompress(parts[0], 31)[136:147], 8))
PY
}

repo_apk() {
	need abuild-sign apk openssl python3 tar
	[ -n "${HARDN_APK_KEY:-}" ] || die "HARDN_APK_KEY is not set"
	[ -r "$HARDN_APK_KEY" ] || die "can't read $HARDN_APK_KEY"
	find_packages apk
	root=$outdir/apk
	rm -rf "$root"
	mkdir -p "$root"
	# The name apk looks for in /etc/apk/keys: it is in every signature.
	pub=$root/hardn.rsa.pub
	openssl rsa -in "$HARDN_APK_KEY" -pubout -out "$pub" 2>/dev/null ||
		die "$HARDN_APK_KEY is not an RSA private key"

	while IFS= read -r f; do
		info=$(tar -xzOf "$f" .PKGINFO 2>/dev/null)
		field() { printf '%s\n' "$info" | sed -n "s/^$1 = //p"; }
		[ "$(field pkgname)" = hardn ] || die "$f is not a hardn package"
		a=$(field arch)
		n=hardn-$(field pkgver).apk
		mkdir -p "$root/$a"
		[ ! -e "$root/$a/$n" ] || die "two packages are $a/$n"
		rm -rf "$tmp/seg"
		mkdir "$tmp/seg"
		# The package's build time on the signature's entry, so signing a
		# package again gives the same bytes and a published file never
		# changes under a client's cached index.
		t=$(apk_split "$f" "$tmp/seg")
		case $t in '' | *[!0-9]*) die "can't read $f's build time" ;; esac
		SOURCE_DATE_EPOCH=$t \
			abuild-sign -q -t RSA256 -k "$HARDN_APK_KEY" -p "$pub" "$tmp/seg/control.tar.gz"
		cat "$tmp/seg/control.tar.gz" "$tmp/seg/data.tar.gz" >"$root/$a/$n"
	done <"$tmp/list"

	mkdir "$tmp/keys"
	cp "$pub" "$tmp/keys/"
	for d in "$root"/*/; do
		d=${d%/}
		apk verify --keys-dir "$tmp/keys" "$d"/*.apk >/dev/null || die "a package in $d did not verify"
		(cd "$d" && apk index --keys-dir "$tmp/keys" --rewrite-arch "${d##*/}" \
			--description hardn --output APKINDEX.tar.gz ./*.apk) >/dev/null 2>"$tmp/index.err" ||
			{ cat "$tmp/index.err" >&2; die "apk index failed in $d"; }
		abuild-sign -q -t RSA256 -k "$HARDN_APK_KEY" -p "$pub" "$d/APKINDEX.tar.gz"
	done
}

case $kind in
apt) repo_apt ;;
rpm) repo_rpm ;;
apk) repo_apk ;;
*) usage ;;
esac
echo "repo.sh: built $outdir/$kind"
