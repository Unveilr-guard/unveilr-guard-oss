#!/bin/sh
# SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
# SPDX-License-Identifier: AGPL-3.0-only
#
# Installs unveilr from a release archive you already downloaded, after
# checking it against SHA256SUMS. It downloads nothing, and nothing from the
# archive runs before its checksum matches.
#
#   ./install.sh unveilr_<version>_<os>_<arch>.tar.gz SHA256SUMS [DIR]
#
# DIR defaults to /usr/local/bin. To build from source instead: make build.
# To uninstall: delete DIR/unveilr. Local state is in ~/.unveilr; roll back any
# protection (unveilr protect rollback) before deleting it.
set -eu

fail() {
  echo "install: $*" >&2
  exit 1
}

if [ $# -lt 2 ] || [ $# -gt 3 ]; then
  echo "usage: ./install.sh unveilr_<version>_<os>_<arch>.tar.gz SHA256SUMS [DIR]" >&2
  exit 2
fi
archive=$1
sums=$2
dest=${3:-/usr/local/bin}

[ -f "$archive" ] || fail "no archive at $archive"
[ -f "$sums" ] || fail "no checksum file at $sums"
name=$(basename "$archive")
case "$name" in
  unveilr_*_*_*.tar.gz) ;;
  *) fail "$name is not an unveilr release archive name (unveilr_<version>_<os>_<arch>.tar.gz)" ;;
esac

expected=$(awk -v n="$name" '$2 == n || $2 == "*"n { print $1 }' "$sums")
[ -n "$expected" ] || fail "$name is not listed in $sums"
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$archive" | awk '{ print $1 }')
elif command -v shasum >/dev/null 2>&1; then
  actual=$(shasum -a 256 "$archive" | awk '{ print $1 }')
else
  fail "sha256sum or shasum is required to check the archive"
fi
[ "$actual" = "$expected" ] || fail "checksum mismatch for $name: $sums says $expected, the file is $actual. Nothing was installed."

tmp=$(mktemp -d "${TMPDIR:-/tmp}/unveilr-install.XXXXXX")
cleanup() { [ -n "$tmp" ] && [ -d "$tmp" ] && rm -rf "$tmp"; }
trap cleanup EXIT
tar -xzf "$archive" -C "$tmp"
bin="$tmp/${name%.tar.gz}/unveilr"
[ -f "$bin" ] || fail "$name does not contain ${name%.tar.gz}/unveilr"
version=$("$bin" version 2>&1) || fail "the binary in $name does not run on this machine: $version"

mkdir -p "$dest" || fail "cannot create $dest"
cp "$bin" "$dest/unveilr.new" || fail "cannot write to $dest (try a directory you own, or sudo)"
chmod 0755 "$dest/unveilr.new"
mv "$dest/unveilr.new" "$dest/unveilr"
echo "Installed $version at $dest/unveilr"
echo "Check it: $dest/unveilr version"
echo "Uninstall: delete $dest/unveilr"
