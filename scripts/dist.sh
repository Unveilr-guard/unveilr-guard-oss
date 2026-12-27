#!/bin/sh
# SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
# SPDX-License-Identifier: AGPL-3.0-only
#
# Builds versioned release archives and their checksums into ./dist. It does
# not publish, tag or sign anything.
#
#   scripts/dist.sh 0.9.0-rc.2            every platform CI builds
#   scripts/dist.sh 0.9.0-rc.2 linux/arm64 one platform
set -eu

version=${1:-}
if [ -z "$version" ]; then
  echo "usage: scripts/dist.sh VERSION [GOOS/GOARCH ...]" >&2
  exit 2
fi
shift
targets=${*:-"linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64"}

if command -v sha256sum >/dev/null 2>&1; then
  sum="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
  sum="shasum -a 256"
else
  echo "dist: sha256sum or shasum is required" >&2
  exit 1
fi

# The only module dependency must match go.sum before anything is built.
go mod verify

# bsdtar (macOS) stores extended attributes that GNU tar warns about.
tarflags=""
if tar --version 2>/dev/null | grep -q bsdtar; then
  tarflags="--no-xattrs --no-mac-metadata"
fi
export COPYFILE_DISABLE=1

rm -rf dist
mkdir -p dist
for target in $targets; do
  goos=${target%/*}
  goarch=${target#*/}
  name="unveilr_${version}_${goos}_${goarch}"
  exe="unveilr"
  [ "$goos" = "windows" ] && exe="unveilr.exe"
  mkdir -p "dist/$name"
  CGO_ENABLED=0 GOOS=$goos GOARCH=$goarch go build -trimpath \
    -ldflags "-s -w -X go.unveilr.ai/guard/internal/version.Version=$version" \
    -o "dist/$name/$exe" ./cmd/unveilr
  cp LICENSE README.md "dist/$name/"
  # shellcheck disable=SC2086
  tar $tarflags -C dist -czf "dist/$name.tar.gz" "$name"
  rm -rf "dist/${name:?}"
done
(cd dist && $sum ./*.tar.gz | sed 's# \./# #' > SHA256SUMS)
echo "dist: $(wc -l < dist/SHA256SUMS | tr -d ' ') archive(s) and dist/SHA256SUMS for $version"
