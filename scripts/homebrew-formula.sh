#!/bin/sh
# SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
# SPDX-License-Identifier: AGPL-3.0-only
#
# Prints a Homebrew formula for published archives. It changes and publishes nothing.
#
#   scripts/homebrew-formula.sh 0.9.0-rc.2 dist/SHA256SUMS > unveilr.rb
set -eu

if [ $# -ne 2 ]; then
  echo "usage: scripts/homebrew-formula.sh VERSION SHA256SUMS" >&2
  exit 2
fi
version=$1
sums=$2
base="https://github.com/Unveilr-guard/unveilr-guard-oss/releases/download/v$version"

arm() {
  name="unveilr_${version}_$1.tar.gz"
  sum=$(awk -v n="$name" '$2 == n { print $1 }' "$sums")
  if [ -z "$sum" ]; then
    echo "homebrew-formula: $name is not listed in $sums" >&2
    exit 1
  fi
  printf '      url "%s/%s"\n      sha256 "%s"\n' "$base" "$name" "$sum"
}

darwin_arm=$(arm darwin_arm64)
darwin_intel=$(arm darwin_amd64)
linux_arm=$(arm linux_arm64)
linux_intel=$(arm linux_amd64)

cat <<FORMULA
class Unveilr < Formula
  desc "Block destructive commands and credential reads by AI coding agents"
  homepage "https://github.com/Unveilr-guard/unveilr-guard-oss"
  version "$version"
  license "AGPL-3.0-only"

  on_macos do
    on_arm do
$darwin_arm
    end
    on_intel do
$darwin_intel
    end
  end

  on_linux do
    on_arm do
$linux_arm
    end
    on_intel do
$linux_intel
    end
  end

  def install
    bin.install "unveilr"
  end

  def caveats
    <<~EOS
      To protect Claude Code:
        unveilr setup
      Before you uninstall, remove its hook:
        unveilr runtime uninstall
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/unveilr version")
  end
end
FORMULA
