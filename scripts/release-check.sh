#!/bin/sh
# SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
# SPDX-License-Identifier: AGPL-3.0-only
#
# Fails while anything that would embarrass or mislead a user is still in the tree.
#
#   scripts/release-check.sh 0.9.0-rc.2
set -eu
cd "$(dirname "$0")/.."

version=${1:-}
if [ -z "$version" ]; then
  echo "usage: scripts/release-check.sh VERSION" >&2
  exit 2
fi
bad=0
problem() {
  echo "release-check: $*" >&2
  bad=1
}

# This script and set-owner.sh name the placeholders in order to find them.
left=$(git grep -lE '<(UNVEILR LEGAL ENTITY|[A-Z ]*CONTACT)>' -- . ':!scripts/release-check.sh' ':!scripts/set-owner.sh' | wc -l | tr -d ' ')
[ "$left" = 0 ] || problem "$left file(s) still hold a placeholder name or contact; run scripts/set-owner.sh"
grep -q "^## $version\$" CHANGELOG.md || problem "CHANGELOG.md has no '## $version' section"
[ -z "$(git status --porcelain)" ] || problem "the working tree has uncommitted changes"

[ "$bad" = 0 ] || exit 1
echo "release-check: ok for $version"
