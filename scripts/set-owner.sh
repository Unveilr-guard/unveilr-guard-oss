#!/bin/sh
# SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
# SPDX-License-Identifier: AGPL-3.0-only
#
# Replaces the placeholder owner and contacts in every tracked file. Run it once.
#
#   scripts/set-owner.sh "Legal Name" contact@example.com
set -eu
cd "$(dirname "$0")/.."

if [ $# -ne 2 ] || [ -z "$1" ] || [ -z "$2" ]; then
  echo 'usage: scripts/set-owner.sh "Legal Name" contact@example.com' >&2
  exit 2
fi
export OWNER="$1" CONTACT="$2"
git ls-files -z --cached --others --exclude-standard |
  xargs -0 grep -lE '<(UNVEILR LEGAL ENTITY|[A-Z ]*CONTACT)>' |
  grep -vE '^scripts/(set-owner|release-check)\.sh$' |
  while IFS= read -r file; do
    perl -pi -e 's/<UNVEILR LEGAL ENTITY>/$ENV{OWNER}/g; s/<[A-Z ]*CONTACT>/$ENV{CONTACT}/g' "$file"
    echo "$file"
  done | wc -l | awk '{ print "set-owner: changed " $1 " file(s). Review them with git diff." }'
# These two keep their placeholder patterns, so only their own header changes.
perl -pi -e 's/<UNVEILR LEGAL ENTITY>/$ENV{OWNER}/ if /SPDX-FileCopyrightText/' scripts/set-owner.sh scripts/release-check.sh
