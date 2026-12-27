#!/bin/sh
# SPDX-FileCopyrightText: 2026 <UNVEILR LEGAL ENTITY>
# SPDX-License-Identifier: AGPL-3.0-only
#
# Runs every command in docs/quickstart.md, in order, against an installed
# unveilr and checks each exit code and verdict. It works in a new temporary
# directory with its own HOME, so it never reads or changes your policies,
# evidence or projects. Nothing it runs uses the network.
#
#   scripts/activation-quickstart.sh                 the unveilr on PATH
#   scripts/activation-quickstart.sh ./bin/unveilr   a specific binary
#
# Exit 0 means the whole quickstart completed, including verified protection
# and rollback. Any other exit names the step that did not behave as documented.
set -u

bin=${1:-unveilr}
case "$bin" in
  */*) bin=$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin") ;;
  *) bin=$(command -v "$bin") || { echo "unveilr is not on PATH" >&2; exit 2; } ;;
esac
[ -x "$bin" ] || { echo "not executable: $bin" >&2; exit 2; }

work=$(mktemp -d "${TMPDIR:-/tmp}/unveilr-quickstart.XXXXXX")
mkdir -p "$work/home"
export HOME="$work/home"
unset UNVEILR_API_TOKEN UNVEILR_POLICY_PATHS UNVEILR_EVIDENCE_PATH UNVEILR_RUNTIME_DIR UNVEILR_SAAS_URL
cd "$work" || exit 2
out="$work/step.out"
steps=0
started=$(date +%s)

# step EXPECTED_EXIT [TEXT] -- COMMAND...: run one documented command.
step() {
  want=$1
  shift
  text=""
  if [ "$1" != "--" ]; then
    text=$1
    shift
  fi
  shift
  steps=$((steps + 1))
  t0=$(date +%s)
  "$@" >"$out" 2>&1
  got=$?
  t1=$(date +%s)
  shown=$(echo "$*" | sed "s#$bin#unveilr#")
  if [ "$got" -ne "$want" ]; then
    cat "$out"
    echo "FAIL step $steps: \"$shown\" exited $got, the quickstart says $want" >&2
    exit 1
  fi
  if [ -n "$text" ] && ! grep -q "$text" "$out"; then
    cat "$out"
    echo "FAIL step $steps: \"$shown\" did not print \"$text\"" >&2
    exit 1
  fi
  echo "ok  $((t1 - t0))s  exit $got  $shown"
}

step 0 "unveilr" -- "$bin" version
step 0 "Created a synthetic fixture project" -- "$bin" fixture init demo
step 0 "UVR-1206" -- "$bin" repo scan demo
step 1 "UVR-1206" -- "$bin" repo scan demo --fail-on medium
step 0 "BASELINE_RECORDED" -- "$bin" verify demo --baseline
step 0 "Protection preview pv_" -- "$bin" protect preview demo
preview=$(sed -n 's/^Protection preview \(pv_[0-9a-f]*\).*/\1/p' "$out")
[ -n "$preview" ] || { echo "FAIL: no preview id" >&2; exit 1; }
step 5 "pass --yes" -- "$bin" protect apply demo --preview "$preview"
step 0 "APPLIED_NOT_VERIFIED" -- "$bin" protect apply demo --preview "$preview" --yes
step 0 "No findings" -- "$bin" repo scan demo --fail-on medium
step 0 "VERIFICATION_PASSED" -- "$bin" verify demo
step 0 "IMPROVED" -- "$bin" verify compare demo
step 0 "VERIFIED" -- "$bin" evidence verify
step 0 "unveilr-verify" -- "$bin" evidence list
step 5 "pass --yes" -- "$bin" protect rollback demo
step 0 "RESTORED" -- "$bin" protect rollback demo --yes
step 1 "VERIFICATION_FAILED" -- "$bin" verify demo
step 0 "UVR-1206" -- "$bin" repo scan demo

echo "quickstart completed: $steps steps in $(($(date +%s) - started))s ($work)"
