#!/bin/sh
# Install from source with an explicit version. This script does not download
# a prebuilt binary and does not pipe a remote archive into a shell.
set -eu
if [ "${1:-}" = "" ]; then
  echo "usage: ./install.sh <version>" >&2
  echo "example: ./install.sh 0.9.0-rc.1" >&2
  exit 2
fi
if ! command -v go >/dev/null 2>&1; then
  echo "go is required" >&2
  exit 1
fi
echo "Installing go.unveilr.ai/guard/cmd/unveilr@${1}"
go install "go.unveilr.ai/guard/cmd/unveilr@${1}"
echo "Installed. Run: unveilr version"
echo "Uninstall: delete the unveilr binary from GOPATH/bin or GOBIN."
