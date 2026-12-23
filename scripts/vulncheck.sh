#!/usr/bin/env bash
# Known vulnerabilities that narc's code can reach, in the Go version releases
# are built with and in the libraries. Exits non-zero when there is one.
#
#   scripts/vulncheck.sh
#
# It is not part of the gate: the answer changes when someone publishes a
# vulnerability, not when the code does. CI asks weekly and before a release.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# The scan judges the standard library of the Go it runs with. A newer local Go
# hid 20 vulnerabilities that the release build had, so use the one go.mod names.
toolchain=$(sed -n 's/^toolchain //p' go.mod)
[ -n "$toolchain" ] || { echo "vulncheck: go.mod names no toolchain" >&2; exit 1; }
export GOTOOLCHAIN=$toolchain

echo "scanning with $toolchain"
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
