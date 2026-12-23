#!/usr/bin/env bash
# The gate: everything a change has to pass. CI, the release workflow and you all
# run this one file, so "it passed the gate" means the same thing everywhere.
#
#   scripts/gate.sh
#
# The checks that only read or compile run side by side. The tests run after
# them, alone: several measure real time against loopback servers, and a machine
# busy with three cross-builds is how a timing test turns flaky.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

# Only tracked or about-to-be-tracked files: a worktree or a scratch folder
# inside the checkout is not part of the change.
go_files() { git ls-files --cached --others --exclude-standard -- '*.go'; }

check_gofmt() {
  local bad
  bad=$(go_files | xargs -r gofmt -l) || return 1
  [ -z "$bad" ] || { echo "gofmt needed on:"; echo "$bad"; return 1; }
}

check_vet()   { go vet ./...; }
check_build() { go build ./...; }

# narc is Linux-only, so these two are not shipping targets. They catch a Linux
# facility added without its !linux stub, and any Linux-only syscall constant.
check_darwin()  { GOOS=darwin go build ./...; }
check_windows() { GOOS=windows go build ./...; }

# A /proc or /sys read compiles on every OS and only fails at runtime, so the compiler
# cannot catch it. Matching '"/proc/' and '"/sys/' — a string literal that starts there —
# finds real path usage and ignores prose in comments. *_linux_test.go is exempt
# for the reason *_linux.go is: Go never compiles it elsewhere.
check_proc() {
  local bad
  bad=$(go_files | grep -vE '_linux(_test)?\.go$' | xargs -r grep -nE '"/(proc|sys)/' | grep -vE ':[0-9]+:[[:space:]]*//')
  [ -z "$bad" ] || { echo "$bad"; echo "/proc or /sys path outside a *_linux.go file — see PORTING.md"; return 1; }
}

check_shell() {
  local f
  git ls-files -- '*.sh' | while read -r f; do bash -n "$f" || return 1; done
}

check_test() { go test -race ./...; }

failed=0
report() { # name, exit status
  if [ "$2" = 0 ]; then echo "ok    $1"; return; fi
  failed=1
  echo "FAIL  $1"
  sed 's/^/      /' "$out/$1"
  [ -z "${GITHUB_ACTIONS:-}" ] || echo "::error::gate: $1 failed"
}

declare -A pid
quick="gofmt vet build darwin windows proc shell"
for c in $quick; do "check_$c" >"$out/$c" 2>&1 & pid[$c]=$!; done
for c in $quick; do wait "${pid[$c]}"; report "$c" $?; done
check_test >"$out/test" 2>&1; report test $?
exit $failed
