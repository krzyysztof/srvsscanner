#!/usr/bin/env bash
# tests/test_software.sh — lib/03-software.sh: program versions are read from "/", never where the scan was started.
set -uo pipefail
source "$ROOT/tests/lib.sh"
load_engine

echo "-- a project's go.mod cannot make Go download a toolchain (no network)"
W="$(mktemp -d)"; mkdir -p "$W/bin" "$W/project"
printf 'module example.com/x\n\ngo 1.99\n' > "$W/project/go.mod"   # newer than any installed Go: it would be downloaded
printf '#!/bin/sh\necho "cwd=$PWD gotoolchain=${GOTOOLCHAIN:-}" >> "%s/calls"\necho "go version go1.22.0 linux/amd64"\n' "$W" > "$W/bin/go"
chmod +x "$W/bin/go"   # fake go: logs where and how it was started
(cd "$W/project" && PATH="$W/bin:$PATH" && SECTION="3. Software" && section_software)
calls="$(cat "$W/calls" 2>/dev/null)"
assert_contains "go started in /, not in the project"   "$calls" "cwd=/ "
assert_contains "... with GOTOOLCHAIN=local"            "$calls" "gotoolchain=local"
assert_contains "version in the report"                 "$(cat "$BODY")" "| go | go version go1.22.0 linux/amd64 |"
rm -rf "$W"

finish
