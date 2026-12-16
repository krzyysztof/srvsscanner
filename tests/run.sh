#!/usr/bin/env bash
#
# tests/run.sh — runs all tests/test_*.sh (each in its own bash process). Exit code 0 = all passed.
#   ./tests/run.sh               all tests
#   ./tests/run.sh core          only tests/test_core.sh
set -uo pipefail
ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)"
export ROOT
failed=0
pattern="${1:-*}"
# shellcheck disable=SC2086  # pattern is a glob on purpose
for t in "$ROOT"/tests/test_$pattern.sh; do
  [[ -f "$t" ]] || { echo "No test: $t"; failed=1; continue; }
  echo "== $(basename "$t")"
  bash "$t" || failed=1
done
(( failed == 0 )) && echo "ALL TESTS PASSED" || echo "SOME TESTS FAILED"
exit "$failed"
