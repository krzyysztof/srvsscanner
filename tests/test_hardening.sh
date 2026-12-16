#!/usr/bin/env bash
# tests/test_hardening.sh — lib/14-hardening.sh: data from fake collect-root.sh data.
set -uo pipefail
source "$ROOT/tests/lib.sh"
load_engine
eval "real_$(declare -f t)"
t() { [[ "${2:-}" == find ]] && return 0; real_t "$@"; }   # no search through this machine's directories

echo "-- processes on deleted libraries: any account names its own processes — a code block, never Markdown"
C="$(new_collected)"
printf '%s\n' '~~~' '[x](https://e.example/x)' 'nginx' > "$C/stale_libs.txt"   # "~~~" alone would open a code block
reset_state; SECTION="14. Hardening"; section_hardening 2>/dev/null
assert_contains "names inside a code block"       "$(cat "$BODY")" $'```\n~~~\n[x](https://e.example/x)\nnginx\n```'
assert_contains "finding lists them, escaped"     "$(cut -f1,3 "$FINDINGS")" \
  $'WARN\tProcesses use deleted (old) libraries — patches inactive until restart: ~~~, \\[x\\](https://e.example/x), nginx'
rm -rf "$C"

finish
