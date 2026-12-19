# tests/lib.sh — minimal assertions for the test files (plain bash, no dependencies).
PASS=0; FAIL=0
ok()   { PASS=$((PASS + 1)); printf '  ok    %s\n' "$1"; }
bad()  { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$1"; [[ -n "${2:-}" ]] && printf '        %s\n' "$2"; }
assert_eq()           { [[ "$2" == "$3" ]] && ok "$1" || bad "$1" "expected [$3], got [$2]"; }
assert_contains()     { [[ "$2" == *"$3"* ]] && ok "$1" || bad "$1" "[$3] not found in [${2:0:200}]"; }
assert_not_contains() { [[ "$2" != *"$3"* ]] && ok "$1" || bad "$1" "[$3] must not appear"; }
# load the engine without running a scan (srvsscanner.sh runs main only when executed directly)
load_engine() {
  # shellcheck source=../offline/srvsscanner.sh
  source "$ROOT/offline/srvsscanner.sh"
  LANG_CODE=en; load_lang
}
finish() { printf '  %s passed, %s failed\n' "$PASS" "$FAIL"; (( FAIL == 0 )); }
# clean report state between scenarios in one test file
reset_state() { : > "$BODY"; : > "$FINDINGS"; : > "$SKIPPED"; rm -f "$TMPD"/sshd.txt "$TMPD"/keys.txt "$TMPD"/ufw.txt; SECTION=""; PRL=""
  SHARES_ASKED=""; SHARE_MNT=(); SHARE_DF=(); DEAD_SHARES=(); SHARE_NOTED=(); }
# fake collect-root.sh directory: new_collected → path; write files into it with printf
new_collected() { local d; d="$(mktemp -d)"; echo ok > "$d/complete"; echo "$d"; }
