#!/usr/bin/env bash
# tests/test_fail2ban.sh — lib/08-fail2ban.sh: service state and jails, from fake collect-root.sh data
# (fake fail2ban-client presence and systemctl instead of this machine's, sshd under SYSROOT).
set -uo pipefail
source "$ROOT/tests/lib.sh"
load_engine

F2B=yes; STATE=active
has() { [[ "$1" == fail2ban-client ]] && { [[ "$F2B" == yes ]]; return; }; command -v "$1" >/dev/null 2>&1; }
systemctl() { [[ "$*" == "is-active fail2ban" ]] && echo "$STATE"; [[ "$STATE" == active ]]; }

run() { reset_state; SECTION="8. fail2ban"; section_fail2ban 2>/dev/null; close_section
        body="$(cat "$BODY")"; findings="$(cut -f1,3 "$FINDINGS")"; }

echo "-- not installed: WARN only where sshd is installed (SSH brute force goes unblocked)"
F2B=no; C="$(new_collected)"; SYSROOT="$(mktemp -d)"
mkdir -p "$SYSROOT/usr/sbin"; printf '#!/bin/sh\n' > "$SYSROOT/usr/sbin/sshd"; chmod +x "$SYSROOT/usr/sbin/sshd"
run
assert_contains "says it is not installed"        "$body" "fail2ban not installed."
assert_not_contains "no jail table"               "$body" "| Jail |"
assert_contains "with sshd → WARN"                "$findings" $'WARN\tNo fail2ban — SSH brute force is not blocked'
rm -f "$SYSROOT/usr/sbin/sshd"; run
assert_eq "without sshd → no finding"             "$findings" ""
rm -rf "$C" "$SYSROOT"; SYSROOT=""

echo "-- installed but stopped → WARN, jails not read"
F2B=yes; STATE=inactive; C="$(new_collected)"
echo 'sshd|0|5|40' > "$C/fail2ban.txt"
run
assert_contains "stopped → WARN"                  "$findings" $'WARN\tfail2ban not running (inactive)'
assert_contains "state shown"                     "$body" "Service: **inactive**"
assert_not_contains "no OK for SSH"               "$findings" "fail2ban protects SSH"
rm -rf "$C"

echo "-- running with an sshd jail → OK, counters in a table"
STATE=active; C="$(new_collected)"
printf '%s\n' 'sshd|2|57|413' 'nginx-http-auth|0|3|12' > "$C/fail2ban.txt"
run
assert_contains "sshd jail → OK"                  "$findings" $'OK\tfail2ban protects SSH'
assert_not_contains "no WARN"                     "$findings" "WARN"
assert_contains "sshd counters"                   "$body" "| sshd | 2 | 57 | 413 |"
assert_contains "other jail listed"               "$body" "| nginx-http-auth | 0 | 3 | 12 |"
rm -rf "$C"

echo "-- running, only jails whose names merely contain sshd → WARN"
C="$(new_collected)"
printf '%s\n' 'sshd-ddos|0|0|0' 'recidive|1|1|1' > "$C/fail2ban.txt"
run
assert_contains "no sshd jail → WARN"             "$findings" $'WARN\tfail2ban has no sshd jail'
assert_not_contains "sshd-ddos is not sshd"       "$findings" "fail2ban protects SSH"
rm -rf "$C"

echo "-- running, without root data: jails skipped, nothing claimed"
C=""
run
assert_contains "skipped, with the reason"        "$(cat "$SKIPPED")" "jails and bans (needs sudo)"
assert_not_contains "no OK for SSH"               "$findings" "fail2ban protects SSH"
assert_not_contains "no WARN for a missing jail"  "$findings" "no sshd jail"

finish
