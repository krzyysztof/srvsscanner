#!/usr/bin/env bash
# tests/test_fail2ban.sh — lib/08-fail2ban.sh: what blocks SSH brute force. fail2ban: service state and jails, from fake
# collect-root.sh data; sshguard, CrowdSec and its firewall bouncer: fake systemctl; sshd and CrowdSec files under SYSROOT.
set -uo pipefail
source "$ROOT/tests/lib.sh"
load_engine

F2B=yes; STATE=active; SG=inactive; CS=inactive; CB=inactive
has() { [[ "$1" == fail2ban-client ]] && { [[ "$F2B" == yes ]]; return; }; command -v "$1" >/dev/null 2>&1; }
systemctl() {   # is-active UNIT...: one state per unit, in order, as systemd prints them
  [[ "$1" == is-active ]] || return 1; shift
  local u; for u; do
    case "$u" in fail2ban) echo "$STATE" ;; sshguard) echo "$SG" ;; crowdsec) echo "$CS" ;;
                 crowdsec-firewall-bouncer) echo "$CB" ;; *) echo inactive ;; esac
  done
}
SYSROOT="$(mktemp -d)"; mkdir -p "$SYSROOT/usr/sbin"
sshd_on() { printf '#!/bin/sh\n' > "$SYSROOT/usr/sbin/sshd"; chmod +x "$SYSROOT/usr/sbin/sshd"; }
sshd_on   # an SSH server is installed unless a scenario removes it

run() { reset_state; SECTION="8. Brute-force protection"; section_fail2ban 2>/dev/null; close_section
        body="$(cat "$BODY")"; findings="$(cut -f1,3 "$FINDINGS")"; }

echo "-- nothing installed: WARN only where sshd is installed (SSH brute force goes unblocked)"
F2B=no; C="$(new_collected)"
run
assert_contains "section title"                   "$body" "## 8. Brute-force protection"
assert_contains "says fail2ban is not installed"  "$body" "fail2ban not installed."
assert_not_contains "no jail table"               "$body" "| Jail |"
assert_contains "with sshd → WARN"                "$findings" \
  $'WARN\tNothing blocks SSH brute force — no running fail2ban, sshguard or CrowdSec with a bouncer'
rm -f "$SYSROOT/usr/sbin/sshd"; run
assert_eq "without sshd → no finding"             "$findings" ""
sshd_on; rm -rf "$C"

echo "-- fail2ban installed but stopped → WARN, jails not read"
F2B=yes; STATE=inactive; C="$(new_collected)"
echo 'sshd|0|5|40' > "$C/fail2ban.txt"
run
assert_contains "stopped → WARN"                  "$findings" $'WARN\tfail2ban not running (inactive)'
assert_contains "state shown"                     "$body" "fail2ban: **inactive**"
assert_not_contains "no OK for SSH"               "$findings" "fail2ban protects SSH"
assert_not_contains "the reason is enough: no general WARN" "$findings" "Nothing blocks"
rm -rf "$C"

echo "-- fail2ban running with an sshd jail → OK, counters in a table"
STATE=active; C="$(new_collected)"
printf '%s\n' 'sshd|2|57|413' 'nginx-http-auth|0|3|12' > "$C/fail2ban.txt"
run
assert_contains "sshd jail → OK"                  "$findings" $'OK\tfail2ban protects SSH'
assert_not_contains "no WARN"                     "$findings" "WARN"
assert_contains "state shown"                     "$body" "fail2ban: **active**"
assert_contains "sshd counters"                   "$body" "| sshd | 2 | 57 | 413 |"
assert_contains "other jail listed"               "$body" "| nginx-http-auth | 0 | 3 | 12 |"
rm -rf "$C"

echo "-- fail2ban running, only jails whose names merely contain sshd → WARN"
C="$(new_collected)"
printf '%s\n' 'sshd-ddos|0|0|0' 'recidive|1|1|1' > "$C/fail2ban.txt"
run
assert_contains "no sshd jail → WARN"             "$findings" $'WARN\tfail2ban has no sshd jail'
assert_not_contains "sshd-ddos is not sshd"       "$findings" "fail2ban protects SSH"
assert_not_contains "the reason is enough: no general WARN" "$findings" "Nothing blocks"
rm -f "$SYSROOT/usr/sbin/sshd"; run
assert_not_contains "no SSH server: no sshd jail needed" "$findings" "no sshd jail"
sshd_on; rm -rf "$C"

echo "-- fail2ban running, without root data: jails skipped, nothing claimed"
C=""
run
assert_contains "skipped, with the reason"        "$(cat "$SKIPPED")" "jails and bans (needs sudo)"
assert_not_contains "no OK for SSH"               "$findings" "fail2ban protects SSH"
assert_not_contains "no WARN for a missing jail"  "$findings" "no sshd jail"
assert_not_contains "no general WARN either"      "$findings" "Nothing blocks"

echo "-- sshguard instead of fail2ban (Debian's configuration reads sshd's log)"
F2B=no; SG=active; C="$(new_collected)"
run
assert_contains "sshguard running → OK"           "$findings" $'OK\tsshguard protects SSH'
assert_not_contains "no WARN"                     "$findings" "WARN"
assert_contains "its state shown"                 "$body" "sshguard: **active**"
SG=failed; run
assert_contains "sshguard failed: nothing blocks → WARN" "$findings" $'WARN\tNothing blocks SSH brute force'
assert_contains "... and the state says why"      "$body" "sshguard: **failed**"
SG=inactive; run
assert_not_contains "a stopped sshguard is not listed" "$body" "sshguard: **"
rm -rf "$C"

echo "-- fail2ban stopped, sshguard running: SSH is protected, the stopped fail2ban only noted"
F2B=yes; STATE=inactive; SG=active; C="$(new_collected)"
run
assert_contains "sshguard → OK"                   "$findings" $'OK\tsshguard protects SSH'
assert_contains "stopped fail2ban → INFO"         "$findings" $'INFO\tfail2ban not running (inactive)'
assert_not_contains "no WARN"                     "$findings" "WARN"
STATE=active; SG=inactive; rm -rf "$C"

echo "-- CrowdSec: its engine decides, only its firewall bouncer blocks; SSH needs its sshd scenarios"
F2B=no; CS=active; CB=active; C="$(new_collected)"
SC="$SYSROOT/etc/crowdsec/scenarios"; HUB="$SYSROOT/etc/crowdsec/hub/scenarios/crowdsecurity"
mkdir -p "$SC" "$HUB"; : > "$HUB/ssh-bf.yaml"; ln -s "$HUB/ssh-bf.yaml" "$SC/ssh-bf.yaml"   # as cscli installs it
run
assert_contains "engine + bouncer + SSH scenario → OK" "$findings" $'OK\tCrowdSec protects SSH'
assert_not_contains "no WARN"                     "$findings" "WARN"
assert_contains "both states shown"               "$body" "CrowdSec: **active**, crowdsec-firewall-bouncer: **active**"
rm -rf "$SYSROOT/etc/crowdsec/hub"; run
assert_contains "the link is enough (its hub target may be unreadable)" "$findings" $'OK\tCrowdSec protects SSH'
rm -f "$SC/ssh-bf.yaml"; run
assert_contains "no SSH scenario → WARN"          "$findings" \
  $'WARN\tCrowdSec has no SSH scenarios — cscli collections install crowdsecurity/sshd'
assert_not_contains "no OK"                       "$findings" "OK"
assert_not_contains "the reason is enough: no general WARN" "$findings" "Nothing blocks"
rm -rf "$SYSROOT/etc/crowdsec"; run
assert_contains "no scenario directory to look at: its default install (with sshd) assumed" "$findings" \
  $'OK\tCrowdSec protects SSH'
CB=failed; run
assert_contains "engine without a running bouncer → WARN" "$findings" \
  $'WARN\tCrowdSec detects attacks but does not block them — its firewall bouncer is not running (crowdsec-firewall-bouncer)'
assert_not_contains "no OK"                       "$findings" "OK"
assert_not_contains "the reason is enough: no general WARN" "$findings" "Nothing blocks"
CS=inactive; CB=active; run
assert_contains "bouncer without an engine here → INFO" "$findings" \
  $'INFO\tCrowdSec: the bouncer runs, the engine here does not (inactive) — SSH is protected only if an engine elsewhere reads the logs of this server'
assert_not_contains "no OK"                       "$findings" "OK"
assert_not_contains "no WARN"                     "$findings" "WARN"
CS=inactive; CB=inactive; run
assert_not_contains "CrowdSec not running: not listed" "$body" "CrowdSec: **"
rm -rf "$C"

echo "-- fail2ban without an sshd jail, CrowdSec protects SSH: nothing to warn about"
F2B=yes; STATE=active; CS=active; CB=active; C="$(new_collected)"
echo 'nginx-http-auth|0|3|12' > "$C/fail2ban.txt"
run
assert_contains "CrowdSec → OK"                   "$findings" $'OK\tCrowdSec protects SSH'
assert_not_contains "no sshd jail is fine then"   "$findings" "WARN"
assert_contains "the jails still listed"          "$body" "| nginx-http-auth | 0 | 3 | 12 |"
CS=inactive; CB=inactive; rm -rf "$C"

rm -rf "$SYSROOT"; SYSROOT=""
finish
