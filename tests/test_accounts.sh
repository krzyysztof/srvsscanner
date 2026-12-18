#!/usr/bin/env bash
# tests/test_accounts.sh — lib/07-accounts.sh: accounts, privileged groups, sudo, from fake data
# (a fake getent instead of this machine's accounts, fake collect-root.sh data).
set -uo pipefail
source "$ROOT/tests/lib.sh"
load_engine

getent() {
  case "$1" in
    passwd) cat <<'EOF'
root:x:0:0:root:/root:/bin/bash
toor:x:0:0::/root:/bin/bash
www-data:x:33:33::/var/www:/usr/sbin/nologin
deploy:x:1000:1000::/home/deploy:/bin/bash
ci:x:1001:1001::/home/ci:/bin/sh
EOF
    ;;
    group) case "$2" in
             sudo)   echo "sudo:x:27:deploy" ;;
             docker) echo "docker:x:999:deploy,ci" ;;
             adm)    echo "adm:x:4:" ;;
             *)      return 2 ;;   # like getent: group does not exist
           esac ;;
  esac
}

run() { reset_state; SECTION="7. Accounts"; section_accounts 2>/dev/null; close_section
        body="$(cat "$BODY")"; findings="$(cut -f1,3 "$FINDINGS")"; }

echo "-- second UID 0 account, docker group, NOPASSWD, account without a password"
C="$(new_collected)"
echo 'deploy ALL=(ALL) NOPASSWD: ALL' > "$C/nopasswd.txt"
printf '%s\n' guest '<!--x' > "$C/no_password.txt"   # a name that would hide the rest of the report
run
assert_contains "toor with UID 0 → CRIT"          "$findings" $'CRIT\tAccount toor has UID 0'
assert_not_contains "root itself is not flagged"  "$findings" "Account root has UID 0"
assert_contains "docker group members → INFO"     "$findings" $'INFO\tdocker group (= root): deploy, ci'
assert_contains "NOPASSWD rule → WARN"            "$findings" $'WARN\tsudo without password: deploy ALL=(ALL) NOPASSWD: ALL'
assert_contains "no password → CRIT"              "$findings" $'CRIT\tAccount guest has an empty password (not locked): su guest may work without one — sudo passwd -l guest'
assert_contains "name with Markdown: escaped"     "$findings" 'Account \<!--x has an empty password'
assert_not_contains "... never raw"               "$findings" 'Account <!--x'
assert_contains "shell accounts sorted by UID"    "$body" $'| deploy | 1000 | /bin/bash | /home/deploy |\n| ci | 1001 | /bin/sh | /home/ci |'
assert_not_contains "nologin accounts left out"   "$body" "www-data"
assert_contains "sudo group listed"               "$body" "| sudo | deploy | root via sudo |"
assert_contains "empty adm group listed"          "$body" "| adm | — | read system logs |"
assert_not_contains "missing groups left out"     "$body" "| wheel |"
rm -rf "$C"

echo "-- without root data: sudoers and passwords are skipped, not reported as fine"
C=""
run
assert_contains "skipped, with the reason"        "$(cat "$SKIPPED")" "NOPASSWD and passwordless accounts (needs sudo)"
assert_not_contains "no NOPASSWD finding"         "$findings" "sudo without password"
assert_contains "UID 0 still checked"             "$findings" $'CRIT\tAccount toor has UID 0'

finish
