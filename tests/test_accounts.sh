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

echo "-- collect-root.sh: sudo without a password, from the files sudo reads"
sf="$(sed -n '/^sudo_files()/,/^}/p' "$ROOT/offline/collect-root.sh")"
SUDO_NOPW="$(sed -nE "s/^SUDO_NOPW='(.*)'$/\1/p" "$ROOT/offline/collect-root.sh")"
K="$(mktemp -d)"; mkdir -p "$K/sudoers.d" "$K/unused.d"
cat > "$K/sudoers" <<EOF
Defaults env_reset
Defaults authenticate
Defaults !lecture
Defaults	!authenticate
# deploy ALL=(ALL) NOPASSWD: ALL
ci ALL=(ALL) ALL # NOPASSWD: later
User_Alias NOPASSWD_USERS = bob
%sudo   ALL=(ALL:ALL)	NOPASSWD:ALL   # all admins
@includedir $K/sudoers.d
#include extra
EOF
printf '#1000 ALL=(ALL) NOPASSWD: ALL\ndeploy ALL=(#0) NOPASSWD: ALL\n' > "$K/sudoers.d/10-uid"   # user IDs, not comments
printf 'bob ALL = (root) \\\r\n    NOPASSWD: /usr/bin/apt\r\n' > "$K/sudoers.d/20-cont"         # one rule on two lines
echo 'old ALL=(ALL) NOPASSWD: ALL' > "$K/sudoers.d/10-uid.bak"   # sudo skips names with "."
echo 'tmp ALL=(ALL) NOPASSWD: ALL' > "$K/sudoers.d/20-cont~"     # … and names ending in "~"
printf 'Defaults:deploy  ! authenticate\n' > "$K/extra"
echo 'nobody ALL=(ALL) NOPASSWD: ALL' > "$K/unused.d/x"          # a directory no sudoers line names
files="$(bash -c "$sf; sudo_files '$K/sudoers'")"
assert_eq "the files sudo reads, in its order"    "$files" "$(printf '%s\n' "$K/sudoers" "$K/sudoers.d/10-uid" "$K/sudoers.d/20-cont" "$K/extra")"
mapfile -t fl <<<"$files"
assert_eq "rules without a password, without comments" "$(awk "$SUDO_NOPW" "${fl[@]}")" "$(printf '%s\n' \
  'Defaults !authenticate' '%sudo ALL=(ALL:ALL) NOPASSWD:ALL' '#1000 ALL=(ALL) NOPASSWD: ALL' 'deploy ALL=(#0) NOPASSWD: ALL' \
  'bob ALL = (root) NOPASSWD: /usr/bin/apt' 'Defaults:deploy ! authenticate')"
printf 'root ALL=(ALL:ALL) ALL\n' > "$K/plain"
assert_eq "no @includedir: sudoers.d is not read" "$(bash -c "$sf; sudo_files '$K/plain'")" "$K/plain"
assert_eq "no sudoers at all: nothing"            "$(bash -c "$sf; sudo_files '$K/none'")" ""
assert_contains "the collector uses them"         "$(cat "$ROOT/offline/collect-root.sh")" 'awk "$SUDO_NOPW" "${sf[@]}"'
rm -rf "$K"

finish
