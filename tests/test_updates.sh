#!/usr/bin/env bash
# tests/test_updates.sh — lib/02-updates.sh: pending updates, unattended-upgrades, held packages, repositories,
# from fake apt-get/dpkg-query/apt-config/apt-mark and fake files under SYSROOT instead of this machine's.
set -uo pipefail
source "$ROOT/tests/lib.sh"
load_engine

APT=yes; INST=""; UU="ii "; UU_ON=1; HELD=""
has() { [[ "$1" == apt-get ]] && { [[ "$APT" == yes ]]; return; }; command -v "$1" >/dev/null 2>&1; }
t() { shift; "$@"; }   # run the fakes below (timeout would run the real programs)
apt-get() { [[ -n "$INST" ]] && printf '%s\n' "$INST"; return 0; }   # apt-get -s dist-upgrade: "Inst …" lines
dpkg-query() { if [[ "${*: -1}" == unattended-upgrades ]]; then printf '%s' "$UU"; else printf 'ii \nii \nrc \n'; fi; }
apt-config() { printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "%s";\n' "$UU_ON"; }
apt-mark() { [[ -n "$HELD" ]] && printf '%s\n' $HELD; return 0; }

run() { reset_state; : > "$APPENDIX"; SECTION="2. Updates"; section_updates 2>/dev/null; close_section
        body="$(cat "$BODY")"; appendix="$(cat "$APPENDIX")"; findings="$(cut -f1,3 "$FINDINGS")"; }
put() { mkdir -p "$(dirname "$SYSROOT$1")"; printf '%s\n' "$2" > "$SYSROOT$1"; }   # fake system file
age() { touch -d "@$(( NOW - $2 * 86400 ))" "$SYSROOT$1"; }                        # file last changed N days ago

echo "-- stale lists, security updates, unattended-upgrades idle, a held package"
SYSROOT="$(mktemp -d)"
put /var/lib/apt/periodic/update-success-stamp ""; age /var/lib/apt/periodic/update-success-stamp 10
put /var/lib/apt/periodic/unattended-upgrades-stamp ""; age /var/lib/apt/periodic/unattended-upgrades-stamp 5
INST="Inst base-files [14ubuntu6.2] (14ubuntu6.3 Ubuntu:26.04/resolute-updates [amd64])
Inst libperl5.40 [5.40.1-7ubuntu0.5] (5.40.1-7ubuntu0.6 Ubuntu:26.04/resolute-security [amd64]) [perl:amd64 ]
Inst linux-image-6.8.0-45-generic (6.8.0-45.45 Ubuntu:26.04/resolute-security [amd64])"
HELD="nginx"
run
assert_contains "lists 10 days old → WARN"       "$findings" $'WARN\tNo apt update for 10 days'
assert_contains "3 pending, 2 security"          "$body" "| Pending updates | 3 (security: 2) |"
assert_contains "security updates → WARN"        "$findings" $'WARN\t2 security updates pending'
assert_contains "security update in the table"   "$body" "| libperl5.40 | 5.40.1-7ubuntu0.5 | 5.40.1-7ubuntu0.6 |"
assert_contains "new package marked as new"      "$body" "| linux-image-6.8.0-45-generic | (new) | 6.8.0-45.45 |"
assert_not_contains "other updates not in the table" "$body" "| base-files |"
assert_contains "... but in the appendix"        "$appendix" "base-files 14ubuntu6.2 -> 14ubuntu6.3"
assert_contains "automatic patches on → OK"      "$findings" $'OK\tAutomatic security patches enabled'
assert_contains "last run 5 days ago → WARN"     "$findings" $'WARN\tunattended-upgrades has not run for 5 days'
assert_contains "held package → INFO"            "$findings" $'INFO\tHeld packages get no updates: nginx'
assert_contains "installed packages counted (ii only)" "$body" "| Packages (dpkg) | 2 |"
rm -rf "$SYSROOT"

echo "-- up to date, but unattended-upgrades switched off"
SYSROOT="$(mktemp -d)"; INST=""; HELD=""; UU_ON=0
put /var/lib/apt/periodic/update-success-stamp ""
run
assert_contains "nothing pending → OK"           "$findings" $'OK\tNo pending updates'
assert_contains "switched off → WARN"            "$findings" $'WARN\tunattended-upgrades disabled'
assert_not_contains "fresh lists: no WARN"       "$findings" "No apt update for"
assert_not_contains "no held packages"           "$findings" "Held packages"
rm -rf "$SYSROOT"

echo "-- unattended-upgrades not installed; no stamp: age of the package lists"
SYSROOT="$(mktemp -d)"; UU="un "
mkdir -p "$SYSROOT/var/lib/apt/lists"; age /var/lib/apt/lists 9
run
assert_contains "missing → WARN"                 "$findings" $'WARN\tNo unattended-upgrades'
assert_contains "lists directory used instead"   "$findings" $'WARN\tNo apt update for 9 days'
rm -rf "$SYSROOT"; UU="ii "; UU_ON=1

echo "-- more than 40 security updates: listed in the appendix, not in the body"
SYSROOT="$(mktemp -d)"
INST="$(for i in $(seq 41); do echo "Inst pkg$i [1.0] (1.1 Ubuntu:26.04/resolute-security [amd64])"; done)"
run
assert_contains "pointer to the appendix"        "$body" "List of 41 security updates: see appendix."
assert_not_contains "no table in the body"       "$body" "| pkg1 |"
assert_contains "listed in the appendix"         "$appendix" "pkg41 1.0 -> 1.1"
rm -rf "$SYSROOT"; INST=""

echo "-- repositories: official, PPA, third party (.list and deb822 .sources), real paths shown"
SYSROOT="$(mktemp -d)"
put /etc/apt/sources.list "# deb http://commented.example.com/ubuntu jammy main
deb http://archive.ubuntu.com/ubuntu jammy main
deb [arch=amd64] http://security.ubuntu.com/ubuntu jammy-security main"
put /etc/apt/sources.list.d/php.list "deb https://ppa.launchpadcontent.net/ondrej/php/ubuntu jammy main"
put /etc/apt/sources.list.d/docker.sources "Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: jammy"
run
assert_contains "Ubuntu archive: not third-party" "$body" "| /etc/apt/sources.list | http://archive.ubuntu.com/ubuntu | no |"
assert_contains "[options] skipped"              "$body" "| /etc/apt/sources.list | http://security.ubuntu.com/ubuntu | no |"
assert_contains "PPA marked"                     "$body" "| /etc/apt/sources.list.d/php.list | https://ppa.launchpadcontent.net/ondrej/php/ubuntu | yes (PPA) |"
assert_contains "deb822 .sources read"           "$body" "| /etc/apt/sources.list.d/docker.sources | https://download.docker.com/linux/ubuntu | yes |"
assert_not_contains "comments left out"          "$body" "commented.example.com"
assert_not_contains "test directory never shown" "$body" "$SYSROOT"
rm -rf "$SYSROOT"

echo "-- no apt (not Debian/Ubuntu) → skipped"
SYSROOT="$(mktemp -d)"; APT=no
run
assert_contains "skipped, with the reason"       "$(cat "$SKIPPED")" "no apt — only Ubuntu/Debian are supported"
assert_eq "no findings"                          "$findings" ""
rm -rf "$SYSROOT"; SYSROOT=""

finish
