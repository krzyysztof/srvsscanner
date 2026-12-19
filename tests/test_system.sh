#!/usr/bin/env bash
# tests/test_system.sh — lib/01-system.sh: support status (distro-info-data), kernel, reboot, clock, disks,
# from fake files under SYSROOT and fake uname/timedatectl/df instead of this machine's.
set -uo pipefail
source "$ROOT/tests/lib.sh"
load_engine

KERNEL="6.8.0-40-generic"; NTP=yes
uname() { [[ "${1:-}" == -r ]] && echo "$KERNEL" || echo x86_64; }
has() { case "$1" in timedatectl) return 0 ;; systemd-detect-virt) return 1 ;; *) command -v "$1" >/dev/null 2>&1 ;; esac; }
timedatectl() { case "$*" in *Timezone*) echo UTC ;; *NTPSynchronized*) echo "$NTP" ;; esac; }
# a fake df program (timeout runs programs, not shell functions): local disks — one 92% full, inodes 95% used on /;
# network shares — /mnt/nas fine, /mnt/smb 95% full, /mnt/a b 100% full, /mnt/dead never answers
FAKEBIN="$(mktemp -d)"; PATH="$FAKEBIN:$PATH"; DF_SHARE_WAIT=1
cat > "$FAKEBIN/df" <<'EOF'
#!/bin/sh
H='Filesystem Type Size Used Avail Use% Mounted on'
case " $* " in
  *" -liP "*)  printf '%s\n' 'Filesystem Inodes IUsed IFree IUse% Mounted on' '/dev/sda1 1000 950 50 95% /' '/dev/sdb1 1000 10 990 1% /data' ;;
  *" -lP "*)   printf '%s\n' 'Filesystem 1024-blocks Used Available Capacity Mounted on' '/dev/sda1 100 50 50 50% /' '/dev/sdb1 100 92 8 92% /data' ;;
  *" -lhPT "*) printf '%s\n' "$H" '/dev/sda1 ext4 100G 50G 50G 50% /' ;;
  *" /mnt/dead "*) echo x >> "${0%/*}/dead.log"; exec sleep 30 ;;
  *" /mnt/nas "*) printf '%s\n' "$H" 'nas:/export nfs4 1.0T 100G 900G 10% /mnt/nas' ;;
  *" /mnt/smb "*) printf '%s\n' "$H" '//srv/share cifs 1.0T 950G 50G 95% /mnt/smb' ;;
  *" /mnt/a b "*) printf '%s\n' "$H" 'nas:/b nfs 1.0G 1.0G 0 100% /mnt/a b' ;;
  *) echo "df: unexpected $*" >&2; exit 1 ;;
esac
EOF
chmod +x "$FAKEBIN/df"

run() { reset_state; SECTION="1. System"; section_system 2>/dev/null; close_section
        body="$(cat "$BODY")"; findings="$(cut -f1,3 "$FINDINGS")"; }
put() { mkdir -p "$(dirname "$SYSROOT$1")"; printf '%s\n' "$2" > "$SYSROOT$1"; }   # fake system file
day() { date -u -d "@$(( NOW + $1 * 86400 ))" +%F; }   # date N days from "now" (negative: in the past)

# ubuntu.csv / debian.csv columns: version,codename,series,created,release,eol,<extended…>
ubuntu() { put /etc/os-release 'PRETTY_NAME="Ubuntu 22.04 LTS"
ID=ubuntu
VERSION_ID="22.04"
VERSION_CODENAME=jammy'
           put /usr/share/distro-info/ubuntu.csv "version,codename,series,created,release,eol,eol-server,eol-esm
22.04 LTS,Jammy Jellyfish,jammy,2021-10-14,2022-04-21,$1,$1,$2"; }
debian() { put /etc/os-release 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
ID=debian
VERSION_ID="12"
VERSION_CODENAME=bookworm'
           put /usr/share/distro-info/debian.csv "version,codename,series,created,release,eol,eol-lts,eol-elts
12,Bookworm,bookworm,2021-08-14,2023-06-10,$1,$2,$2"; }

echo "-- support status from distro-info-data"
SYSROOT="$(mktemp -d)"; ubuntu "$(day -30)" "$(day 1000)"; run
assert_contains "Ubuntu past EOL, ESM left → WARN" "$findings" $'WARN\tSystem past standard support ('"$(day -30)"'), patches only via extended support (until '"$(day 1000)"')'
assert_contains "system name in the table"       "$body" "| System | Ubuntu 22.04 LTS |"
rm -rf "$SYSROOT"
SYSROOT="$(mktemp -d)"; ubuntu "$(day -400)" "$(day -30)"; run
assert_contains "Ubuntu past EOL and ESM → CRIT" "$findings" $'CRIT\tSystem unsupported since '"$(day -400)"
rm -rf "$SYSROOT"
SYSROOT="$(mktemp -d)"; debian "$(day 100)" "$(day 800)"; run
assert_contains "Debian: < 180 days left → WARN" "$findings" $'WARN\tSystem support ends in '
assert_contains "... Debian's LTS column shown"  "$body" "| Extended support until | $(day 800) |"
rm -rf "$SYSROOT"
SYSROOT="$(mktemp -d)"; debian "$(day 700)" "$(day 1500)"; run
assert_contains "far from EOL → OK"              "$findings" $'OK\tSystem supported until '"$(day 700)"
rm -rf "$SYSROOT"
SYSROOT="$(mktemp -d)"; put /etc/os-release 'ID=ubuntu
VERSION_CODENAME=jammy'; run   # no distro-info-data installed
assert_contains "no distro-info → unknown"       "$body" "| Standard support until | unknown (no distro-info-data) |"
assert_not_contains "... and no OS finding"      "$findings" "System "
rm -rf "$SYSROOT"

echo "-- newer kernel installed, reboot required, clock not synchronized, full disk"
SYSROOT="$(mktemp -d)"
for k in 6.8.0-9-generic 6.8.0-40-generic 6.8.0-45-generic; do put "/boot/vmlinuz-$k" ""; done   # 9 < 45: version order, not text order
put /var/run/reboot-required ""
put /var/run/reboot-required.pkgs "linux-image-6.8.0-45-generic
libc6
libc6"
NTP=no
run
assert_contains "older kernel running → WARN"    "$findings" $'WARN\tRunning older kernel (6.8.0-40-generic), 6.8.0-45-generic installed'
assert_contains "reboot with packages, once each" "$findings" $'WARN\tReboot required (libc6, linux-image-6.8.0-45-generic)'
assert_contains "NTP not synchronized → WARN"    "$findings" $'WARN\tClock not synchronized (NTP)'
assert_contains "92% full disk → WARN"           "$findings" $'WARN\tDisk /data is 92% full'
assert_not_contains "50% disk is fine"           "$findings" "Disk / is"
assert_contains "95% inodes → WARN"              "$findings" $'WARN\tRunning out of inodes on / (95%)'
rm -rf "$SYSROOT"

echo "-- network shares: each one asked on its own, with a time limit; one that hangs does not stop the scan"
SYSROOT="$(mktemp -d)"; KERNEL="6.8.0-45-generic"; NTP=yes
put /proc/self/mounts '/dev/sda1 / ext4 rw 0 0
nas:/export /mnt/nas nfs4 rw 0 0
//srv/share /mnt/smb cifs rw 0 0
dead:/x /mnt/dead nfs rw 0 0
nas:/b /mnt/a\040b nfs rw 0 0
//not/a/share /mnt/fuse fuse.thing rw 0 0
tmpfs /run tmpfs rw 0 0'
s=$SECONDS; run
assert_eq "the scan goes on after DF_SHARE_WAIT" "$(( SECONDS - s < 10 ))" 1
assert_contains "a share that hangs → WARN"      "$findings" $'WARN\tNetwork share /mnt/dead does not respond (df waited 1 s) — skipped'
assert_contains "a full share → WARN"            "$findings" $'WARN\tDisk /mnt/smb is 95% full'
assert_contains "\\040 in /proc/mounts is a space" "$findings" $'WARN\tDisk /mnt/a b is 100% full'
assert_contains "shares in the disk list"        "$body" "nas:/export nfs4 1.0T 100G 900G 10% /mnt/nas"
assert_contains "... after the local disks"      "$body" $'/dev/sda1 ext4 100G 50G 50G 50% /\nnas:/export'
assert_not_contains "//… is SMB only for SMB file systems" "$findings" "/mnt/fuse"
ask_shares
assert_eq "asked once: later checks only compare names" "$(grep -c . "$FAKEBIN/dead.log")" 1
assert_eq "... it knows which one does not answer" "${DEAD_SHARES[*]}" "/mnt/dead"
rm -rf "$SYSROOT"

echo "-- newest kernel running, no reboot file, clock in sync; other flavours are not updates"
SYSROOT="$(mktemp -d)"; KERNEL="6.8.0-45-generic"; NTP=yes
for k in 6.8.0-40-generic 6.8.0-45-generic 6.8.0-50-lowlatency; do put "/boot/vmlinuz-$k" ""; done
run
assert_not_contains "no kernel warning"          "$findings" "older kernel"
assert_not_contains "newer lowlatency ignored"   "$body" "| Newest installed kernel |"
assert_not_contains "no reboot warning"          "$findings" "Reboot required"
assert_contains "reboot: no"                     "$body" "| Reboot required | no |"
assert_not_contains "no NTP warning"             "$findings" "NTP"
rm -rf "$SYSROOT"

echo "-- running kernel newer than any in /boot, or a VPS provider's own kernel: no reboot warning"
SYSROOT="$(mktemp -d)"
for k in 6.8.0-40-generic 6.8.0-45-generic; do put "/boot/vmlinuz-$k" ""; done
KERNEL="6.8.0-51-generic"; run
assert_not_contains "newer running kernel: fine" "$findings" "older kernel"
KERNEL="5.15.0-1-grs-ipv6-64"; run   # provider's kernel, not from /boot
assert_not_contains "provider kernel: fine"      "$findings" "older kernel"
KERNEL="6.8.0-45-generic"; rm -rf "$SYSROOT"; SYSROOT=""

rm -rf "$FAKEBIN"
finish
