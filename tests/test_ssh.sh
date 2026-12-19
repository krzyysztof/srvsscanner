#!/usr/bin/env bash
# tests/test_ssh.sh — lib/06-ssh.sh: effective sshd config, keys, failed logins, from fake collect-root.sh data.
set -uo pipefail
source "$ROOT/tests/lib.sh"
load_engine

run() { reset_state; detect_ssh_ports; SECTION="6. SSH"; section_ssh; close_section
        body="$(cat "$BODY")"; findings="$(cut -f1,3 "$FINDINGS")"; }

echo "-- scenario: weak configuration"
C="$(new_collected)"
cat > "$C/sshd.txt" <<'EOF'
port 22
permitrootlogin yes
passwordauthentication yes
kbdinteractiveauthentication yes
usepam yes
permitemptypasswords yes
maxauthtries 10
x11forwarding yes
ciphers chacha20-poly1305@openssh.com,aes128-cbc
macs hmac-sha2-256-etm@openssh.com,hmac-sha1,hmac-md5
kexalgorithms curve25519-sha256,diffie-hellman-group1-sha1
EOF
printf 'root|RSA|1024\ndeploy|DSA|1024\ndeploy|ED25519|256\ndeploy|ED25519|256\n' > "$C/keys.txt"
echo 37 > "$C/ssh_fails.txt"
run
assert_contains "root login → CRIT"                  "$findings" $'CRIT\tRoot login over SSH (PermitRootLogin yes)'
assert_contains "empty passwords → CRIT"             "$findings" $'CRIT\tSSH allows empty passwords'
assert_contains "password login → WARN"              "$findings" $'WARN\tSSH password login enabled'
assert_contains "keyboard-interactive + PAM → WARN"  "$findings" $'WARN\tKbdInteractiveAuthentication + PAM'
assert_contains "weak algorithms listed"             "$findings" $'WARN\tSSH allows weak algorithms: aes128-cbc, hmac-md5, diffie-hellman-group1-sha1'
assert_not_contains "hmac-sha1 is not flagged"       "$findings" "hmac-sha1,"
assert_contains "MaxAuthTries 10 → INFO"             "$findings" $'INFO\tMaxAuthTries 10'
assert_contains "X11Forwarding → INFO"               "$findings" $'INFO\tX11Forwarding enabled'
assert_contains "no AllowUsers → INFO"               "$findings" $'INFO\tNo AllowUsers/AllowGroups'
assert_contains "short RSA key → WARN"               "$findings" $'WARN\troot: RSA key 1024 bits'
assert_contains "DSA key → WARN"                     "$findings" $'WARN\tdeploy: DSA SSH key'
assert_contains "failed logins → INFO"               "$findings" $'INFO\tSSH: 37 failed logins in 24 h'
assert_contains "identical keys counted"             "$body" "| deploy | ED25519 | 256 | 2 |"
assert_contains "effective config table"             "$body" "| permitrootlogin | yes |"
assert_not_contains "no OK for root login"           "$findings" "Root login over SSH disabled"
rm -rf "$C"

echo "-- scenario: hardened configuration"
C="$(new_collected)"
cat > "$C/sshd.txt" <<'EOF'
port 2222
permitrootlogin no
passwordauthentication no
kbdinteractiveauthentication no
usepam yes
permitemptypasswords no
allowusers deploy
maxauthtries 3
x11forwarding no
ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
macs hmac-sha2-256-etm@openssh.com
kexalgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256
EOF
printf 'deploy|ED25519|256\nroot|ED25519|256\n' > "$C/keys.txt"
echo 0 > "$C/ssh_fails.txt"
run
assert_eq       "SSH port detected from config"      "$SSH_PORTS" "2222"
assert_contains "root login off → OK"                "$findings" $'OK\tRoot login over SSH disabled'
assert_contains "keys only → OK"                     "$findings" $'OK\tSSH keys only'
assert_contains "root keys while root login off"     "$findings" $'INFO\troot has SSH keys although root login is disabled'
for bad in CRIT WARN "No AllowUsers" "weak algorithms" "failed logins"; do
  assert_not_contains "nothing about: $bad"          "$findings" "$bad"
done
rm -rf "$C"

echo "-- scenario: root may log in with a key"
C="$(new_collected)"
printf 'port 22\npermitrootlogin prohibit-password\npasswordauthentication no\nkbdinteractiveauthentication no\n' > "$C/sshd.txt"
: > "$C/keys.txt"
run
assert_contains "prohibit-password → WARN"           "$findings" $'WARN\tRoot can log in with a key (PermitRootLogin prohibit-password)'
rm -rf "$C"

echo "-- scenario: Match blocks open what sshd -T shows closed (sshd -T without -C leaves them out)"
C="$(new_collected)"
printf '%s\n' 'port 22' 'permitrootlogin no' 'passwordauthentication no' 'kbdinteractiveauthentication no' \
  'usepam yes' 'permitemptypasswords no' 'authenticationmethods any' > "$C/sshd.txt"
printf '%s\t%s\n' 'User deploy' 'passwordauthentication yes' 'Address 192.0.2.0/24' 'permitrootlogin yes' \
  'User sftp' 'authenticationmethods publickey,password' 'User sftp' 'passwordauthentication yes' \
  'Group ops' 'kbdinteractiveauthentication yes' 'User deploy' 'passwordauthentication no' > "$C/sshd_match.txt"
printf 'root|ED25519|256\n' > "$C/keys.txt"
run
assert_contains "password for one account → WARN"    "$findings" $'WARN\tMatch User deploy: SSH password login enabled'
assert_contains "root from some addresses → CRIT"    "$findings" $'CRIT\tMatch Address 192.0.2.0/24: root login over SSH (PermitRootLogin yes)'
assert_contains "keyboard-interactive + PAM → WARN"  "$findings" $'WARN\tMatch Group ops: KbdInteractiveAuthentication + PAM — password login possible'
assert_not_contains "a key and a password: no WARN"  "$findings" "Match User sftp"
assert_not_contains "no OK: keys only"               "$findings" "SSH keys only"
assert_not_contains "no OK: root login disabled"     "$findings" "Root login over SSH disabled"
assert_not_contains "root keys are not useless"      "$findings" "although root login is disabled"
assert_contains "Match table under its heading"      "$body" "Exceptions for some connections (Match blocks)"
assert_contains "... the value that applies"         "$body" "| User deploy | passwordauthentication | yes |"
assert_not_contains "... not a later one (the first value wins)" "$body" "| User deploy | passwordauthentication | no |"
rm -rf "$C"

echo "-- scenario: Match blocks that close what is open, or repeat it: no more findings"
C="$(new_collected)"
printf '%s\n' 'port 22' 'permitrootlogin yes' 'passwordauthentication yes' 'kbdinteractiveauthentication no' \
  'usepam yes' 'authenticationmethods any' > "$C/sshd.txt"
printf '%s\t%s\n' 'Address 10.0.0.0/8' 'passwordauthentication no' 'User deploy' 'passwordauthentication yes' \
  'User admin' 'permitrootlogin prohibit-password' > "$C/sshd_match.txt"
: > "$C/keys.txt"
run
assert_contains "the global WARN stays"              "$findings" $'WARN\tSSH password login enabled'
assert_not_contains "nothing about Match blocks"     "$findings" "Match "
rm -rf "$C"

echo "-- scenario: AuthenticationMethods: a password counts only when it is enough alone"
C="$(new_collected)"
printf '%s\n' 'port 22' 'permitrootlogin no' 'passwordauthentication yes' 'kbdinteractiveauthentication no' \
  'usepam yes' 'authenticationmethods publickey,password' > "$C/sshd.txt"
: > "$C/keys.txt"
run
assert_not_contains "a key, then a password: no WARN" "$findings" "SSH password login enabled"
assert_contains "... OK, a key is always needed"     "$findings" $'OK\tSSH always requires a key (AuthenticationMethods publickey,password)'
sed -i 's/^authenticationmethods .*/authenticationmethods publickey password/' "$C/sshd.txt"   # a key OR a password
run
assert_contains "a key or a password → WARN"         "$findings" $'WARN\tSSH password login enabled'
assert_not_contains "... and no OK"                  "$findings" "always requires a key"
rm -rf "$C"

echo "-- scenario: no root data"
C=""
run
if [[ -x "$(command -v sshd || echo /usr/sbin/sshd)" ]]; then
  assert_contains "sshd -T skipped without root"     "$(cat "$SKIPPED")" "sshd -T configuration (needs sudo)"
else
  assert_contains "no sshd on this machine"          "$body" "sshd is not installed."
fi

echo "-- no root data: other accounts' authorized_keys are read with care (a named pipe would block forever)"
if has ssh-keygen; then
  K="$(mktemp -d)"; mkdir -p "$K"/{alice,mallory}/.ssh "$K/bin"
  ssh-keygen -q -t ed25519 -N '' -C test -f "$K/key" && cp "$K/key.pub" "$K/alice/.ssh/authorized_keys"
  mkfifo "$K/mallory/.ssh/authorized_keys"                                # another account's named pipe
  printf '#!/bin/sh\nexit 0\n' > "$K/bin/sshd"; chmod +x "$K/bin/sshd"   # a server with sshd installed
  printf '#!/bin/sh\necho "$*" >> "%s/calls"\nexec "%s" "$@"\n' "$K" "$(command -v ssh-keygen)" > "$K/bin/ssh-keygen"
  chmod +x "$K/bin/ssh-keygen"   # logs every call
  body="$(K="$K" PATH="$K/bin:$PATH" timeout 30 bash -c 'source "$ROOT/tests/lib.sh"; load_engine
    getent() { printf "%s\n" "alice:x:1001:1001::$K/alice:/bin/bash" "mallory:x:1002:1002::$K/mallory:/bin/bash"; }
    C=""; SECTION="6. SSH"; section_ssh 2>/dev/null; cat "$BODY"')"
  assert_contains "named pipe skipped, the scan goes on" "$body" "| alice | ED25519 | 256 | 1 |"
  assert_not_contains "... and it is not listed"   "$body" "| mallory |"
  assert_not_contains "... never opened"           "$(cat "$K/calls" 2>/dev/null)" "mallory"
  rm -rf "$K"
else
  echo "  skipped: ssh-keygen is not installed"
fi

echo "-- a home on a network share that does not answer: never touched, a note under the table"
if has ssh-keygen; then
  K="$(mktemp -d)"; mkdir -p "$K"/{alice,nfs/bob}/.ssh "$K/bin"
  ssh-keygen -q -t ed25519 -N '' -C test -f "$K/key"
  cp "$K/key.pub" "$K/alice/.ssh/authorized_keys"; cp "$K/key.pub" "$K/nfs/bob/.ssh/authorized_keys"
  printf '#!/bin/sh\nexit 0\n' > "$K/bin/sshd"; chmod +x "$K/bin/sshd"
  printf '#!/bin/sh\necho "$*" >> "%s/calls"\nexec "%s" "$@"\n' "$K" "$(command -v ssh-keygen)" > "$K/bin/ssh-keygen"
  chmod +x "$K/bin/ssh-keygen"   # logs every call
  scan() { K="$K" PATH="$K/bin:$PATH" timeout 30 bash -c 'source "$ROOT/tests/lib.sh"; load_engine
    getent() { printf "%s\n" "alice:x:1001:1001::$K/alice:/bin/bash" "bob:x:1002:1002::$K/nfs/bob:/bin/bash"; }
    C=""; [[ "$1" == root ]] && { C="$(new_collected)"; echo "alice|ED25519|256" > "$C/keys.txt"; }
    DEAD_SHARES=("$K/nfs"); SECTION="6. SSH"; section_ssh 2>/dev/null; cat "$BODY"; [[ -n "$C" ]] && rm -rf "$C"' _ "${1:-}"; }
  note=$'| alice | ED25519 | 256 | 1 |\n\n_Skipped: keys of accounts with a home on '"$K"'/nfs (network share does not respond)._'
  body="$(scan)"
  assert_contains "the other accounts are read"   "$body" "| alice | ED25519 | 256 | 1 |"
  assert_not_contains "... not the one on the share" "$body" "| bob |"
  assert_not_contains "... its file never opened" "$(cat "$K/calls" 2>/dev/null)" "/nfs/"
  assert_contains "a note under the table"        "$body" "$note"
  assert_contains "root data: the same note"      "$(scan root)" "$note"
  rm -rf "$K"
else
  echo "  skipped: ssh-keygen is not installed"
fi

echo "-- collect-root.sh: the shares the scan asks; a home on one that does not answer is never touched"
rule() { grep -F '[[ "$fs" == *:*' "$1" | sed 's/^ *//'; }
assert_eq "the same shares as ask_shares"        "$(rule "$ROOT/offline/collect-root.sh")" "$(rule "$ROOT/offline/lib/core.sh")"
od="$(sed -n '/^on_dead()/,/^}/p' "$ROOT/offline/collect-root.sh")"
assert_eq "on_dead: on it / one inside / elsewhere" \
  "$(bash -c "$od"'; dead_shares=(/home/jan); for p in /home/jan/.ssh "/home in" /home /srv; do on_dead $p && echo y || echo n; done')" $'y\ny\nn\nn'
if has ssh-keygen; then
  K="$(mktemp -d)"; mkdir -p "$K"/{alice,nfs/bob}/.ssh "$K/bin"
  ssh-keygen -q -t ed25519 -N '' -C test -f "$K/key"
  cp "$K/key.pub" "$K/alice/.ssh/authorized_keys"; cp "$K/key.pub" "$K/nfs/bob/.ssh/authorized_keys"
  printf '#!/bin/sh\necho "$*" >> "%s/calls"\nexec "%s" "$@"\n' "$K" "$(command -v ssh-keygen)" > "$K/bin/ssh-keygen"
  chmod +x "$K/bin/ssh-keygen"
  kt="$(sed -n '/^key_types()/,/^}/p' "$ROOT/offline/collect-root.sh")"
  res="$(printf '%s\n' "alice $K/alice" "bob $K/nfs/bob" | PATH="$K/bin:$PATH" timeout 30 bash -c "$od; $kt"'; dead_shares=("$1"); key_types' _ "$K/nfs")"
  assert_contains "a home elsewhere: read"         "$res" "alice|ED25519|256"
  assert_not_contains "a home on the share: not touched" "$res$(cat "$K/calls" 2>/dev/null)" "bob"
  rm -rf "$K"
fi

echo "-- collect-root.sh: authorized_keys may be a link — root follows it to normal files only"
if has ssh-keygen; then
  K="$(mktemp -d)"; mkdir -p "$K"/{alice,bob,carol,dave}/.ssh "$K/bin"
  ssh-keygen -q -t ed25519 -N '' -C test -f "$K/key" && cp "$K/key.pub" "$K/alice/.ssh/authorized_keys"
  ln -s "$K/alice/.ssh/authorized_keys" "$K/bob/.ssh/authorized_keys"   # link to a normal file: read
  ln -s /proc/version "$K/carol/.ssh/authorized_keys"                     # kernel file (like /proc/kmsg): never read
  mkfifo "$K/dave/.ssh/authorized_keys"                                   # named pipe: never opened (it would block)
  printf '#!/bin/sh\necho "$*" >> "%s/calls"\nexec "%s" "$@"\n' "$K" "$(command -v ssh-keygen)" > "$K/bin/ssh-keygen"
  chmod +x "$K/bin/ssh-keygen"   # logs every call
  kt="$(sed -n '/^key_types()/,/^}/p' "$ROOT/offline/collect-root.sh")"
  res="$(printf '%s\n' "alice $K/alice" "bob $K/bob" "carol $K/carol" "dave $K/dave" \
    | PATH="$K/bin:$PATH" timeout 30 bash -c "$kt; key_types")"
  calls="$(cat "$K/calls" 2>/dev/null)"
  assert_contains "own file: type and bits"          "$res" "alice|ED25519|256"
  assert_contains "link to a normal file: read"      "$res" "bob|ED25519|256"
  assert_not_contains "link to a kernel file: never read" "$calls$res" "/proc/"
  assert_not_contains "... not even as the link itself" "$calls" "carol"
  assert_not_contains "named pipe: never opened"     "$calls" "dave"
  assert_contains "ssh-keygen has a time limit"      "$kt" "timeout -k 3 10 ssh-keygen"
  rm -rf "$K"
else
  echo "  skipped: ssh-keygen is not installed"
fi

echo "-- collect-root.sh: Match blocks from sshd_config and its Include files"
sm="$(sed -n '/^ssh_match()/,/^}/p' "$ROOT/offline/collect-root.sh")"
smrun() { timeout 30 bash -c "$sm; ssh_dir='$1' ssh_all=' '; ssh_match '$1/sshd_config' '' '|$1/sshd_config|'"; }
K="$(mktemp -d)"; mkdir -p "$K/sshd_config.d"
cat > "$K/sshd_config" <<'EOF'
Include sshd_config.d/*.conf
PasswordAuthentication no
PermitRootLogin no
Match User deploy   # the deploy account
	PasswordAuthentication yes
	ForceCommand /usr/local/bin/hook --token=NOT-FOR-THE-REPORT
Match Address 192.0.2.0/24
  PermitRootLogin=yes
Match User inc
  Include extra.conf
  PermitEmptyPasswords yes
Match all
  PasswordAuthentication no
Match User late
  PasswordAuthentication yes
  ChallengeResponseAuthentication yes
EOF
printf 'Match Group ops\r\n  KbdInteractiveAuthentication YES\r\n' > "$K/sshd_config.d/10-ops.conf"
printf 'PasswordAuthentication yes\n' > "$K/sshd_config.d/20-global.conf"   # after a Match block in another file: global
mkfifo "$K/sshd_config.d/30-pipe.conf"                                       # never opened (it would block)
printf 'AuthenticationMethods publickey,password\n# PermitRootLogin yes\nMatch Host *.example.org\n  PermitRootLogin prohibit-password\n' > "$K/extra.conf"
res="$(smrun "$K")"
assert_eq "condition and login settings, in the order sshd reads them" "$res" "$(printf '%s\t%s\n' \
  'Group ops' 'kbdinteractiveauthentication yes' 'User deploy' 'passwordauthentication yes' \
  'Address 192.0.2.0/24' 'permitrootlogin yes' 'User inc' 'authenticationmethods publickey,password' \
  'User inc Host *.example.org' 'permitrootlogin prohibit-password' 'User inc' 'permitemptypasswords yes' \
  'User late' 'kbdinteractiveauthentication yes')"
assert_not_contains "other settings never leave root" "$res" "NOT-FOR-THE-REPORT"
assert_contains "the collector saves them"          "$(cat "$ROOT/offline/collect-root.sh")" '> "$OUT/sshd_match.txt"'
rm -rf "$K"
K="$(mktemp -d)"   # files that include each other: each one once on the way, the scan goes on
printf 'Include %s/a.conf\n' "$K" > "$K/sshd_config"
printf 'Match User a\n  PasswordAuthentication yes\nInclude %s/b.conf\n' "$K" > "$K/a.conf"
printf 'Include %s/a.conf\n' "$K" > "$K/b.conf"
res="$(smrun "$K")"; rc=$?
assert_eq "include loop: it ends"                    "$rc" 0
assert_eq "... and each file is read once"           "$res" $'User a\tpasswordauthentication yes'
rm -rf "$K"

finish
