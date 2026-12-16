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

finish
