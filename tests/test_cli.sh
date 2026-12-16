#!/usr/bin/env bash
# tests/test_cli.sh — offline/srvsscanner.sh itself: options, PATH, where the report goes, starting as root or with sudo.
# Root is simulated with a user namespace (unshare -r): our files look like root's there, nothing really runs as root.
set -uo pipefail
source "$ROOT/tests/lib.sh"
W="$(mktemp -d)"
S="$ROOT/offline/srvsscanner.sh"
cli() { env LC_ALL=C LANG=C timeout 20 bash "$S" "$@" > "$W/out" 2> "$W/err"; echo $?; }   # → exit code
sourced() { env "${@:2}" bash -c 'source "$1" >/dev/null 2>&1; printf %s "${!2}"' _ "$S" "$1"; }   # VAR [ENV…] → value

echo "-- options"
assert_eq "--lang without a value: error, no hang"   "$(cli --no-root --lang)" 2
assert_contains "... and it says what is missing"    "$(cat "$W/err")" "Missing value after --lang"
assert_eq "unknown option → exit 2"                   "$(cli --no-such-option)" 2
assert_eq "--help → exit 0"                           "$(cli --help)" 0
assert_contains "help text on stdout"                 "$(cat "$W/out")" "Usage"
assert_eq "collect-root.sh executable (docs: sudo ./collect-root.sh)" \
  "$([[ -x "$ROOT/offline/collect-root.sh" ]] && echo yes || echo no)" yes

echo "-- PATH on Debian (no sbin directories for normal users)"
assert_eq "sbin directories appended, order kept"    "$(sourced PATH PATH=/usr/local/bin:/usr/bin:/bin)" \
  "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin"
assert_eq "nothing added twice"                      "$(sourced PATH PATH=/usr/sbin:/usr/bin:/bin)" "/usr/sbin:/usr/bin:/bin:/usr/local/sbin:/sbin"

echo "-- the report goes to the home of the account that runs the scan"
assert_eq "SUDO_USER=root left over: still our home" "$(sourced REAL_HOME SUDO_USER=root)" "$(getent passwd "$EUID" | cut -d: -f6)"

echo "-- started as root (simulated)"
if ! unshare -r true 2>/dev/null; then
  echo "  skipped: user namespaces are not available here"
else
  cp -r "$ROOT/offline" "$W/ok"; chmod -R go-w "$W/ok"            # root-style permissions
  cp -r "$W/ok" "$W/gw"; chmod g+w "$W/gw/lib/core.sh"              # one module writable by the group (umask 002)
  mkdir "$W/tmp"; ln -s /etc/hostname "$W/foreign"                  # /etc/hostname: owned by the real root = nobody here
  asroot() {   # SUDO_USER (may be empty) COMMAND… → exit code
    local u="$1"; shift
    env -u SUDO_USER -u SUDO_UID -u SUDO_GID ${u:+SUDO_USER="$u"} LC_ALL=C LANG=C TMPDIR="$W/tmp" \
      unshare -r timeout 20 bash "$@" > "$W/out" 2> "$W/err"; echo $?
  }
  assert_eq "with sudo: refused"                      "$(asroot someone "$W/gw/srvsscanner.sh" --no-root)" 2
  assert_contains "... saying how to run it"          "$(cat "$W/err")" "Run it without sudo (as someone)"
  assert_not_contains "... before loading any module" "$(cat "$W/err")" "Refusing to load"
  assert_eq "... leaving nothing behind"              "$(ls -A "$W/tmp")" ""
  assert_eq "real root, root's files: they load"      "$(asroot "" "$W/ok/srvsscanner.sh" --help)" 0
  assert_eq "real root, module writable by group: refused" "$(asroot "" "$W/gw/srvsscanner.sh" --help)" 1
  assert_contains "... naming the module"             "$(cat "$W/err")" "Refusing to load $W/gw/lib/core.sh as root"
  trusts() { env -u SUDO_USER unshare -r bash -c 'source "$1" >/dev/null 2>&1; root_trusts "$2" && echo yes || echo no' _ "$W/ok/srvsscanner.sh" "$1"; }
  assert_eq "root's own module → trusted"             "$(trusts "$W/ok/lib/core.sh")" yes
  assert_eq "file of another account → not trusted"   "$(trusts "$W/foreign")" no
fi

rm -rf "$W"
finish
