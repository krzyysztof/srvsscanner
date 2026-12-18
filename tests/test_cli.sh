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

echo "-- report format: --format, the name after -o, the question at a terminal"
assert_eq "--format without a value: error, no hang" "$(cli --no-root --format)" 2
assert_eq "--format pdf: error"                      "$(cli --no-root --format pdf)" 2
assert_contains "... naming it"                      "$(cat "$W/err")" "Unknown format: pdf"
# choose_format, with the terminal check replaced: ANSWERS OUTPUT TERMINAL(0 = yes) → the format; what it asked: $W/q
fmt() {
  printf '%s' "$1" | env LC_ALL=C LANG=C bash -c 'source "$1" >/dev/null 2>&1; LANG_CODE=en; load_lang; OUTPUT="$2"; t="$3"
    interactive() { return "$t"; }; choose_format 2> "$4"; printf %s "$FORMAT"' _ "$S" "$2" "$3" "$W/q"
}
assert_eq "no terminal: Markdown"                    "$(fmt $'2\n' '' 1)" md
assert_eq "... nothing asked"                        "$(cat "$W/q")" ""
assert_eq "terminal, Enter: Markdown"                "$(fmt $'\n' '' 0)" md
assert_contains "... after the question"             "$(cat "$W/q")" "Report format:"
assert_eq "terminal, 2: HTML"                        "$(fmt $'2\n' '' 0)" html
assert_eq "terminal, 3: both"                        "$(fmt $'3\n' '' 0)" both
assert_eq "wrong answers: asked again"               "$(fmt $'x\n9\n 2 \n' '' 0)" html
assert_eq "... three times"                          "$(grep -o 'Choose' "$W/q" | wc -l)" 3
assert_eq "end of input: Markdown"                   "$(fmt '' '' 0)" md
assert_eq "-o report.HTML: HTML, nothing asked"      "$(fmt $'3\n' r.HTML 0)" html
assert_eq "-o report.md: Markdown"                   "$(fmt $'3\n' r.md 0)" md
parsed() { env LC_ALL=C LANG=C bash -c 'source "$1" >/dev/null 2>&1; shift; parse_args "$@" 2>/dev/null; printf %s "$FORMAT"' _ "$S" "$@"; }
assert_eq "--format oba"                             "$(parsed --format oba)" both
assert_eq "--format=HTML"                            "$(parsed --format=HTML)" html
assert_eq "-f md"                                    "$(parsed -f md)" md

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
