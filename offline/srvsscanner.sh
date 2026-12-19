#!/usr/bin/env bash
#
# srvsscanner.sh — server inventory & security report (Ubuntu/Debian), no secrets.
#
# This file is the engine only: it contains no user-facing text. All texts live in lang/<code>.sh
# (lang/en.sh is the reference — copy it to add a language). Run with --help for usage.
#
# Read-only, no network. Never reads .env contents, private keys, container environment variables
# or process command lines; the whole report goes through a redaction filter.

set -uo pipefail
ORIG_LOCALE="${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}"   # for the default report language
export LC_ALL=C.UTF-8 LANG=C.UTF-8                  # predictable command output for parsing
umask 077
# Debian's default PATH for normal users has no sbin directories (sysctl, nginx, apache2, iptables, …)
for _d in /usr/local/sbin /usr/sbin /sbin; do [[ ":$PATH:" == *":$_d:"* ]] || PATH="$PATH:$_d"; done; unset _d; export PATH

# As root, load only code no other account can change: file and its directory owned by root, no write for group/others.
root_trusts() {
  local f p uid mode
  f="$(readlink -f -- "$1")" || return 1
  for p in "$f" "$(dirname -- "$f")"; do
    read -r uid mode < <(stat -c '%u %a' -- "$p" 2>/dev/null) || return 1
    [[ "$uid" == 0 ]] && (( ! (8#$mode & 8#022) )) || return 1
  done
}
need_root_owned() {
  [[ $EUID -ne 0 ]] || root_trusts "$1" || { echo "Refusing to load $1 as root: it must be owned by root and writable only by root" >&2; exit 1; }
}
# Started with sudo: stop before root loads or creates anything. Only collect-root.sh needs root and srvsscanner
# starts it with sudo itself; everything else runs as the calling user, and the report lands in their home.
if [[ $EUID -eq 0 && -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then
  echo "Run it without sudo (as $SUDO_USER): srvsscanner asks for the sudo password itself and runs only collect-root.sh as root." >&2
  exit 2
fi
need_root_owned "${BASH_SOURCE[0]}"

VERSION="0.2.0"
SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
SEARCH_DIRS="/var/www /srv /opt"
OUTPUT=""
FORMAT=""            # md | html | both; empty: chosen by choose_format
NO_CONTAINERS=0
LANG_CODE=""
IMAGE_MAX_DAYS=90     # older image in use → WARN
CERT_WARN_DAYS=30     # certificate: WARN / CRIT below this many days left — for shorter-lived
CERT_CRIT_DAYS=14     # certificates below a third / a sixth of their lifetime (lib/10-web.sh)
DF_SHARE_WAIT=10      # seconds a network share (NFS, SMB…) has to answer df; one that does not is skipped everywhere
# Prefix for the system files read by sections 1, 2, 8, 10 (Apache and the certificates it names) and 11
# (/etc, /usr, /var, /boot, /proc/self/mounts): empty = this machine. Other sections ignore it; web roots
# (DocumentRoot) stay real paths, as section 12 scans this machine. Only the tests set it, after loading this file.
# Never taken from the environment: a scan of fake files would report a fake "all fine". collect-root.sh has no
# such prefix.
SYSROOT=""

# The online version sources this file and appends its own sections here. No network code in this file.
EXTRA_SECTIONS=()
SCANNER_NAME="srvsscanner.sh (offline)"

# --- texts ------------------------------------------------------------------------------------------

declare -gA M=()   # -g: stays global even when this file is sourced inside a function
# m KEY [ARGS…] — text from the language file, printf format (%s = value); missing key → English → key
m() { local k="$1"; shift; printf -- "${M[$k]:-$k}" "$@"; }

load_lang() {
  local code="$LANG_CODE"
  if [[ -z "$code" ]]; then code="${ORIG_LOCALE%%_*}"; code="${code%%.*}"; fi
  [[ "$code" =~ ^[a-z]{2,3}$ && -r "$SCRIPT_DIR/lang/$code.sh" ]] || code=en
  [[ -n "$LANG_CODE" && "$LANG_CODE" != "$code" ]] && echo "Unknown language '$LANG_CODE', using en. Available: $(ls "$SCRIPT_DIR/lang" | sed 's/\.sh$//' | paste -sd' ')" >&2
  local lf
  for lf in "$SCRIPT_DIR/lang/en.sh" "$SCRIPT_DIR/lang/$code.sh"; do need_root_owned "$lf"; done
  # shellcheck source=lang/en.sh
  source "$SCRIPT_DIR/lang/en.sh"
  # shellcheck disable=SC1090
  [[ "$code" == en ]] || source "$SCRIPT_DIR/lang/$code.sh"
  LANG_CODE="$code"
}

parse_args() {
  local a
  for a in "$@"; do [[ "$a" == --lang=* ]] && LANG_CODE="${a#--lang=}"; done
  local prev=""; for a in "$@"; do [[ "$prev" == --lang ]] && LANG_CODE="$a"; prev="$a"; done
  load_lang
  while (($#)); do
    case "$1" in
      -o|--output|--wyjscie) [[ -n "${2:-}" ]] || { m err_missing "$1" >&2; exit 2; }; OUTPUT="$2"; shift 2 ;;
      -f|--format) [[ -n "${2:-}" ]] || { m err_missing "$1" >&2; exit 2; }
        set_format "$2" || { m err_format "$2" >&2; exit 2; }; shift 2 ;;
      --format=*) set_format "${1#--format=}" || { m err_format "${1#--format=}" >&2; exit 2; }; shift ;;
      -d|--dirs|-k|--katalogi) [[ -n "${2:-}" ]] || { m err_missing "$1" >&2; exit 2; }; SEARCH_DIRS+=" ${2//,/ }"; shift 2 ;;
      --no-containers|--bez-kontenerow) NO_CONTAINERS=1; shift ;;
      --from) [[ -n "${2:-}" ]] || { m err_missing "$1" >&2; exit 2; }; C="$2"; shift 2 ;;
      --no-root) NO_ROOT=1; shift ;;
      --lang) [[ -n "${2:-}" ]] || { m err_missing "$1" >&2; exit 2; }; shift 2 ;;
      --lang=*) shift ;;
      -h|--help|--pomoc) m usage; exit 0 ;;
      *) m err_option "$1" "$0" >&2; exit 2 ;;
    esac
  done
}

set_format() {   # md | html | both (oba) → FORMAT
  case "${1,,}" in
    md|markdown) FORMAT=md ;;
    html|htm) FORMAT=html ;;
    both|oba|md+html) FORMAT=both ;;
    *) return 1 ;;
  esac
}
interactive() { [[ -t 0 && -t 2 ]]; }   # a person at a terminal (the tests replace it)
# Report format: --format, else the extension of -o, else a question — only at a terminal and before the sudo password.
# From cron, a pipe or ssh without -t nothing is asked: Markdown, as before.
choose_format() {
  local a
  [[ -n "$FORMAT" ]] && return 0
  if [[ -n "$OUTPUT" ]]; then
    case "${OUTPUT,,}" in *.html|*.htm) FORMAT=html ;; *) FORMAT=md ;; esac
    return 0
  fi
  FORMAT=md
  interactive || return 0
  m format_question >&2
  while :; do
    m format_prompt >&2
    IFS= read -r a || { echo >&2; return 0; }   # end of input (Ctrl+D): as Enter
    a="${a//[[:space:]]/}"
    case "${a,,}" in
      ''|1|md) FORMAT=md; return 0 ;;
      2|html) FORMAT=html; return 0 ;;
      3|both|oba) FORMAT=both; return 0 ;;
    esac
  done
}

C=""          # directory with data collected by collect-root.sh (empty = partial report)
C_OWNED=0     # created by this run → removed at exit
NO_ROOT=0
REAL_HOME="$(getent passwd "$EUID" | cut -d: -f6)"   # the report goes to the home of the account that runs the scan
HOST="$(hostname -s 2>/dev/null || hostname)"
NOW="$(date +%s)"

TMPD="$(mktemp -d)" || exit 1
cleanup() { rm -rf "$TMPD"; if (( C_OWNED )) && [[ "$C" == /tmp/srvsscanner-collect.* ]]; then rm -rf "$C"; fi; }
trap cleanup EXIT
BODY="$TMPD/body.md"; APPENDIX="$TMPD/appendix.md"; FINDINGS="$TMPD/findings.tsv"; SKIPPED="$TMPD/skipped.txt"
INVENTORY="$TMPD/inventory.txt"   # ecosystem|name|version|where — for the online version (OSV)
DOMAINS="$TMPD/domains.txt"       # domains to mask
: > "$BODY"; : > "$APPENDIX"; : > "$FINDINGS"; : > "$SKIPPED"; : > "$INVENTORY"; : > "$DOMAINS"

SECTION=""
SSH_PORTS="22"
WEBROOTS=()
ROOTS=()
LEVELS=(CRIT WARN INFO OK)   # internal codes; displayed via m lvl_<code>


# --- modules (definitions only) ---------------------------------------------------------------------
# lib/core.sh first, then sections in order, then the HTML page and the report. Never sourced by root if others can modify them.
load_modules() {
  local f
  for f in "$SCRIPT_DIR/lib/core.sh" "$SCRIPT_DIR"/lib/[0-9][0-9]-*.sh "$SCRIPT_DIR/lib/html.sh" "$SCRIPT_DIR/lib/report.sh"; do
    [[ -r "$f" ]] || { echo "Missing module: $f" >&2; exit 1; }
    need_root_owned "$f"
    # shellcheck disable=SC1090
    source "$f"
  done
}
load_modules

# Root data: only collect-root.sh runs as root; everything else runs as the calling user.
run_collector() {
  local col="$SCRIPT_DIR/collect-root.sh" d
  if [[ -n "$C" ]]; then [[ -f "$C/complete" ]] || { m err_from "$C" >&2; exit 2; }; return 0; fi
  if [[ $EUID -eq 0 ]]; then   # real root: a start with sudo was refused at the top of this file
    d="$(bash "$col")" || exit 1
    m warn_real_root >&2; C="$d"; C_OWNED=1; return 0
  fi
  (( NO_ROOT )) && return 0
  m sudo_prompt >&2
  if d="$(sudo bash "$col")" && [[ -f "$d/complete" ]]; then C="$d"; C_OWNED=1
  else m warn_no_root >&2; fi
}

main() {
  parse_args "$@"
  choose_format   # before the sudo password: then the scan needs nobody
  local start=$SECONDS f
  run_collector
  progress "$SCANNER_NAME $VERSION — $([[ -n "$C" ]] && m mode_full || m mode_partial)"
  detect_ssh_ports
  ask_shares   # before anything touches a network share that may not answer (lib/core.sh)
  section_system; section_updates; section_software; section_services; section_network; section_ssh
  section_accounts; section_fail2ban; section_docker; section_web; section_databases; section_projects; section_cron
  section_hardening
  appendix_packages
  for f in "${EXTRA_SECTIONS[@]}"; do "$f"; done
  close_section
  build_report $((SECONDS - start))
}

# Run directly → scan; sourced (online version) → definitions only.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
