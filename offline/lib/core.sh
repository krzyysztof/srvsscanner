# lib/core.sh — helpers: report output, findings, secret redaction, anonymization.
# Part of srvsscanner.sh (sourced by it, runs as the calling user). No user-facing texts here: see lang/.

# --- helpers ----------------------------------------------------------------------------------------

has() { command -v "$1" >/dev/null 2>&1; }
progress() { printf '==> %s\n' "$*" >&2; }
t() { local s="$1"; shift; timeout -k 3 "$s" "$@" < /dev/null; }   # time limit, no stdin

out() { printf '%s\n' "$*" >> "$BODY"; }
appx() { printf '%s\n' "$*" >> "$APPENDIX"; }
h3() { out ""; out "### $*"; out ""; }
# Code block. A ``` line inside (up to 3 spaces before it) would close it early and let the rest be read as Markdown.
block_to() { printf '%s\n' '```' >> "$1"; sed -E 's/^( {0,3})```/\1` ``/' >> "$1"; printf '%s\n' '```' >> "$1"; }
block() { block_to "$BODY"; }
join_list() { paste -sd, - | sed 's/,/, /g'; }
yn() { if [[ "$1" == 1 || "$1" == yes || "$1" == true ]]; then m yes; else m no; fi; }

# Names from outside (files, processes, containers, packages…) go into the report as plain text, on one line:
# \ ` < [ ] are escaped, so a name cannot add a link, an image or HTML (e.g. <!-- hiding the rest of the report).
# Links, images and HTML never come from our own texts either. Rules in redact_secrets must not split "\[" (see there).
MD_RE='[][\<`]'
md() { local s="${1-}"; s="${s//$'\n'/ }"; [[ "$s" =~ $MD_RE ]] && s="$(sed 's/[][\\<`]/\\&/g' <<<"$s")"; printf '%s' "$s"; }
md_plain() { sed -E 's/\\([][\\<`])/\1/g'; }   # back to the names as they are — for the terminal, not Markdown
code() { local s="${1-}" q="'"; s="${s//$'\n'/ }"; printf '%s' "${s//\`/$q}"; }   # inside `…` nothing can be escaped
cell() { local s="${1-}"; s="${s//$'\n'/ }"; [[ "$s" =~ $MD_RE ]] && s="$(md "$s")"; s="${s//|/\\|}"; printf '%s' "${s:-—}"; }
row() { local l="|" c; for c in "$@"; do l+=" $(cell "$c") |"; done; out "$l"; }
header() { row "$@"; local l="|" c; for c in "$@"; do l+=" --- |"; done; out "$l"; }

# finding LEVEL KEY [ARGS…] — LEVEL: CRIT | WARN | INFO | OK. The arguments come from outside: md (the text is ours).
finding() {
  local lv="$1" key="$2" a=() x; shift 2
  for x in "$@"; do a+=("$(md "$x")"); done
  printf '%s\t%s\t%s\n' "$lv" "$SECTION" "$(m "$key" "${a[@]}" | tr '\t\n' '  ')" >> "$FINDINGS"
}
skipped() { local s; s="$(m "$@")"; out "_$(m skipped_label): ${s}._"; printf '%s — %s\n' "$SECTION" "$s" >> "$SKIPPED"; }
needs_root() { [[ -n "$C" ]] && return 0; skipped needs_sudo "$(m "$@")"; return 1; }
cf() { [[ -n "$C" && -e "$C/$1" ]]; }   # collected file exists

close_section() {
  [[ -n "$SECTION" ]] || return 0
  local lines lv
  lines="$(awk -F'\t' -v s="$SECTION" '$2 == s && $1 != "OK" { print $1 "\t" $3 }' "$FINDINGS" \
    | while IFS=$'\t' read -r lv txt; do printf -- '- **%s** — %s\n' "$(m "lvl_$lv")" "$txt"; done)"
  [[ -n "$lines" ]] || return 0
  out ""; out "**$(m findings_label):**"; out ""; out "$lines"
}
h2() { close_section; SECTION="$*"; out ""; out "## $*"; out ""; progress "$*"; }

days_since() { local s; s="$(date -d "$1" +%s 2>/dev/null)" || return 1; echo $(( (NOW - s) / 86400 )); }
days_until() { local s; s="$(date -d "$1" +%s 2>/dev/null)" || return 1; echo $(( (s - NOW) / 86400 )); }
file_age_days() { local m; m="$(stat -c %Y "$1" 2>/dev/null)" || return 1; echo $(( (NOW - m) / 86400 )); }
version_of() { grep -m1 -E '[0-9]+\.[0-9]+' | sed -E 's/^[[:space:]]+//' | cut -c1-100; }
human() { [[ "${1:-0}" =~ ^[0-9]+$ ]] && numfmt --to=iec-i --suffix=B "$1" 2>/dev/null || echo "${1:-?}"; }

# Names other accounts choose (processes, files, packages in containers) may carry terminal control characters, which
# could change what the terminal shows. Removed from all report data before it is masked, printed or saved:
# C0 except tab and newline, DEL, C1 (U+0080–U+009F) and bytes that are not UTF-8.
strip_ctl() {
  tr -d '\000-\010\013-\037\177' | { if has iconv; then iconv -f UTF-8 -t UTF-8 -c || :; else cat; fi; } \
    | LC_ALL=C sed 's/\xc2[\x80-\x9f]//g'
}

# PEM private keys: a BEGIN line with the key-shaped lines after it (through END), or a whole key inside one line (JSON
# with \n). A marker inside other text — e.g. in a file name another account chose — removes nothing else: a filter
# that deleted everything up to some END line would let anyone hide the rest of the report.
redact_keys() {
  awk '
    function body(s) { return s ~ /^[[:space:]]*([A-Za-z0-9+\/=]+|Proc-Type:.*|DEK-Info:.*)?[[:space:]]*$/ }
    k && /^[[:space:]]*-----END [A-Z0-9 ]*PRIVATE KEY-----[[:space:]]*$/ { k = 0; next }
    k && body($0) { next }
    { k = 0 }
    /^[[:space:]]*-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[[:space:]]*$/ { print "[PRIVATE KEY REMOVED]"; k = 1; next }
    { gsub(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^-]*-----END [A-Z0-9 ]*PRIVATE KEY-----/, "[PRIVATE KEY REMOVED]"); print }'
}

# Secret filter — last line of defence for the WHOLE report (the real protection is not collecting secrets).
# Does not mask hashes (digests, commits) — they are not secrets.
# It runs on names already escaped by md: a rule whose value may contain "\" takes it only before "/" (JSON's "\/") —
# taking the "\" of "\[" and leaving the "[" would turn the name back into a link.
redact_secrets() {
  redact_keys | sed -E -f <(cat <<'SED'
s#([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@:[:space:]]*:[^/@[:space:]]+@#\1***:***@#g
s#(https?://)[^/@:[:space:]]+@#\1***@#g
s#(hooks\.slack\.com/(services|workflows|triggers)/|discord(app)?\.com/api/webhooks/)[A-Za-z0-9/_-]+#\1***#g
s#\bbot[0-9]{6,}:[A-Za-z0-9_-]{30,}#bot***#g
s/(gh[pousr]_|github_pat_)[A-Za-z0-9_]{16,}/\1***/g
s/glpat-[A-Za-z0-9_-]{16,}/glpat-***/g
s/xox[abposr]-[A-Za-z0-9-]{8,}/xox?-***/g
s/\bsk-(ant-)?[A-Za-z0-9_-]{16,}/sk-***/g
s/\b([sr]k_(live|test)_|whsec_)[A-Za-z0-9]{16,}/\1***/g
s/\bAKIA[0-9A-Z]{16}\b/AKIA***/g
s/\bAIza[0-9A-Za-z_-]{30,}/AIza***/g
s/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/[JWT ***]/g
s#\bbase64:([A-Za-z0-9+/]|\\+/){16,}={0,2}#base64:***#g
s#\b(Bearer|Basic)[[:space:]]+([A-Za-z0-9._~+/=-]|\\+/){8,}#\1 ***#gI
s/\bNOPASSWD:/NOPASSWD@@SEP@@/g
s/\b([A-Za-z0-9_.-]*(pass|passwd|password|pwd|passphrase|secret|token|key|apikey|auth|credentials?|cookie|salt|dsn|signature)[0-9]*)(["']?[[:space:]]*[:=][[:space:]]*["']?)[^[:space:]"',;]+/\1\3***/gI
s/(--[A-Za-z0-9_-]*(pass|passwd|password|secret|token|apikey|api-key)[A-Za-z0-9_-]*)([= ]+)[^[:space:]-][^[:space:]]*/\1\3***/gI
s/\b(mysql|mysqldump|mariadb|mariadb-dump)([^|;&]*[[:space:]])-p[^[:space:]]+/\1\2-p***/g
s/\b(sshpass[[:space:]]+-p)[[:space:]]*[^[:space:]]+/\1 ***/g
:login
s/\b((curl|lftp)\b[^|;&]*[[:space:]](-u[[:space:]]*|--user(=|[[:space:]]+))["']?)[^*[:space:]"'][^[:space:]"']*/\1***/
t login
s/\b(redis-cli\b[^|;&]*[[:space:]]-a[[:space:]]*)[^*[:space:]-][^[:space:]]*/\1***/g
s/\b((add_header|proxy_set_header|fastcgi_param|uwsgi_param|SetEnv|(Request)?Header([[:space:]]+always)?[[:space:]]+(set|add|append|merge))[[:space:]]+["']?[A-Za-z0-9_.-]*(pass|pwd|secret|token|key|auth|credential|cookie|signature|session)[A-Za-z0-9_.-]*["']?[[:space:]]+["']?)[^$[:space:]"';][^[:space:]"';]*/\1***/gI
s/@@SEP@@/:/g
SED
)
}
# The masks look like Markdown ("[JWT ***]"): a "(", "[" or ":" right after one would make a link of it. Report only.
md_masks() { sed -E 's/(\[(JWT \*\*\*|PRIVATE KEY REMOVED)\])([[(:])/\1\\\3/g'; }

# --- anonymization: IPs without the last part, domains/hostname/personal accounts to 3 characters ---
# (0.0.0.0 and 127.x are kept — they tell who can connect; IPs only in the body, not in package lists)

mask_name() { local s="$1"; if (( ${#s} > 3 )); then printf '%s***' "${s:0:3}"; else printf '%s***' "${s:0:1}"; fi; }

registrable_domain() {   # "www.example.com.pl" → "example com.pl"
  local d="${1,,}" n p
  d="${d%.}"
  IFS=. read -ra p <<<"$d"
  n=${#p[@]}
  (( n >= 2 )) || return 1
  if (( n >= 3 )) && (( ${#p[n-2]} <= 3 )); then printf '%s %s.%s\n' "${p[n-3]}" "${p[n-2]}" "${p[n-1]}"
  else printf '%s %s\n' "${p[n-2]}" "${p[n-1]}"; fi
}

mask_ips() {
  sed -E \
    -e 's/(^|[^0-9.])0\.0\.0\.0([^0-9.]|$)/\1QQZEROQQ\2/g' \
    -e 's/(^|[^0-9.])127\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})([^0-9.]|$)/\1127QQDOTQQ\2QQDOTQQ\3QQDOTQQ\4\5/g' \
    -e 's/(^|[^0-9A-Za-z.:~+_-])([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,3}([^0-9A-Za-z.~+_-]|$)/\1\2.x\3/g' \
    -e 's/(^|[^0-9A-Za-z.:~+_-])([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,3}([^0-9A-Za-z.~+_-]|$)/\1\2.x\3/g' \
    -e 's/(^|[^0-9a-fA-F:])([23][0-9a-f]{3}):([0-9a-f]{1,4}):[0-9a-f:]*[0-9a-f]/\1\2:\3:x::/g' \
    -e 's/(::[fF]{4}:)([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,3}([^0-9A-Za-z.~+_-]|$)/\1\2.x\3/g' \
    -e 's/QQZEROQQ/0.0.0.0/g' -e 's/QQDOTQQ/./g'
}

prepare_anonymization() {   # sed script: domains, hostname, personal accounts
  local f="$TMPD/anon.sed" d n s u fqdn
  : > "$f"
  esc() { sed 's#[].*^$/[]#\\&#g' <<<"$1"; }   # note: "[." inside brackets is a collating symbol
  fqdn="$(hostname -f 2>/dev/null)"; [[ "$fqdn" == *.* ]] && echo "$fqdn" >> "$DOMAINS"
  sort -u "$DOMAINS" | while read -r d; do
    d="${d#\*.}"
    [[ "$d" == *.* && "$d" =~ ^[A-Za-z0-9.-]+$ ]] || continue
    read -r n s < <(registrable_domain "$d") || continue
    printf 's/(^|[^A-Za-z0-9-])%s\\.%s([^A-Za-z0-9-]|$)/\\1%s.%s\\2/gI\n' "$(esc "$n")" "$(esc "$s")" "$(mask_name "$n")" "$s"
  done | sort -u >> "$f"
  [[ "$HOST" =~ ^[A-Za-z0-9-]{4,}$ ]] && \
    printf 's/(^|[^A-Za-z0-9_-])%s([^A-Za-z0-9_-]|$)/\\1%s\\2/g\n' "$(esc "$HOST")" "$(mask_name "$HOST")" >> "$f"
  getent passwd | awk -F: '$3 >= 1000 && $3 < 60000 { print $1 }' | sort -u | while read -r u; do
    case "$u" in ubuntu|debian|admin|user|git|docker|www|web|app|test|ftp) continue ;; esac   # generic names
    printf 's/(^|[^A-Za-z0-9_-])%s([^A-Za-z0-9_]|$)/\\1%s\\2/g\n' "$(esc "$u")" "$(mask_name "$u")"
  done >> "$f"
  # second pass: in "app:app" the first match consumes the shared character
  grep -v '/gI$' "$f" > "$f.2"; cat "$f.2" >> "$f"; rm -f "$f.2"
  unset -f esc
}

os_ecosystem() {   # OSV ecosystem name: ID VERSION_ID PRETTY_NAME — inside a container the image chooses all three
  [[ "${2:-}" =~ ^[0-9]+(\.[0-9]+)* ]] || return 0
  local v="${BASH_REMATCH[0]}"   # the version's digits and dots only, whatever else os-release says
  case "$1" in
    ubuntu) if [[ "${3:-}" == *LTS* ]]; then echo "Ubuntu:$v:LTS"; else echo "Ubuntu:$v"; fi ;;
    debian) echo "Debian:${v%%.*}" ;;
    alpine) echo "Alpine:v$(cut -d. -f1,2 <<<"$v")" ;;
  esac
}
