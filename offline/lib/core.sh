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

# --- network shares (NFS, SMB…) ----------------------------------------------------------------------------------
# One that stopped answering makes whatever touches it wait forever: df, find, stat, even [[ -d ]] in this shell.
# ask_shares (main, before the sections) asks each one once, by a df of its own with a time limit; after that the
# checks only compare names. Shares are what df -l leaves out: host:path, //host/share for SMB, AFS (as in
# collect-root.sh). /proc/mounts writes a space as \040.
SHARE_MNT=(); SHARE_DF=(); DEAD_SHARES=(); SHARES_ASKED=""; declare -gA SHARE_NOTED=()
ask_shares() {
  [[ -z "$SHARES_ASKED" ]] || return 0; SHARES_ASKED=1
  local fs mnt typ l rc
  while read -r fs mnt typ _; do
    [[ "$fs" == *:* || ( "$fs" == //* && "$typ" =~ ^(smbfs|smb3|cifs)$ ) || "$typ" =~ ^(afs|auristorfs)$ ]] || continue
    mnt="$(printf '%b' "$mnt")"
    l="$(t "$DF_SHARE_WAIT" df -hPT -- "$mnt" 2>/dev/null)"; rc=$?
    if (( rc == 124 || rc == 137 )); then DEAD_SHARES+=("$mnt")
    else SHARE_MNT+=("$mnt"); SHARE_DF+=("$(tail -n +2 <<<"$l")"); fi
  done < <(cat "$SYSROOT/proc/self/mounts" 2>/dev/null)
}
# dead_share PATH [in] → the share that did not answer which PATH lies on; with "in" also one inside PATH (a search
# through PATH would reach it). Exit 1: none. Compares names only: nothing is touched.
dead_share() {
  local d p="${1%/}"
  for d in "${DEAD_SHARES[@]}"; do
    [[ "$p" == "$d" || "$p" == "$d"/* || ( -n "${2:-}" && "$d" == "$p"/* ) ]] && { printf '%s\n' "$d"; return 0; }
  done
  return 1
}
# share_skip PATH [in] → as dead_share, and a note on what is left out (once per section). Never inside a table.
share_skip() {
  local d p="${1%/}"; d="$(dead_share "$@")" || return 1
  if [[ "$p" == "$d" || "$p" == "$d"/* ]]; then
    [[ -n "${SHARE_NOTED[$SECTION|$d]:-}" ]] || { SHARE_NOTED[$SECTION|$d]=1; skipped sk_share_dead "$(md "$d")"; }
  elif [[ -z "${SHARE_NOTED[$SECTION|$p|$d]:-}" ]]; then
    SHARE_NOTED[$SECTION|$p|$d]=1; skipped sk_share_inside "$(md "${p:-/}")" "$(md "$d")"
  fi
  return 0
}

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
# taking the "\" of "\[" and leaving the "[" would turn the name back into a link. So a value ends only at a space, a
# quote, "," or ";", or (in the command rules, whose values never take a "\") at "\", "|", ";", "&", "<" or ">".
# Links whose path is the secret: webhooks, cron monitoring pings (hc-ping.com…), and a UUID anywhere in a link.
redact_secrets() {
  redact_keys | sed -E -f <(cat <<'SED'
s#([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@:[:space:]]*:[^/@[:space:]]+@#\1***:***@#g
s#(https?://)[^/@:[:space:]]+@#\1***@#g
s#(hooks\.slack\.com/(services|workflows|triggers)/|discord(app)?\.com/api/webhooks/|webhook\.office\.com/webhookb2/)[A-Za-z0-9/@_-]+#\1***#g
s#(://[^/[:space:]]+/hooks/)[A-Za-z0-9]{16,}#\1***#g
s#\b(hc-ping\.com/|nosnch\.in/|cronitor\.link/(p/)?|heartbeat\.uptimerobot\.com/|ntfy\.sh/)[A-Za-z0-9_-]+#\1***#g
s#(://[^[:space:]]*/(ping|api/push|api/v1/heartbeat)/)[A-Za-z0-9_-]+#\1***#g
:uuid
s#(://[^[:space:]]*)[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}#\1***#
t uuid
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
s/\b((Proxy-)?Authorization["']?[[:space:]]*[:=][[:space:]]*["']?)([A-Za-z-]+[[:space:]]+)?[^*[:space:]"',;][^[:space:]"',;]*/\1\3***/gI
s#\b(Bearer|Basic)[[:space:]]+([A-Za-z0-9._~+/=-]|\\+/){8,}#\1 ***#gI
s/\bNOPASSWD:/NOPASSWD@@SEP@@/g
s/\b([A-Za-z0-9_.-]*(pass|passwd|password|pwd|passphrase|secret|token|key|apikey|auth|credentials?|cookie|salt|dsn|signature|sig)[0-9]*([_.-][A-Za-z0-9_.-]*)?)(["']?[[:space:]]*[:=][[:space:]]*)"([^"\\]|\\.)*"/\1\4"***"/gI
s/\b([A-Za-z0-9_.-]*(pass|passwd|password|pwd|passphrase|secret|token|key|apikey|auth|credentials?|cookie|salt|dsn|signature|sig)[0-9]*([_.-][A-Za-z0-9_.-]*)?)(["']?[[:space:]]*[:=][[:space:]]*)'[^']*'/\1\4'***'/gI
s/\b([A-Za-z0-9_.-]*(pass|passwd|password|pwd|passphrase|secret|token|key|apikey|auth|credentials?|cookie|salt|dsn|signature|sig)[0-9]*([_.-][A-Za-z0-9_.-]*)?)(["']?[[:space:]]*[:=][[:space:]]*["']?)[^*[:space:]"',;][^[:space:]"',;]*/\1\4***/gI
s/(--[A-Za-z0-9_-]*(pass|passwd|password|secret|token|apikey|api-key)[A-Za-z0-9_-]*)([= ]+)[^[:space:]-][^[:space:]]*/\1\3***/gI
s/(^|[[:space:]"'=([{,;])(-(pass|passwd|password|secret|token|apikey|api-key)[A-Za-z0-9_-]*)([= ]+)[^[:space:]-][^[:space:]]*/\1\2\4***/gI
s/\b(mysql|mysqldump|mariadb|mariadb-dump)([^|;&]*[[:space:]])-p('[^']*'|"[^"]*"|[^[:space:]]+)/\1\2-p***/g
s/\b(sshpass[[:space:]]+-p)[[:space:]]*('[^']*'|"[^"]*"|[^[:space:]]+)/\1 ***/g
s/\b((mongo|mongosh|mongodump|mongorestore|mongoexport|mongoimport|mongofiles|mongostat|mongotop|ncftp|ncftpget|ncftpput|ncftpls)\b[^|;&]*[[:space:]]-p([[:space:]]+|=)?)('[^']*'|"[^"]*"|[^-*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)/\1***/g
s/\b((un)?zip\b[^|;&]*[[:space:]]-[A-Za-z0-9]*P[[:space:]]*)('[^']*'|"[^"]*"|[^-*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)/\1***/g
s/\b((7z[ar]?|rar|unrar)\b[^|;&]*[[:space:]]-p)('[^']*'|"[^"]*"|[^*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)/\1***/g
s/\b(openssl\b[^|;&]*[[:space:]]-[kK][[:space:]]+)('[^']*'|"[^"]*"|[^-*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)/\1***/g
s/\b(ldap[a-z]*\b[^|;&]*[[:space:]]-[A-Za-z]*w[[:space:]]*)('[^']*'|"[^"]*"|[^-*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)/\1***/g
s/\b(ldappasswd\b[^|;&]*[[:space:]]-[as][[:space:]]*)('[^']*'|"[^"]*"|[^-*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)/\1***/g
s/\b((sqlcmd|bcp)\b[^|;&]*[[:space:]]-P[[:space:]]*)('[^']*'|"[^"]*"|[^-*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)/\1***/g
s/\b(sendemail\b[^|;&]*[[:space:]]-xp[[:space:]]+)('[^']*'|"[^"]*"|[^-*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)/\1***/gI
s/\b((docker|podman|buildah|skopeo|nerdctl|helm)[[:space:]]+([a-z-]+[[:space:]]+)?login\b[^|;&]*[[:space:]]-p[[:space:]]*)('[^']*'|"[^"]*"|[^-*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)/\1***/g
s/\b(aws[[:space:]]+configure[[:space:]]+set[[:space:]]+[A-Za-z0-9_.-]*(secret|key|token)[A-Za-z0-9_.-]*[[:space:]]+)('[^']*'|"[^"]*"|[^-*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)/\1***/gI
s/([[:space:]](-U|--user(name)?[= ])[[:space:]]*["']?[^%[:space:]"']*%)[^*[:space:]"'][^[:space:]"']*/\1***/g
s#\b(smbclient[[:space:]]+(-[^[:space:]]+[[:space:]]+)*//[^[:space:]]+[[:space:]]+)('[^']*'|"[^"]*"|[^-*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)#\1***#g
s/\b(htpasswd[[:space:]]([^|;&<>]*[[:space:]])?-[A-Za-z0-9]*b[^|;&<>]*[[:space:]])('[^']*'|"[^"]*"|[^*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)([[:space:]]+([|;&]|[0-9]*[<>])|[|;&]|[[:space:]]*$)/\1***\4/g
s/\b((echo|printf)([[:space:]]+-[A-Za-z]+)*[[:space:]]+)[^*|;&\\[:space:]]([^|;&\\]*[^|;&\\[:space:]])?([[:space:]]*\|[[:space:]]*(sudo[[:space:]]([^|;&]*[[:space:]])?(-[A-Za-z]*S|--stdin)|chpasswd|passwd[[:space:]]+--stdin|[^|;&]*--password-stdin))/\1***\5/g
:login
s/\b((curl|lftp)\b[^|;&]*[[:space:]](-u[[:space:]]*|--user(=|[[:space:]]+))["']?)[^*[:space:]"'][^[:space:]"']*/\1***/
t login
s/\b(redis-cli\b[^|;&]*[[:space:]]-a[[:space:]]*)('[^']*'|"[^"]*"|[^*[:space:]-][^[:space:]]*)/\1***/g
s/\b((add_header|proxy_set_header|fastcgi_param|uwsgi_param|SetEnv|(Request)?Header([[:space:]]+always)?[[:space:]]+(set|add|append|merge))[[:space:]]+["']?[A-Za-z0-9_.-]*(pass|pwd|secret|token|key|auth|credential|cookie|signature|session)[A-Za-z0-9_.-]*["']?[[:space:]]+["']?)[^$[:space:]"';][^[:space:]"';]*/\1***/gI
s/@@SEP@@/:/g
SED
)
}
# The masks look like Markdown ("[JWT ***]"): a "(", "[" or ":" right after one would make a link of it. Report only.
md_masks() { sed -E 's/(\[(JWT \*\*\*|PRIVATE KEY REMOVED)\])([[(:])/\1\\\3/g'; }

# --- anonymization: IPs without the last part; domains, hostname, personal accounts, e-mail names to 3 characters ---
# (0.0.0.0 and 127.x are kept — they tell who can connect; IPs only in the body, not in package lists)

mask_name() { local s="$1"; if (( ${#s} > 3 )); then printf '%s***' "${s:0:3}"; else printf '%s***' "${s:0:1}"; fi; }

# Names that say nothing about whose server it is: as a hostname or an account they stay as they are.
GENERIC_NAMES='ubuntu|debian|admin|user|git|docker|www|web|app|test|ftp|localhost|server|vagrant|raspberrypi|default'
GENERIC_NAMES+='|linux|master|main|node|host|guest|demo|cloud|devel|prod|production|staging|backup|mail|smtp|proxy'
GENERIC_NAMES+='|gateway|router|firewall|monitor|monitoring|nginx|apache|mysql|mariadb|postgres|postgresql|redis|mongo'
GENERIC_NAMES+='|gitlab|jenkins|grafana|nextcloud|wordpress'
generic_name() { [[ "${1,,}" =~ ^($GENERIC_NAMES)$ ]]; }

# Where the name before these is a customer's own (acme.duckdns.org, acme.github.io): that name is the one shortened.
shared_suffix() {
  case "$1" in
    github.io|gitlab.io|herokuapp.com|netlify.app|vercel.app|pages.dev|workers.dev|web.app|firebaseapp.com) return 0 ;;
    appspot.com|azurewebsites.net|cloudapp.net|duckdns.org|ddns.net|no-ip.org|no-ip.biz|hopto.org|zapto.org) return 0 ;;
    dynu.net|synology.me|myqnapcloud.com) return 0 ;;
  esac
  return 1
}

# The part of a domain that says whose it is → RD_NAME and RD_SUFFIX (no subshell: runs for every domain in the report).
split_domain() {   # "www.example.com.pl" → example, com.pl; "www.acme.duckdns.org" → acme, duckdns.org
  local d="${1,,}" n p
  d="${d%.}"
  IFS=. read -ra p <<<"$d"
  n=${#p[@]}
  (( n >= 2 )) || return 1
  if (( n >= 3 )) && { (( ${#p[n-2]} <= 3 )) || shared_suffix "${p[n-2]}.${p[n-1]}"; }; then
    RD_NAME="${p[n-3]}"; RD_SUFFIX="${p[n-2]}.${p[n-1]}"
  else RD_NAME="${p[n-2]}"; RD_SUFFIX="${p[n-1]}"; fi
}
registrable_domain() { split_domain "$1" && printf '%s %s\n' "$RD_NAME" "$RD_SUFFIX"; }

# Public services: a link or an e-mail address there says nothing about whose server it is, so these stay. Only for
# domains found in the report's text — those of this server's web sites and certificates are always shortened.
public_name() {
  case "$1" in
    github.com|githubusercontent.com|gitlab.com|bitbucket.org|codeberg.org|sourceforge.net|ubuntu.com) return 0 ;;
    canonical.com|launchpad.net|launchpadcontent.net|snapcraft.io|debian.org|kernel.org|docker.com|docker.io) return 0 ;;
    gcr.io|ghcr.io|quay.io|k8s.io|ecr.aws|microsoft.com|google.com|googleapis.com|cloudflare.com|letsencrypt.org) return 0 ;;
    python.org|pypi.org|pythonhosted.org|npmjs.org|npmjs.com|yarnpkg.com|nodesource.com|nodejs.org|golang.org) return 0 ;;
    go.dev|php.net|sury.org|getcomposer.org|packagist.org|rubygems.org|nginx.org|nginx.com|apache.org|mysql.com) return 0 ;;
    mariadb.org|mariadb.com|postgresql.org|mongodb.org|mongodb.com|redis.io|elastic.co|grafana.com|hashicorp.com) return 0 ;;
    hc-ping.com|healthchecks.io|gmail.com|googlemail.com|outlook.com|hotmail.com|yahoo.com|icloud.com|proton.me) return 0 ;;
    protonmail.com|wp.pl|o2.pl|onet.pl|interia.pl|op.pl|gazeta.pl|example.com|example.org|example.net) return 0 ;;
    *.example|*.invalid|*.localhost) return 0 ;;   # reserved for documentation and tests
  esac
  return 1
}
public_domain() {   # host name → 0 if it is a public service's
  local d="${1,,}"
  d="${d%.}"
  public_name "${d#"${d%.*.*}".}" && return 0   # its last two parts
  split_domain "$d" && public_name "$RD_NAME.$RD_SUFFIX"
}

# Host names in links, e-mail addresses, "user@host:path" and image names ("registry.example.com/app:1"): their domains
# are shortened wherever they appear in the report, not only those of the web sites and certificates.
harvest_domains() {   # FILE → host names, one per line
  { grep -oE '[A-Za-z][A-Za-z0-9+.-]*://([^/@[:space:]]*@)?[A-Za-z0-9.-]+' "$1" | sed -E 's#^[^:]*://([^@]*@)?##'
    grep -oE '@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}' "$1" | cut -c2- \
      | grep -vE '\.(service|socket|timer|target|mount|automount|swap|path|slice|scope|device)$'
    grep -oE "(^|[[:space:]|(=\"'])[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(:[0-9]+)?(/|:[/~])" "$1" \
      | sed -E "s#^[[:space:]|(=\"']##; s#(:[0-9]+)?(/|:[/~])\$##" \
      | grep -vE '\.(conf|cfg|ini|php|py|sh|rb|js|json|ya?ml|xml|html?|txt|log|md|lock|key|pem|crt|sql|gz|tgz|zip|tar|xz|old|bak|git)$'
  } | sed 's/\.*$//' | grep -E '\.[A-Za-z][A-Za-z0-9-]*$'   # ends with a name, not a number (an IP)
}

mask_ips() {
  sed -E \
    -e 's/(^|[^0-9.])0\.0\.0\.0([^0-9.]|$)/\1QQZEROQQ\2/g' \
    -e 's/(^|[^0-9.])127\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})([^0-9.]|$)/\1127QQDOTQQ\2QQDOTQQ\3QQDOTQQ\4\5/g' \
    -e 's/(^|[^0-9A-Za-z.:~+_-])([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,3}-([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,3}([^0-9A-Za-z.~+_-]|$)/\1\2.x-\3.x\4/g' \
    -e 's/([A-Za-z]:)([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,3}([^0-9A-Za-z.~+_-]|\.([^0-9A-Za-z]|$)|$)/\1\2.x\3/g' \
    -e 's/(^|[^0-9A-Za-z.:~+_-])([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,3}([^0-9A-Za-z.~+_-]|\.([^0-9A-Za-z]|$)|$)/\1\2.x\3/g' \
    -e 's/(^|[^0-9A-Za-z.:~+_-])([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,3}([^0-9A-Za-z.~+_-]|\.([^0-9A-Za-z]|$)|$)/\1\2.x\3/g' \
    -e 's/(^|[^0-9a-fA-F:])([23][0-9a-fA-F]{3}):([0-9a-fA-F]{1,4}):[0-9a-fA-F:]*[0-9a-fA-F]/\1\2:\3:x::/g' \
    -e 's/(^|[^0-9a-fA-F:])([fF][eE][89abAB][0-9a-fA-F]):[0-9a-fA-F:]*[0-9a-fA-F]/\1\2::x/g' \
    -e 's/(^|[^0-9a-fA-F:])([fF][cdCD][0-9a-fA-F]{2}):[0-9a-fA-F:]*[0-9a-fA-F]/\1\2:x::/g' \
    -e 's/(::[fF]{4}:)([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,3}([^0-9A-Za-z.~+_-]|$)/\1\2.x\3/g' \
    -e 's/QQZEROQQ/0.0.0.0/g' -e 's/QQDOTQQ/./g'
}
# (IPv6: global 2a01:4f8:x::, link-local fe80::x — the rest is the network card's address —, private fd12:x::)

# A repository's address: every owner and group to 3 characters (its host is shortened with the other domains); the
# repository's own name stays, like the names of project directories. A local path: its last directory.
mask_repo_url() {
  local u="$1" out="" i segs=()
  if [[ "$u" =~ ^([A-Za-z][A-Za-z0-9+.-]*://[^/]+/)(.+)$ || "$u" =~ ^([^/:]+:)([^/].*)$ ]]; then
    IFS=/ read -ra segs <<<"${BASH_REMATCH[2]}"; out="${BASH_REMATCH[1]}"
    for (( i = 0; i < ${#segs[@]} - 1; i++ )); do out+="$(mask_name "${segs[i]}")/"; done
    printf '%s%s' "$out" "${segs[${#segs[@]}-1]:-}"
  elif [[ "$u" =~ ^(.*/)([^/]+)/([^/]+)$ ]]; then
    printf '%s%s/%s' "${BASH_REMATCH[1]}" "$(mask_name "${BASH_REMATCH[2]}")" "${BASH_REMATCH[3]}"
  else printf '%s' "$u"; fi
}

personal_accounts() {   # account names to shorten: UID 1000+ (not the 60000–65535 system range), and crontab owners
  getent passwd | awk -F: '$3 >= 1000 && ($3 < 60000 || $3 > 65535) { print $1 }'
  local f u uid
  [[ -n "$C" && -d "$C/cron" ]] || return 0
  for f in "$C"/cron/*; do   # owners of crontabs: also accounts from LDAP, which getent may not list
    [[ -f "$f" ]] || continue
    u="${f##*/}"; uid="$(getent passwd "$u" | cut -d: -f3)"
    if [[ -z "$uid" ]] || (( uid >= 1000 && (uid < 60000 || uid > 65535) )); then echo "$u"; fi
  done
}

prepare_anonymization() {   # sed script: e-mail names, domains, hostname, personal accounts. $1: the report, for its domains
  local f="$TMPD/anon.sed" d k u fqdn names
  local -A rd=()
  : > "$f"
  esc() { sed 's#[].*^$/[+?(){}|\\]#\\&#g' <<<"$1"; }   # note: "[." inside brackets is a collating symbol
  escr() { sed 's#[\\/&]#\\&#g' <<<"$1"; }             # … and in the replacement
  # e-mail addresses and user@host: the name to 3 characters. Role names (root@) and systemd units (user@1000.service)
  # are marked first, so that they stay; links to buckets (s3://name) the same way.
  cat >> "$f" <<'SED'
s/(^|[^A-Za-z0-9._%+-])(git|root|postmaster|hostmaster|webmaster|abuse|noreply|no-reply|mailer-daemon)@/\1\2QQATQQ/gI
s/@([A-Za-z0-9_.-]*\.(service|socket|timer|target|mount|automount|swap|path|slice|scope|device))([^A-Za-z0-9_.-]|$)/QQATQQ\1\3/g
s/(^|[^A-Za-z0-9._%+-])([A-Za-z0-9_%+-][A-Za-z0-9._%+-]{2})[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}|([0-9]{1,3}\.){3}([0-9]{1,3}|x))/\1\2***@\3/g
s/(^|[^A-Za-z0-9._%+-])([A-Za-z0-9_%+-])[A-Za-z0-9._%+-]{0,2}@([A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}|([0-9]{1,3}\.){3}([0-9]{1,3}|x))/\1\2***@\3/g
s/QQATQQ/@/g
s#\b(s3|s3a|gs|b2|r2|swift)://([A-Za-z0-9._-]{3})[A-Za-z0-9._-]+#\1://\2***#gI
SED
  fqdn="$(hostname -f 2>/dev/null)"; [[ "$fqdn" == *.* ]] && echo "$fqdn" >> "$DOMAINS"
  { sed 's/^/own /' "$DOMAINS"; if [[ -r "${1:-}" ]]; then harvest_domains "$1" | sed 's/^/seen /'; fi; } | sort -u \
    | while read -r k d; do   # "own" first: those are shortened even if they look public
        d="${d#\*.}"
        [[ "$d" == *.* && "$d" =~ ^[A-Za-z0-9.-]+$ ]] || continue
        [[ "$k" == seen ]] && public_domain "$d" && continue
        split_domain "$d" && [[ -z "${rd[$RD_NAME.$RD_SUFFIX]:-}" ]] || continue
        rd[$RD_NAME.$RD_SUFFIX]=1
        if (( ${#RD_NAME} > 3 )); then u="${RD_NAME:0:3}***"; else u="${RD_NAME:0:1}***"; fi   # as mask_name
        printf 's/(^|[^A-Za-z0-9-])%s\\.%s([^A-Za-z0-9-]|$)/\\1%s.%s\\2/gI\n' "${RD_NAME//./\\.}" "${RD_SUFFIX//./\\.}" "$u" "$RD_SUFFIX"
      done >> "$f"
  names="$(
    if [[ "$HOST" =~ ^[A-Za-z0-9-]{4,}$ ]] && ! generic_name "$HOST"; then   # also in "web01-db", "WEB01"
      printf 's/(^|[^A-Za-z0-9])%s([^A-Za-z0-9]|$)/\\1%s\\2/gI\n' "$(esc "$HOST")" "$(mask_name "$HOST")"
    fi
    personal_accounts | sort -u | while read -r u; do
      [[ -n "$u" ]] && ! generic_name "$u" || continue
      if (( ${#u} >= 5 )); then   # a long name also inside "backup-jkowalski.tar.gz"
        printf 's/(^|[^A-Za-z0-9])%s([^A-Za-z0-9]|$)/\\1%s\\2/g\n' "$(esc "$u")" "$(escr "$(mask_name "$u")")"
      else
        printf 's/(^|[^A-Za-z0-9_-])%s([^A-Za-z0-9_]|$)/\\1%s\\2/g\n' "$(esc "$u")" "$(escr "$(mask_name "$u")")"
      fi
    done
  )"
  printf '%s\n' "$names" >> "$f"
  # whoever's home directory it is (also accounts this computer does not list), except generic names
  printf 's#(^|[^A-Za-z0-9._~-])/home/(%s)([^A-Za-z0-9._@$-]|$)#\\1/QQHOMEQQ/\\2\\3#gI\n' "$GENERIC_NAMES" >> "$f"
  cat >> "$f" <<'SED'
s#(^|[^A-Za-z0-9._~-])(/home/)([A-Za-z0-9._@$-]{3})[A-Za-z0-9._@$-]+#\1\2\3***#g
s#(^|[^A-Za-z0-9._~-])(/home/)([A-Za-z0-9._@$-])[A-Za-z0-9._@$-]{0,2}([^A-Za-z0-9._@$*-]|$)#\1\2\3***\4#g
s#(^|[^A-Za-z0-9._~-])(/home/)([A-Za-z0-9._@$-])[A-Za-z0-9._@$-]{0,2}([^A-Za-z0-9._@$*-]|$)#\1\2\3***\4#g
s#/QQHOMEQQ/#/home/#g
SED
  printf '%s\n' "$names" >> "$f"   # second pass: in "app:app" the first match consumes the shared character
  unset -f esc escr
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
