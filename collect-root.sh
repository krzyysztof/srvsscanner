#!/usr/bin/env bash
#
# collect-root.sh — the ONLY part of srvsscanner that runs as root. Kept short on purpose, so it can be audited.
#
# Runs a fixed list of read-only commands, keeps only what the report needs and saves it to a fresh
# directory owned by the calling user. No parsing, no report, no network, no other files are sourced.
# Filtered HERE, before anything leaves root: no fail2ban IP lists, no password hashes, no Redis password,
# no full nginx, sshd or PostgreSQL configuration, no private keys (only their permissions), certificates without any key.
#
# Normally started by srvsscanner.py (sudo asks for the password once). Manual use:
#   sudo ./collect-root.sh             prints the directory with collected data
#   ./srvsscanner.py --from DIRECTORY

set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8 LANG=C.UTF-8
umask 077

die() { echo "collect-root.sh: $*" >&2; exit 1; }
has() { command -v "$1" >/dev/null 2>&1; }
[[ $EUID -eq 0 ]] || die "must run as root (sudo)"

# Refuse code that anyone else could have modified: owner must be root or the calling user,
# no write access for others, group write only for the owner's private group.
self="$(readlink -f "${BASH_SOURCE[0]}")"
for p in "$self" "$(dirname "$self")"; do
  read -r uid owner group mode < <(stat -c '%u %U %G %a' "$p")
  [[ "$uid" == 0 || "$uid" == "${SUDO_UID:-0}" ]] || die "$p: unexpected owner $owner"
  (( 8#$mode & 8#002 )) && die "$p is writable by everyone"
  (( 8#$mode & 8#020 )) && [[ "$group" != "$owner" ]] && die "$p is writable by group $group"
done

OUT="$(mktemp -d /tmp/srvsscanner-collect.XXXXXX)" || die "mktemp failed"
c() { local f="$1"; shift; timeout -k 3 120 "$@" < /dev/null > "$OUT/$f" 2>/dev/null; }   # command → file

# --- network (with process names of all accounts) ---
c ss.txt ss -H -tulpn
has ufw && c ufw.txt ufw status verbose
has nft && timeout 30 nft list ruleset 2>/dev/null | grep -c . > "$OUT/nft_lines.txt"
has iptables && timeout 30 iptables -S 2>/dev/null | grep -c . > "$OUT/ipt_rules.txt"
# rules that drop/reject incoming traffic (input hook); ban lists (saddr) and Docker's forward/nat chains do not count
INPUT_NFT='/^[[:space:]]*chain /{i=0} /hook input/{i=1; if (/policy drop/) n++; next} /^[[:space:]]*}/{i=0} i && /(^|[[:space:]])(drop|reject)([[:space:]]|;|$)/ && !/saddr/{n++} END{print n+0}'
INPUT_IPT='/^-P INPUT DROP/ || (/ -j (DROP|REJECT)/ && !/ -s /){n++} END{print n+0}'
{ has nft && timeout 30 nft list ruleset 2>/dev/null | awk "$INPUT_NFT"
  has iptables && { ! has nft || [[ "$(iptables -V 2>/dev/null)" == *legacy* ]]; } && timeout 30 iptables -S INPUT 2>/dev/null | awk "$INPUT_IPT"
} | awk '{ s += $1 } END { print s + 0 }' > "$OUT/input_filter.txt"

# --- SSH: effective config; authorized_keys as type and bits only; failed logins as a number ---
sshd_bin="$(command -v sshd || echo /usr/sbin/sshd)"
[[ -x "$sshd_bin" ]] && c sshd.txt "$sshd_bin" -T
# sshd -T leaves out Match blocks: their login settings as "condition<TAB>setting value", nothing else (ForceCommand
# may hold a token). A block ends at the next Match or at the end of its file (sshd restores the state after an
# Include). Match all is in sshd -T, and what it sets first stays for everyone, also in the blocks after it.
ssh_match() {   # $1 = file, $2 = condition it starts in ("*" = Match all), $3 = files above it (an Include loop stops)
  local b="${2#\*}" cond="$2" kw val p f; local -a pats
  while read -r kw val; do
    case "${kw,,}" in
      match) if [[ "${val,,}" != all ]]; then cond="${b:+$b }$val"; else cond="${b:-*}"; fi ;;
      include) read -ra pats <<<"${val//\"/}"
        for p in "${pats[@]}"; do
          [[ "$p" == /* ]] || p="$ssh_dir/$p"
          while IFS= read -r f; do   # normal files only: a pipe or a kernel file would never end
            f="$(readlink -f -- "$f")" || continue
            if [[ -f "$f" && "$f" != /proc/* && "$f" != /sys/* && "$3" != *"|$f|"* ]]; then ssh_match "$f" "$cond" "$3|$f|"; fi
          done < <(compgen -G "$p")
        done ;;
      passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication|permitrootlogin|permitemptypasswords|authenticationmethods)
        kw="${kw,,}"; kw="${kw/#challengeresponse/kbdinteractive}"
        if [[ "$cond" == "*" ]]; then ssh_all+="$kw "
        elif [[ -n "$cond" && "$ssh_all" != *" $kw "* ]]; then printf '%s\t%s %s\n' "$cond" "$kw" "${val,,}"; fi ;;
    esac
  done < <(sed -E 's/\r$//; s/^[[:space:]]+//; s/^([^[:space:]=]+)[[:space:]]*=[[:space:]]*/\1 /; s/(^|[[:space:]])#.*//; s/[[:space:]]+/ /g' "$1" 2>/dev/null)
}
if [[ -x "$sshd_bin" ]]; then
  ssh_dir=/etc/ssh ssh_all=" "; ssh_match /etc/ssh/sshd_config "" "|/etc/ssh/sshd_config|" > "$OUT/sshd_match.txt"
fi
# Network shares that do not answer (NFS, SMB…): whatever touches one waits forever. Each share is asked once, with
# a time limit — the shares df -l leaves out, as ask_shares in lib/context.py — and the checks below skip them.
dead_shares=()
while read -r fs mnt typ _; do
  [[ "$fs" == *:* || ( "$fs" == //* && "$typ" =~ ^(smbfs|smb3|cifs)$ ) || "$typ" =~ ^(afs|auristorfs)$ ]] || continue
  mnt="$(printf '%b' "$mnt")"   # /proc/mounts writes a space as \040
  timeout -k 3 10 stat -f -- "$mnt" < /dev/null > /dev/null 2>&1; rc=$?
  (( rc == 124 || rc == 137 )) && dead_shares+=("$mnt")
done < /proc/self/mounts
on_dead() {   # PATH [in] → it lies on a share that did not answer; with "in": or one lies inside it. Names only.
  local d p="${1%/}"
  for d in "${dead_shares[@]}"; do [[ "$p" == "$d" || "$p" == "$d"/* || ( -n "${2:-}" && "$d" == "$p"/* ) ]] && return 0; done
  return 1
}

# The account owns these files and may make them links to anything: never kernel files (/proc/kmsg never ends).
key_types() {   # "account home" lines → account|type|bits
  local name home f r
  while read -r name home; do
    on_dead "$home" && continue
    for f in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
      r="$(readlink -f -- "$f")" && [[ -f "$r" && "$r" != /proc/* && "$r" != /sys/* ]] || continue
      timeout -k 3 10 ssh-keygen -lf "$r" < /dev/null 2>/dev/null | while read -r bits _ rest; do t="${rest##*(}"; echo "$name|${t%)}|$bits"; done
    done
  done
}
getent passwd | awk -F: '{ print $1, $6 }' | key_types > "$OUT/keys.txt"
has journalctl && timeout 60 journalctl --since=-24h -q --no-pager -u ssh -u sshd 2>/dev/null \
  | grep -cE 'Failed (password|publickey)|Invalid user' > "$OUT/ssh_fails.txt"

# --- accounts: sudo without a password; accounts without a password (status only, hashes are never read) ---
# The files sudo reads: the main one and those its @include / @includedir lines name (also #include / #includedir),
# without names that contain "." or end in "~" (sudo skips them: backups of editors and packages).
sudo_files() {   # $1 = main sudoers file
  local k p f
  [[ -f "$1" ]] || return 0
  echo "$1"
  sed -nE 's/^[[:space:]]*[@#](include|includedir)[[:space:]]+([^[:space:]]+)[[:space:]]*$/\1 \2/p' "$1" | while read -r k p; do
    [[ "$p" == /* ]] || p="${1%/*}/$p"
    if [[ "$k" == include ]]; then [[ -f "$p" ]] && echo "$p"; continue; fi
    for f in "$p"/*; do
      if [[ -f "$f" && "${f##*/}" != *.* && "${f##*/}" != *~ ]]; then echo "$f"; fi
    done
  done
}
# "#" starts a comment unless digits follow (#1000 is a user ID, also in "(#0)"); a line ending in "\" goes on in the
# next one. Kept: rules with the NOPASSWD tag and Defaults that turn authenticate off (sudo-rs ignores that flag).
SUDO_NOPW='{ sub(/\r$/, "") } FNR == 1 { r = "" } /\\$/ { r = r substr($0, 1, length($0) - 1); next } { $0 = r $0; r = ""; L = length($0); for (i = 1; i <= L; i++) if (substr($0, i, 1) == "#" && substr($0, i + 1, 1) !~ /[0-9]/) { $0 = substr($0, 1, i - 1); break } $1 = $1 } /(^|[^A-Za-z0-9_])NOPASSWD *:/ || ($1 ~ /^Defaults([:@!>]|$)/ && /! *authenticate([^A-Za-z0-9_]|$)/) { if (!seen[$0]++) print }'
mapfile -t sf < <(sudo_files /etc/sudoers; sudo_files /etc/sudoers-rs)   # sudo-rs reads sudoers-rs if it exists
{ (( ${#sf[@]} )) && timeout 30 awk "$SUDO_NOPW" "${sf[@]}" < /dev/null 2>/dev/null; } > "$OUT/nopasswd.txt"
timeout 30 passwd -S -a 2>/dev/null | awk '$2 == "NP" { print $1 }' > "$OUT/no_password.txt"

# --- fail2ban: counters only, never the banned IP list ---
if has fail2ban-client; then
  for j in $(timeout 15 fail2ban-client status 2>/dev/null | sed -nE 's/.*Jail list:[[:space:]]*//p' | tr -d ' ' | tr ',' ' '); do
    s="$(timeout 15 fail2ban-client status "$j" 2>/dev/null)"
    printf '%s|%s|%s|%s\n' "$j" "$(sed -nE 's/.*Currently banned:[[:space:]]*//p' <<<"$s")" \
      "$(sed -nE 's/.*Total banned:[[:space:]]*//p' <<<"$s")" "$(sed -nE 's/.*Total failed:[[:space:]]*//p' <<<"$s")"
  done > "$OUT/fail2ban.txt"
fi

# --- nginx: whitelisted directives only (the full dump may contain tokens) ---
# The dump is read the way nginx reads it: a word ends at a space, ";" or "{" (not "{" right after "$"), quotes group,
# "\" escapes, "#" at the start of a word starts a comment; a directive ends at ";", also on a later line, and a line
# can hold several. Out: the "# configuration file" headers and each whitelisted directive on a line of its own.
NGX_DIRS='
BEGIN { n = split("server_name listen root ssl_protocols server_tokens ssl_certificate add_header client_max_body_size return", k, " ")
        for (i = 1; i <= n; i++) keep[k[i]] = 1 }
function unesc(s,   o, i, c) {   # \" \047 \\ lose the "\", \t \r \n become a space, any other "\" stays
  if (!index(s, "\\")) return s
  for (i = 1; i <= length(s); i++) {
    c = substr(s, i, 1)
    if (c == "\\") { c = substr(s, ++i, 1); if (c == "t" || c == "r" || c == "n") c = " "; else if (c != "\"" && c != "\047" && c != "\\") c = "\\" c }
    o = o c
  }
  return o
}
function push() { arg[++nw] = unesc(wd); inw = 0 }
function stmt(   o, i) {
  if (nw && keep[arg[1]]) { o = arg[1]; for (i = 2; i <= nw; i++) o = o " " arg[i]; gsub(/[[:cntrl:]]/, " ", o); print o ";" }
  nw = 0
}
!nw && !inw && /^# configuration file \/.*:$/ { print; next }
{
  s = $0 "\n"; L = length(s)
  for (i = 1; i <= L; i++) {
    c = substr(s, i, 1)
    if (esc) { esc = 0; wd = wd c; continue }
    if (nsp) { nsp = 0; if (c == ";") { stmt(); continue } if (c == "{") { nw = 0; continue } }
    if (!inw) {
      if (c == " " || c == "\t" || c == "\r" || c == "\n") continue
      if (c == ";") { stmt(); continue }
      if (c == "{" || c == "}") { nw = 0; continue }
      if (c == "#") break
      inw = 1; q = 0; wd = c; esc = (c == "\\"); var = (c == "$")
      if (c == "\"") q = 1; else if (c == "\047") q = 2
      if (q) wd = ""
      continue
    }
    if (c == "{" && var) { wd = wd c; continue }
    var = 0
    if (c == "\\") { esc = 1; wd = wd c; continue }
    if (c == "$") { var = 1; wd = wd c; continue }
    if (q) { if ((q == 1 && c == "\"") || (q == 2 && c == "\047")) { push(); nsp = 1 } else wd = wd c; continue }
    if (c == " " || c == "\t" || c == "\r" || c == "\n" || c == ";" || c == "{") {
      push(); if (c == ";") stmt(); else if (c == "{") nw = 0
      continue
    }
    wd = wd c
  }
}'
has nginx && timeout 30 nginx -T 2>/dev/null | awk "$NGX_DIRS" > "$OUT/nginx.txt"

# --- certificates: only the certificate itself is copied (openssl x509 drops any key in the file) ---
mkdir -p "$OUT/certs"; i=0
{ sed -nE 's/^[[:space:]]*ssl_certificate[[:space:]]+([^;]+);.*/\1/p' "$OUT/nginx.txt" 2>/dev/null
  grep -rhsiE '^[[:space:]]*SSLCertificateFile[[:space:]]' /etc/apache2 /etc/httpd | awk '{ print $2 }' | tr -d '"'
  on_dead /etc/letsencrypt/live in || ls -1 /etc/letsencrypt/live/*/cert.pem 2>/dev/null
} | sort -u | while read -r f; do
  on_dead "$f" && continue
  i=$((i + 1)); timeout -k 3 10 openssl x509 -in "$f" -out "$OUT/certs/$i.pem" < /dev/null 2>/dev/null && echo "$i|$f"
done > "$OUT/certs/index.txt"

# --- databases: pg_hba = number of "trust" rules for network connections; Redis = bind / protected-mode / password? ---
# pg_hba: a line ending in \ goes on in the next one; "#" outside double quotes starts a comment, also right after
# a value; the method is the last field without "=" (options follow it). lib/11-databases.py reads it the same way.
HBA_TRUST='{ sub(/\r$/, "") } /\\$/ { r = r substr($0, 1, length($0) - 1); next } { $0 = r $0; r = ""; q = 0; L = length($0); for (i = 1; i <= L; i++) { c = substr($0, i, 1); if (c == "\"") q = !q; else if (c == "#" && !q) { $0 = substr($0, 1, i - 1); break } } m = ""; for (i = NF; i > 4; i--) if ($i !~ /=/) { m = $i; break } if ($1 ~ /^host/ && m == "trust") n++ } END { print n + 0 }'
for f in /etc/postgresql/*/*/pg_hba.conf; do
  [[ -f "$f" ]] && echo "$f|$(awk "$HBA_TRUST" "$f" 2>/dev/null)"
done > "$OUT/pg_hba.txt"
# PostgreSQL reads postgresql.conf, with what it includes where the include stands, then postgresql.auto.conf
# (ALTER SYSTEM) from the data directory, which only root can read; the last value wins. lib/11-databases.py reads
# the files it can read the same way; tests/test_collector.py compares the two.
# PG_CONF: one file → "name<TAB>value" per setting: names in any case, "=" optional, "#" outside quotes starts a
# comment, '' or \' is a quote inside quotes.
PG_CONF='{ sub(/\r$/, ""); s = $0; sub(/^[ \t]+/, "", s); if (!match(s, /^[A-Za-z_][A-Za-z0-9_.]*/)) next; n = tolower(substr(s, 1, RLENGTH)); s = substr(s, RLENGTH + 1); sub(/^[ \t]*=?[ \t]*/, "", s); v = ""; if (substr(s, 1, 1) == "\047") { L = length(s); for (i = 2; i <= L; i++) { c = substr(s, i, 1); if (c == "\\" && i < L) c = substr(s, ++i, 1); else if (c == "\047") { if (substr(s, i + 1, 1) != "\047") break; i++ } v = v c } if (i > L) next } else { match(s, /^[^ \t#]*/); v = substr(s, 1, RLENGTH) } gsub(/\t/, " ", v); print n "\t" v }'
# pg_read ROOT FILE [DEPTH] — "name<TAB>file<TAB>value" per setting, in the order the server reads them: include,
# include_if_exists and include_dir where they stand (relative to the file's directory; from a directory the regular
# files that end in .conf, not hidden, in byte order — the scan runs in C.UTF-8). "?<TAB>file" = a file that cannot
# be read (no access). FILE is the real path, ROOT goes before every path read (tests). Never a named pipe or a
# device, at most 1 MiB of a file, 300 files and 10 levels: a guard against include loops.
pg_read() {
  local r="$1" f="$2" d="${3:-0}" n v p g
  PG_N=$(( ${PG_N:-0} + 1 )); (( PG_N <= 300 && d <= 10 )) || return 0
  if [[ ! -f "$r$f" ]]; then [[ -d "$r${f%/*}" && ! -x "$r${f%/*}" ]] && printf '?\t%s\n' "$f"; return 0; fi
  [[ -r "$r$f" ]] || { printf '?\t%s\n' "$f"; return 0; }
  while IFS=$'\t' read -r n v; do
    p="${v%/}"; [[ "$p" == /* ]] || p="${f%/*}/$p"
    case "$n" in
      include|include_if_exists) pg_read "$r" "$p" $((d + 1)) ;;
      include_dir)
        if [[ -d "$r$p" && ! ( -r "$r$p" && -x "$r$p" ) ]]; then printf '?\t%s\n' "$p"; continue; fi
        for g in "$r$p"/*.conf; do [[ -f "$g" ]] && pg_read "$r" "${g#"$r"}" $((d + 1)); done ;;
      *) printf '%s\t%s\t%s\n' "$n" "$f" "$v" ;;
    esac
  done < <(head -c 1048576 -- "$r$f" | awk "$PG_CONF")
}
# pg_conf ROOT CONF — the settings the report shows, as the server ends up with them: "key<TAB>file<TAB>value" (file:
# where the value comes from; both empty = not set), plus pg_read's "?" lines. No other value leaves: the files may
# hold passwords (primary_conninfo, which pg_basebackup -R writes to postgresql.auto.conf).
pg_conf() {
  local all dd v="${2#/etc/postgresql/}"
  PG_N=0; all="$(pg_read "$1" "$2")"
  dd="$(awk -F'\t' '$1 == "data_directory" { d = $3 } END { print d }' <<<"$all")"
  [[ -n "$dd" ]] || dd="/var/lib/postgresql/${v%/postgresql.conf}"   # Debian's default
  [[ "$dd" == /* ]] || dd="${2%/*}/$dd"
  { printf '%s\n' "$all"; PG_N=0; pg_read "$1" "${dd%/}/postgresql.auto.conf"; } | awk -F'\t' '
    BEGIN { n = split("listen_addresses port ssl password_encryption log_connections", K, " ") }
    $1 == "?" { print; next } { V[$1] = $3; F[$1] = $2 }
    END { for (i = 1; i <= n; i++) print K[i] "\t" F[K[i]] "\t" V[K[i]] }'
}
for f in /etc/postgresql/*/*/postgresql.conf; do   # file, key, the file the value comes from, value
  [[ -f "$f" ]] && pg_conf "" "$f" | while IFS= read -r l; do printf '%s\t%s\n' "$f" "$l"; done
done > "$OUT/pg_conf.txt"
# MySQL 8: SET PERSIST writes to mysqld-auto.cnf (JSON) in the data directory, which only root and mysql can read; the
# server reads it after every option file. Only the values of these keys leave root, as "file<TAB>key<TAB>value": not
# the other settings, not who set them (Metadata). Data directories: the default one and each "datadir =" in the option
# files (never debian.cnf); lib/11-databases.py takes the one the server uses.
MY_AUTO='{ s = s " " $0 } END { while (match(s, /"(bind_address|skip_networking|local_infile|require_secure_transport|port|mysqlx_bind_address)"[[:space:]]*:[[:space:]]*\{[[:space:]]*"Value"[[:space:]]*:[[:space:]]*"[^"\\]*"/)) { m = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH); k = m; sub(/^"/, "", k); sub(/".*/, "", k); v = m; sub(/"$/, "", v); sub(/.*"/, "", v); print f "\t" k "\t" v } }'
my_datadirs() {   # option files → the data directories to look in: the default one, then each "datadir =" value
  local c
  echo /var/lib/mysql
  for c in "$@"; do
    [[ "${c##*/}" == debian.cnf ]] && continue
    grep -sE '^[[:space:]]*datadir[[:space:]]*=' "$c" | sed -E 's/^[^=]*=[[:space:]]*//; s/[[:space:]]+#.*$//; s/[[:space:]]+$//' | tr -d "\"'"
  done
}
my_datadirs /etc/my.cnf /etc/mysql/my.cnf /etc/mysql/*.cnf /etc/mysql/*/*.cnf | awk '!s[$0]++' | while IFS= read -r d; do
  f="${d%/}/mysqld-auto.cnf"
  [[ "$d" == /* ]] && ! on_dead "$f" && [[ -f "$f" && ! -L "$f" ]] && head -c 1048576 -- "$f" | awk -v f="$f" "$MY_AUTO"
done > "$OUT/mysqld_auto.txt"
# Redis: 0 = its default user works without a password, 1 = it does not, ? = unknown. The last "user default" line
# decides (each one starts from reset: off, no password), else requirepass ("" = none); with aclfile only that file
# counts (no default line there: Redis makes it "on nopass"). Only the digit leaves root. lib/11-databases.py reads it the same way.
REDIS_AUTH='function opn(s,   n, a, i, t, on, np) { n = split(s, a, " "); for (i = 3; i <= n; i++) { t = tolower(a[i]); gsub(/^["\047]|["\047]$/, "", t); if (t == "on") on = 1; else if (t == "off") on = 0; else if (t == "reset") { on = 0; np = 0 } else if (t == "nopass") np = 1; else if (t == "resetpass" || t ~ /^[>#]/) np = 0 } return on && np } { sub(/\r$/, ""); k = tolower($1) } k == "requirepass" { rp = ($2 == "\"\"" || $2 == "\047\047") ? "" : $2 } k == "user" && $2 == "default" { ud = $0 } k == "aclfile" { af = $2; gsub(/["\047]/, "", af) } END { if (af != "") { o = 1; while ((r = (getline l < (root af))) > 0) { split(l, w, " "); if (tolower(w[1]) == "user" && w[2] == "default") o = opn(l) } if (r < 0) { print "?"; exit } } else if (ud != "") o = opn(ud); else o = (rp == ""); print (o ? 0 : 1) }'
for f in /etc/redis/redis.conf /etc/redis.conf; do
  [[ -f "$f" ]] || continue
  b="$(grep -sE '^[[:space:]]*bind[[:space:]]' "$f" | tail -n1 | sed -E 's/^[[:space:]]*bind[[:space:]]+//')"
  p="$(sed -nE 's/^[[:space:]]*protected-mode[[:space:]]+([a-z]+).*/\1/p' "$f" | tail -n1)"
  echo "$f|$b|$p|$(timeout 30 awk "$REDIS_AUTH" "$f" < /dev/null 2>/dev/null)"
done > "$OUT/redis.txt"

# --- private keys in root-only places: path, owner, mode (contents never read) ---
# file names may contain a newline or "|" (one line per file, "|" between fields): both shown as "?"
places=(); homes=()
for d in /etc/nginx/ssl /etc/ssl/private /etc/letsencrypt/archive; do on_dead "$d" in || places+=("$d"); done
on_dead /root || homes+=(/root/.ssh)
on_dead /home || for h in /home/*; do on_dead "$h" || homes+=("$h/.ssh"); done   # /home/*: names only
{ ((${#places[@]})) && find "${places[@]}" -xdev -maxdepth 4 -type f \( -name '*.key' -o -name '*.p12' \
    -o -name '*.pfx' -o -name '*privkey*.pem' -o -name '*private*.pem' \) -print0 2>/dev/null
  for d in "${homes[@]}"; do
    [[ -d "$d" ]] && find "$d" -maxdepth 1 -type f ! -name '*.pub' ! -name 'known_hosts*' ! -name 'authorized_keys*' \
      ! -name config ! -name environment ! -name rc -print0 2>/dev/null
  done
} | sort -zu | while IFS= read -r -d '' f; do echo "${f//[$'\n|']/?}|$(stat -c '%U:%G|%a' -- "$f")"; done > "$OUT/keys_perm.txt"

# --- crontabs of all accounts: non-comment lines (srvsscanner.py masks secrets before they reach the report) ---
mkdir -p "$OUT/cron"
for f in /var/spool/cron/crontabs/* /var/spool/cron/*; do
  [[ -f "$f" ]] && grep -vE '^[[:space:]]*(#|$)' "$f" > "$OUT/cron/$(basename "$f")"
done

# --- hardening ---
has aa-status && timeout 15 aa-status 2>/dev/null | sed -nE 's/^([0-9]+) profiles are in enforce mode\./\1/p' > "$OUT/aa_enforce.txt"
timeout 180 find / -xdev \( -path /proc -o -path /var/lib/docker -o -path /var/lib/containerd -o -path /snap -o -path /var/lib/snapd \
  -o -path /var/snap -o -path /var/lib/lxd \) -prune -o -type f \( -perm -4000 -o -perm -2000 \) -print0 2>/dev/null \
  | tr '\n\0' '?\n' > "$OUT/suid.txt"   # a newline in a name would add a line
grep -lE '\.so[.0-9]* \(deleted\)$' /proc/[0-9]*/maps 2>/dev/null | sed -E 's#/proc/([0-9]+)/maps#\1#' \
  | while read -r p; do cat "/proc/$p/comm" 2>/dev/null; done | sort -u > "$OUT/stale_libs.txt"
has dpkg && timeout 300 dpkg --verify 2>/dev/null | awk 'NF == 2 && $1 !~ /^missing/ { print $2 }' | sort > "$OUT/dpkg_verify.txt"

echo ok > "$OUT/complete"
[[ -n "${SUDO_UID:-}" ]] && chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$OUT"
echo "$OUT"
