# lib/11-databases.sh — section 11: databases on the host.
# Part of srvsscanner.sh (sourced by it, runs as the calling user). No user-facing texts here: see lang/.

# --- 11. Databases ----------------------------------------------------------------------------------

conf_val() {   # conf_val FILE KEY — last value of "key = value" / "key value", without comment
  sed -nE "s/^[[:space:]]*$2[[:space:]]*(=|[[:space:]])[[:space:]]*([^#]*).*/\2/Ip" "$1" 2>/dev/null | tail -n1 | sed -E "s/[[:space:]]+$//; s/^['\"]|['\"]$//g"
}

# any_addr LIST — the list of addresses (commas and/or spaces, quotes allowed) has one for all interfaces:
# 0.0.0.0 (IPv4), :: (IPv6) or *. Local ones (127.0.0.1, ::1, localhost) do not count.
any_addr() {
  local a s="${1//\"/}" list
  s="${s//\'/}"
  IFS=$', \t' read -ra list <<<"$s"   # read, not $s unquoted: a "*" must never turn into file names
  for a in "${list[@]}"; do [[ "$a" == 0.0.0.0 || "$a" == :: || "$a" == "*" ]] && return 0; done
  return 1
}
pg_on() { [[ "${1,,}" =~ ^(on|1|t|tr|tru|true|y|ye|yes)$ ]]; }   # PostgreSQL boolean: on/true/yes/1 or a prefix

# PostgreSQL reads postgresql.conf, with what it includes where the include stands, then postgresql.auto.conf
# (ALTER SYSTEM) from the data directory, which only root can read; the last value wins. The same code is in
# collect-root.sh; tests/test_databases.sh keeps the two equal.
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

# pg_hba.conf → number of "trust" rules for network connections (login without a password). The same program is
# in collect-root.sh, which sources nothing; tests/test_databases.sh keeps the two equal.
HBA_TRUST='{ sub(/\r$/, "") } /\\$/ { r = r substr($0, 1, length($0) - 1); next } { $0 = r $0; r = ""; q = 0; L = length($0); for (i = 1; i <= L; i++) { c = substr($0, i, 1); if (c == "\"") q = !q; else if (c == "#" && !q) { $0 = substr($0, 1, i - 1); break } } m = ""; for (i = NF; i > 4; i--) if ($i !~ /=/) { m = $i; break } if ($1 ~ /^host/ && m == "trust") n++ } END { print n + 0 }'

# Redis: can its default user be used without a password? 0 = yes (whoever can connect is in), 1 = no (a password, or
# the user is off), ? = the ACL file cannot be read. The last "user default" line decides (each one starts from reset:
# off, no password), else requirepass ("" = none); with aclfile only that file counts, and without a default line
# there Redis makes it "on nopass". The same program is in collect-root.sh; tests/test_databases.sh keeps them equal.
REDIS_AUTH='function opn(s,   n, a, i, t, on, np) { n = split(s, a, " "); for (i = 3; i <= n; i++) { t = tolower(a[i]); gsub(/^["\047]|["\047]$/, "", t); if (t == "on") on = 1; else if (t == "off") on = 0; else if (t == "reset") { on = 0; np = 0 } else if (t == "nopass") np = 1; else if (t == "resetpass" || t ~ /^[>#]/) np = 0 } return on && np } { sub(/\r$/, ""); k = tolower($1) } k == "requirepass" { rp = ($2 == "\"\"" || $2 == "\047\047") ? "" : $2 } k == "user" && $2 == "default" { ud = $0 } k == "aclfile" { af = $2; gsub(/["\047]/, "", af) } END { if (af != "") { o = 1; while ((r = (getline l < (root af))) > 0) { split(l, w, " "); if (tolower(w[1]) == "user" && w[2] == "default") o = opn(l) } if (r < 0) { print "?"; exit } } else if (ud != "") o = opn(ud); else o = (rp == ""); print (o ? 0 : 1) }'
redis_major() { t 5 redis-server --version 2>/dev/null | sed -nE 's/.* v=([0-9]+)\..*/\1/p' | head -n1; }

# MySQL/MariaDB option files as the server reads them (checked against the source of both): /etc/my.cnf, then
# /etc/mysql/my.cnf; the last value wins. my_cat puts the file(s) named by a !include / !includedir line in its place
# (from a directory: the names that end in .cnf, in byte order — the scan runs in C.UTF-8), up to 10 levels deep, and
# skips world-writable files, as the server does. debian.cnf (the maintenance password) is never read. Each file comes
# between a "\fB<path>" and a "\fE" line, as its [group] ends with it; "\fU<path>" = a file this account cannot read.
my_cat() {
  local f="$1" d="${2:-0}" l p g re='^[[:space:]]*![[:space:]]*include(dir)?[[:space:]]+(.*[^[:space:]])'
  MY_N=$(( ${MY_N:-0} + 1 )); (( MY_N <= 300 )) || return 0   # a guard against include loops
  [[ -f "$f" && "${f##*/}" != debian.cnf ]] || return 0
  [[ "$(stat -L -c %a -- "$f" 2>/dev/null)" != *[2367] ]] || return 0
  p="${f#"$SYSROOT"}"; while [[ "$p" == *//* ]]; do p="${p//\/\//\/}"; done   # "conf.d/" + "/x.cnf": one slash shown
  [[ -r "$f" ]] || { printf '\fU%s\n' "$p"; return 0; }
  printf '\fB%s\n' "$p"
  while IFS= read -r l || [[ -n "$l" ]]; do
    if (( d < 10 )) && [[ "$l" =~ $re ]]; then
      p="${BASH_REMATCH[2]}"; [[ "$p" == /* ]] || p="/$p"   # the server starts in /
      if [[ -n "${BASH_REMATCH[1]}" ]]; then
        for g in "$SYSROOT$p"/*.cnf; do my_cat "$g" $((d + 1)); done
      else my_cat "$SYSROOT$p" $((d + 1)); fi
    else printf '%s\n' "$l"; fi
  done < "$f"
  printf '\fE\n'
}
# The server's product and version, "mysql 8.0" / "mariadb 10.11" (empty when unknown): they decide which [groups] count.
my_ver() {
  { t 5 mariadbd --version || t 5 mysqld --version; } 2>/dev/null \
    | sed -nE 's/.* Ver ([0-9]+\.[0-9]+)\.[0-9]+-MariaDB.*/mariadb \1/p; s/.* Ver ([0-9]+\.[0-9]+)\..*/mysql \1/p' | head -n1
}
# my_cat's output → "F/U<TAB>path" per file read / not readable, then "key<TAB>value" for the keys shown. Only the
# server's [groups] count: [mysqld], [server], [mysqld-X.Y]; on MariaDB also [mariadb(d)], [mariadb(d)-X.Y],
# [client-server] and [galera] (X.Y = its own version). Like the server: "#" outside quotes starts a comment, "-" = "_",
# a boolean with no value is ON (FORCE and FORCE_PLUS_PERMANENT, as plugins such as mysqlx take, are ON too), the
# skip-/disable-/enable-/loose-/maximum- prefixes, an option before any [group] makes it stop reading that file.
# Other keys (and the passwords of [client]) never leave this program.
MY_KEYS="bind-address skip-networking local-infile skip-grant-tables require-secure-transport port mysqlx mysqlx-bind-address datadir persisted-globals-load"
MY_OPTS='BEGIN { split(ver, V, " "); nk = split(keys, KL, " "); for (i = 1; i <= nk; i++) K[KL[i]] = 1; B["skip-networking"] = B["local-infile"] = B["skip-grant-tables"] = B["require-secure-transport"] = B["mysqlx"] = B["persisted-globals-load"] = 1 }
function srv(g,   n, x) { n = g; x = ""; if (match(g, /-[0-9]+\.[0-9]+$/)) { n = substr(g, 1, RSTART - 1); x = substr(g, RSTART + 1) } if (x != "" && V[2] != "" && x != V[2]) return 0; if (n == "mysqld" || (x == "" && n == "server")) return 1; if (V[1] == "mysql") return 0; return n == "mariadb" || n == "mariadbd" || (x == "" && (n == "client-server" || n == "galera")) }
function nocomment(s,   i, c, q, e) { q = ""; e = 0; for (i = 1; i <= length(s); i++) { c = substr(s, i, 1); if ((c == "\"" || c == "\047") && !e) { if (q == "") q = c; else if (q == c) q = "" } if (q == "" && c == "#") return substr(s, 1, i - 1); e = (q != "" && c == "\\" && !e) } return s }
index($0, "\fB") == 1 { G[++d] = g; g = "\n"; if (!bad) print "F\t" substr($0, 3); next }
$0 == "\fE" { g = G[d--]; if (d < bad) bad = 0; next }
index($0, "\fU") == 1 { if (!bad) print "U\t" substr($0, 3); next }
bad { next }
{ sub(/^[[:space:]]+/, "") }
$0 == "" || /^[#;!]/ { next }
/^\[/ { if (!(i = index($0, "]"))) { bad = d; next } g = substr($0, 2, i - 2); sub(/[[:space:]]+$/, "", g); g = tolower(g); next }
g == "\n" { bad = d; next }
!srv(g) { next }
{ s = nocomment($0); v = ""; hv = (i = index(s, "=")) > 0; if (hv) { k = substr(s, 1, i - 1); v = substr(s, i + 1) } else k = s
  sub(/[[:space:]]+$/, "", k); gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); c = substr(v, 1, 1)
  if (length(v) > 1 && (c == "\"" || c == "\047") && substr(v, length(v)) == c) v = substr(v, 2, length(v) - 2)
  k = tolower(k); gsub(/_/, "-", k); p = ""
  while (!(k in K) && match(k, /^(skip|disable|enable|maximum|loose)-/)) { p = substr(k, 1, RLENGTH - 1); k = substr(k, RLENGTH + 1) }
  if (!(k in K) || p == "maximum") next
  if (k in B) { if (p == "skip" || p == "disable") v = (hv && v == "0") ? "ON" : "OFF"; else if (p == "enable") v = (hv && v == "0") ? "OFF" : "ON"; else if (!hv) v = "ON"; else v = (tolower(v) ~ /^(1|on|true|force|force_plus_permanent)$/) ? "ON" : "OFF" }
  else if (!hv || p != "" && p != "loose") next
  O[k] = v }
END { for (i = 1; i <= nk; i++) if (KL[i] in O) print KL[i] "\t" O[KL[i]] }'

section_databases() {
  h2 "$(m s_databases)"
  local found=0 f v k

  local pgc hba bad show pg src
  for pgc in "$SYSROOT"/etc/postgresql/*/*/postgresql.conf; do
    [[ -e "$pgc" ]] || continue
    show="${pgc#"$SYSROOT"}"   # the real path: shown, and the key of collect-root.sh data
    found=1; out ""; out "**PostgreSQL** \`$show\`"; out ""
    if cf pg_conf.txt; then pg="$(awk -F'\t' -v c="$show" '$1 == c { sub(/^[^\t]*\t/, ""); print }' "$C/pg_conf.txt")"
    elif [[ -r "$pgc" ]]; then pg="$(pg_conf "$SYSROOT" "$show")"
    else pg=""; fi
    if [[ -n "$pg" ]]; then   # key, the file the value comes from, value; "?" = a file not read
      header "$(m h_setting)" "$(m h_value)" "$(m h_file)"
      while IFS=$'\t' read -r k src v; do [[ "$k" == "?" ]] || row "$k" "$v" "$src"; done <<<"$pg"
      [[ "$pg" == *$'\n?\t'* || "$pg" == $'?\t'* ]] && out ""   # notes under the table, not in it
      while IFS=$'\t' read -r k src v; do [[ "$k" != "?" ]] || skipped needs_sudo "$src"; done <<<"$pg"
      v="$(awk -F'\t' '$1 == "ssl" { print $3 }' <<<"$pg")"
      any_addr "$(awk -F'\t' '$1 == "listen_addresses" { print $3 }' <<<"$pg")" && ! pg_on "$v" && finding WARN f_pg_nossl "$show"
      v="$(awk -F'\t' '$1 == "password_encryption" { print $3 }' <<<"$pg")"
      [[ "${v,,}" == md5 ]] && finding INFO f_pg_md5
    else
      skipped sk_cfg_sudo PostgreSQL
    fi
    hba="${show%/postgresql.conf}/pg_hba.conf"
    if cf pg_hba.txt; then bad="$(awk -F'|' -v f="$hba" '$1 == f { print $2 }' "$C/pg_hba.txt")"
    elif [[ -r "$SYSROOT$hba" ]]; then   # only a number leaves the file (options may hold LDAP/RADIUS passwords)
      bad="$(awk "$HBA_TRUST" "$SYSROOT$hba")"
    else bad=""; fi
    [[ "${bad:-0}" -gt 0 ]] && finding CRIT f_pg_trust "$hba" "$bad"
  done

  local -A myo=() myp=(); local mr=() mu=0 myv x=0 pf=""
  if has mysqld || has mariadbd; then
    myv="$(my_ver)"
    [[ "$myv" =~ ^mysql\ ([0-9]+)\. ]] && (( BASH_REMATCH[1] >= 8 )) && x=1   # X Protocol: on by default from MySQL 8
    while IFS=$'\t' read -r k v; do
      case "$k" in F) mr+=("$v") ;; U) mu=1 ;; *) myo[$k]="$v" ;; esac
    done < <(for f in /etc/my.cnf /etc/mysql/my.cnf; do my_cat "$SYSROOT$f"; done | awk -v ver="$myv" -v keys="$MY_KEYS" "$MY_OPTS")
    # SET PERSIST (MySQL 8): mysqld-auto.cnf in the data directory, which the server reads after every option file
    # (unless persisted_globals_load is off). Root only: collect-root.sh gives its values for each data directory.
    if cf mysqld_auto.txt && [[ "${myo[persisted-globals-load]:-}" != OFF ]]; then
      v="${myo[datadir]:-/var/lib/mysql}"; v="${v%/}/mysqld-auto.cnf"
      while IFS=$'\t' read -r f k pf; do
        [[ "$f" == "$v" ]] || continue
        k="${k//_/-}"; myp[$k]=1
        case "$k" in skip-networking|local-infile|require-secure-transport) [[ "${pf,,}" =~ ^(1|on|true)$ ]] && pf=ON || pf=OFF ;; esac
        myo[$k]="$pf"
      done < "$C/mysqld_auto.txt"
      ((${#myp[@]})) && mr+=("$v")
    fi
    if (( ${#mr[@]} || mu )); then
      v="${mr[*]}"; found=1; out ""; out "**MySQL/MariaDB**${v:+ (\`$v\`)}"; out ""
      if ((${#mr[@]})); then
        header "$(m h_setting)" "$(m h_value)"
        for k in bind-address skip-networking local-infile skip-grant-tables require-secure-transport port; do
          v="${myo[$k]:-}"; [[ -z "$v" && "$k" == local-infile && "$myv" == mariadb* ]] && v="$(m default_val ON)"
          [[ -n "${myp[$k]:-}" ]] && v="$(m from_persist "$v")"
          row "$k" "$v"
        done
        if (( x )); then
          row mysqlx "${myo[mysqlx]:-$(m default_val ON)}"
          v="${myo[mysqlx-bind-address]:-$(m default_val '*')}"; [[ -n "${myp[mysqlx-bind-address]:-}" ]] && v="$(m from_persist "$v")"
          row mysqlx-bind-address "$v"
        fi
        v="${myo[bind-address]:-}"
        if [[ "${myo[skip-networking]:-}" == ON ]]; then :   # no TCP at all, X Protocol neither
        else
          if [[ -z "$v" ]]; then finding WARN f_my_nobind
          elif any_addr "$v"; then finding WARN f_my_bind "$v"; fi
          v="${myo[mysqlx-bind-address]:-}"
          if (( ! x )) || [[ "${myo[mysqlx]:-}" == OFF ]]; then :
          elif [[ -z "$v" ]]; then finding WARN f_my_x_nobind
          elif any_addr "$v"; then finding WARN f_my_x_bind "$v"; fi
        fi
        [[ "${myo[local-infile]:-}" == ON ]] && finding WARN f_my_infile
        [[ -z "${myo[local-infile]:-}" && "$myv" == mariadb* ]] && finding WARN f_my_infile_maria   # MariaDB: ON by default
        [[ "${myo[skip-grant-tables]:-}" == ON ]] && finding CRIT f_my_skipgrant
      fi
      if (( mu )) || { [[ -z "$C" ]] && (( x )); }; then
        ((${#mr[@]})) && out ""   # notes under the table, not in it
        (( mu )) && skipped sk_cfg_sudo MySQL
        [[ -z "$C" ]] && (( x )) && skipped needs_sudo "$(m nr_my_persist)"
      fi
    fi
  fi

  local pw prot bind
  for show in /etc/redis/redis.conf /etc/redis.conf; do
    f="$SYSROOT$show"
    [[ -e "$f" ]] || continue
    found=1; out ""; out "**Redis** \`$show\`"; out ""
    if cf redis.txt && grep -q "^$show|" "$C/redis.txt"; then
      IFS='|' read -r _ bind prot pw < <(grep -m1 "^$show|" "$C/redis.txt")
    elif [[ -r "$f" ]] && pw="$(awk -v root="$SYSROOT" "$REDIS_AUTH" "$f")" && [[ "$pw" != "?" ]]; then   # a digit, never a password
      bind="$(grep -E '^[[:space:]]*bind[[:space:]]' "$f" | tail -n1 | sed -E 's/^[[:space:]]*bind[[:space:]]+//')"
      prot="$(conf_val "$f" protected-mode)"
    else skipped sk_cfg_sudo Redis; continue; fi
    prot="${prot,,}"
    header "$(m h_setting)" "$(m h_value)"
    case "$pw" in 0|1) v="$(yn "$pw")" ;; *) v="?" ;; esac
    row "bind" "${bind:-$(m redis_default_bind)}"; row "protected-mode" "${prot:-yes}"; row "$(m r_password_req)" "$v"
    [[ "$pw" == 0 ]] || continue   # a password is needed, or the default user is off (or it is not known)
    if [[ -z "$bind" || "$bind" == *0.0.0.0* || "$bind" == *"*"* || "$bind" =~ (^|[[:space:]])::([[:space:]]|$) ]]; then
      # protected-mode lets only local clients in while the default user has no password: from Redis 7 always,
      # before only without bind. With bind and an older (or unknown) version it does not help.
      v="$(redis_major)"
      if [[ "$prot" == no ]] || { [[ -n "$bind" ]] && ! { [[ "$v" =~ ^[0-9]+$ ]] && (( v >= 7 )); }; }; then
        finding CRIT f_redis_open
      else finding WARN f_redis_prot_only; fi
    fi
    [[ "$prot" == no ]] && finding WARN f_redis_prot
  done

  local bindip auth
  f="$SYSROOT/etc/mongod.conf"
  if [[ -e "$f" ]]; then
    found=1; out ""; out "**MongoDB** \`/etc/mongod.conf\`"; out ""
    if [[ -r "$f" ]]; then
      bindip="$(sed -nE 's/^[[:space:]]*bindIp:[[:space:]]*([^#]*).*/\1/p' "$f" | tail -n1)"
      grep -qE '^[[:space:]]*bindIpAll:[[:space:]]*true' "$f" && bindip="0.0.0.0 (bindIpAll)"
      auth="$(sed -nE 's/^[[:space:]]*authorization:[[:space:]]*([a-z]+).*/\1/p' "$f" | tail -n1)"
      header "$(m h_setting)" "$(m h_value)"; row "bindIp" "${bindip:-127.0.0.1}"; row "authorization" "${auth:-disabled}"
      if [[ "$auth" != enabled ]]; then
        if any_addr "$bindip"; then finding CRIT f_mongo_open
        else finding WARN f_mongo_noauth; fi
      fi
    else
      skipped sk_cfg_sudo MongoDB
    fi
  fi
  ((found)) || out "$(m no_databases)"
}
