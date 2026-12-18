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

# pg_hba.conf → number of "trust" rules for network connections (login without a password). The same program is
# in collect-root.sh, which sources nothing; tests/test_databases.sh keeps the two equal.
HBA_TRUST='{ sub(/\r$/, "") } /\\$/ { r = r substr($0, 1, length($0) - 1); next } { $0 = r $0; r = ""; q = 0; L = length($0); for (i = 1; i <= L; i++) { c = substr($0, i, 1); if (c == "\"") q = !q; else if (c == "#" && !q) { $0 = substr($0, 1, i - 1); break } } m = ""; for (i = NF; i > 4; i--) if ($i !~ /=/) { m = $i; break } if ($1 ~ /^host/ && m == "trust") n++ } END { print n + 0 }'

# Redis: can its default user be used without a password? 0 = yes (whoever can connect is in), 1 = no (a password, or
# the user is off), ? = the ACL file cannot be read. The last "user default" line decides (each one starts from reset:
# off, no password), else requirepass ("" = none); with aclfile only that file counts, and without a default line
# there Redis makes it "on nopass". The same program is in collect-root.sh; tests/test_databases.sh keeps them equal.
REDIS_AUTH='function opn(s,   n, a, i, t, on, np) { n = split(s, a, " "); for (i = 3; i <= n; i++) { t = tolower(a[i]); gsub(/^["\047]|["\047]$/, "", t); if (t == "on") on = 1; else if (t == "off") on = 0; else if (t == "reset") { on = 0; np = 0 } else if (t == "nopass") np = 1; else if (t == "resetpass" || t ~ /^[>#]/) np = 0 } return on && np } { sub(/\r$/, ""); k = tolower($1) } k == "requirepass" { rp = ($2 == "\"\"" || $2 == "\047\047") ? "" : $2 } k == "user" && $2 == "default" { ud = $0 } k == "aclfile" { af = $2; gsub(/["\047]/, "", af) } END { if (af != "") { o = 1; while ((r = (getline l < (root af))) > 0) { split(l, w, " "); if (tolower(w[1]) == "user" && w[2] == "default") o = opn(l) } if (r < 0) { print "?"; exit } } else if (ud != "") o = opn(ud); else o = (rp == ""); print (o ? 0 : 1) }'
redis_major() { t 5 redis-server --version 2>/dev/null | sed -nE 's/.* v=([0-9]+)\..*/\1/p' | head -n1; }

section_databases() {
  h2 "$(m s_databases)"
  local found=0 f v k

  local pgc hba bad listen ssl show
  for pgc in "$SYSROOT"/etc/postgresql/*/*/postgresql.conf; do
    [[ -e "$pgc" ]] || continue
    show="${pgc#"$SYSROOT"}"   # the real path: shown, and the key of collect-root.sh data
    found=1; out ""; out "**PostgreSQL** \`$show\`"; out ""
    if [[ -r "$pgc" ]]; then
      header "$(m h_setting)" "$(m h_value)"
      for k in listen_addresses port ssl password_encryption log_connections; do row "$k" "$(conf_val "$pgc" "$k")"; done
      listen="$(conf_val "$pgc" listen_addresses)"; ssl="$(conf_val "$pgc" ssl)"
      any_addr "$listen" && ! pg_on "$ssl" && finding WARN f_pg_nossl "$show"
      [[ "$(conf_val "$pgc" password_encryption)" == md5 ]] && finding INFO f_pg_md5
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

  local mf=() cnf
  for f in "$SYSROOT"/etc/mysql/my.cnf "$SYSROOT"/etc/mysql/mysql.conf.d/*.cnf "$SYSROOT"/etc/mysql/mariadb.conf.d/*.cnf \
           "$SYSROOT"/etc/mysql/conf.d/*.cnf "$SYSROOT"/etc/my.cnf "$SYSROOT"/etc/my.cnf.d/*.cnf; do
    [[ -f "$f" && -r "$f" && "$f" != */debian.cnf ]] && mf+=("$f")   # debian.cnf holds the maintenance password — never read
  done
  if (has mysqld || has mariadbd) && ((${#mf[@]})); then
    found=1; out ""; out "**MySQL/MariaDB** (\`${mf[*]#"$SYSROOT"}\`)"; out ""
    # whitelisted keys only — [client] sections may contain passwords
    cnf="$TMPD/mysql-cnf.txt"
    cat "${mf[@]}" 2>/dev/null | grep -iE '^[[:space:]]*(bind[-_]address|skip[-_]networking|local[-_]infile|skip[-_]grant[-_]tables|require[-_]secure[-_]transport|port)[[:space:]]*(=|$)' > "$cnf"
    header "$(m h_setting)" "$(m h_value)"
    for k in bind.address skip.networking local.infile skip.grant.tables require.secure.transport port; do
      v="$(conf_val "$cnf" "$k")"; grep -qiE "^[[:space:]]*$k[[:space:]]*$" "$cnf" && v="${v:-on}"
      row "${k//./-}" "$v"
    done
    v="$(conf_val "$cnf" bind.address)"
    if grep -qiE '^[[:space:]]*skip.networking' "$cnf"; then :
    elif [[ -z "$v" ]]; then finding WARN f_my_nobind
    elif [[ "$v" == 0.0.0.0 || "$v" == "*" || "$v" == "::" ]]; then finding WARN f_my_bind "$v"; fi
    [[ "$(conf_val "$cnf" local.infile)" =~ ^(1|ON|on)$ ]] && finding WARN f_my_infile
    grep -qiE '^[[:space:]]*skip.grant.tables' "$cnf" && finding CRIT f_my_skipgrant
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
