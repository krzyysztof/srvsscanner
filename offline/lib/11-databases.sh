# lib/11-databases.sh — section 11: databases on the host.
# Part of srvsscanner.sh (sourced by it, runs as the calling user). No user-facing texts here: see lang/.

# --- 11. Databases ----------------------------------------------------------------------------------

conf_val() {   # conf_val FILE KEY — last value of "key = value" / "key value", without comment
  sed -nE "s/^[[:space:]]*$2[[:space:]]*(=|[[:space:]])[[:space:]]*([^#]*).*/\2/Ip" "$1" 2>/dev/null | tail -n1 | sed -E "s/[[:space:]]+$//; s/^['\"]|['\"]$//g"
}

section_databases() {
  h2 "$(m s_databases)"
  local found=0 f v k

  local pgc hba bad listen ssl
  for pgc in /etc/postgresql/*/*/postgresql.conf; do
    [[ -e "$pgc" ]] || continue
    found=1; out ""; out "**PostgreSQL** \`$pgc\`"; out ""
    if [[ -r "$pgc" ]]; then
      header "$(m h_setting)" "$(m h_value)"
      for k in listen_addresses port ssl password_encryption log_connections; do row "$k" "$(conf_val "$pgc" "$k")"; done
      listen="$(conf_val "$pgc" listen_addresses)"; ssl="$(conf_val "$pgc" ssl)"
      [[ "$listen" == *"*"* || "$listen" == *0.0.0.0* ]] && [[ "${ssl,,}" != on ]] && finding WARN f_pg_nossl "$pgc"
      [[ "$(conf_val "$pgc" password_encryption)" == md5 ]] && finding INFO f_pg_md5
    else
      skipped sk_cfg_sudo PostgreSQL
    fi
    hba="${pgc%/postgresql.conf}/pg_hba.conf"
    if cf pg_hba.txt; then bad="$(awk -F'|' -v f="$hba" '$1 == f { print $2 }' "$C/pg_hba.txt")"
    elif [[ -r "$hba" ]]; then   # connection type and method only — the file holds no passwords
      bad="$(awk '!/^[[:space:]]*#/ && ($1 ~ /^host/) && ($NF == "trust" || $(NF-1) == "trust")' "$hba" | grep -c .)"
    else bad=""; fi
    [[ "${bad:-0}" -gt 0 ]] && finding CRIT f_pg_trust "$hba" "$bad"
  done

  local mf=() cnf
  for f in /etc/mysql/my.cnf /etc/mysql/mysql.conf.d/*.cnf /etc/mysql/mariadb.conf.d/*.cnf /etc/mysql/conf.d/*.cnf /etc/my.cnf /etc/my.cnf.d/*.cnf; do
    [[ -f "$f" && -r "$f" && "$f" != */debian.cnf ]] && mf+=("$f")   # debian.cnf holds the maintenance password — never read
  done
  if (has mysqld || has mariadbd) && ((${#mf[@]})); then
    found=1; out ""; out "**MySQL/MariaDB** (\`${mf[*]}\`)"; out ""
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
  for f in /etc/redis/redis.conf /etc/redis.conf; do
    [[ -e "$f" ]] || continue
    found=1; out ""; out "**Redis** \`$f\`"; out ""
    if cf redis.txt && grep -q "^$f|" "$C/redis.txt"; then
      IFS='|' read -r _ bind prot pw < <(grep -m1 "^$f|" "$C/redis.txt")
    elif [[ -r "$f" ]]; then
      bind="$(grep -E '^[[:space:]]*bind[[:space:]]' "$f" | tail -n1 | sed -E 's/^[[:space:]]*bind[[:space:]]+//')"
      prot="$(conf_val "$f" protected-mode)"
      # only checks WHETHER a password is set — its value is never output
      pw=0; grep -qE '^[[:space:]]*(requirepass[[:space:]]+[^[:space:]]|user[[:space:]]+[^[:space:]]+[[:space:]].*[>#])' "$f" && pw=1
    else skipped sk_cfg_sudo Redis; continue; fi
    header "$(m h_setting)" "$(m h_value)"
    row "bind" "${bind:-$(m redis_default_bind)}"; row "protected-mode" "${prot:-yes}"; row "$(m r_password_set)" "$(yn "$pw")"
    if [[ -z "$bind" || "$bind" == *0.0.0.0* || "$bind" == *"*"* || "$bind" =~ (^|[[:space:]])::([[:space:]]|$) ]]; then
      (( pw )) || finding CRIT f_redis_open
    fi
    [[ "$prot" == no ]] && (( ! pw )) && finding WARN f_redis_prot
  done

  local bindip auth
  f=/etc/mongod.conf
  if [[ -e "$f" ]]; then
    found=1; out ""; out "**MongoDB** \`$f\`"; out ""
    if [[ -r "$f" ]]; then
      bindip="$(sed -nE 's/^[[:space:]]*bindIp:[[:space:]]*([^#]*).*/\1/p' "$f" | tail -n1)"
      grep -qE '^[[:space:]]*bindIpAll:[[:space:]]*true' "$f" && bindip="0.0.0.0 (bindIpAll)"
      auth="$(sed -nE 's/^[[:space:]]*authorization:[[:space:]]*([a-z]+).*/\1/p' "$f" | tail -n1)"
      header "$(m h_setting)" "$(m h_value)"; row "bindIp" "${bindip:-127.0.0.1}"; row "authorization" "${auth:-disabled}"
      if [[ "$auth" != enabled ]]; then
        if [[ "$bindip" == *0.0.0.0* || "$bindip" == *::* ]]; then finding CRIT f_mongo_open
        else finding WARN f_mongo_noauth; fi
      fi
    else
      skipped sk_cfg_sudo MongoDB
    fi
  fi
  ((found)) || out "$(m no_databases)"
}
