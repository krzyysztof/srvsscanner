# lib/10-web.sh — section 10: nginx, Apache, TLS certificates.
# Part of srvsscanner.sh (sourced by it, runs as the calling user). No user-facing texts here: see lang/.

# --- 10. Web & TLS ----------------------------------------------------------------------------------

# web_apache, web_nginx: 1 = not installed, 2 = installed, configuration not read (who uses which certificate: unknown).
# Each certificate a web server names goes to $TMPD/certs.txt as SERVER|path.
web_apache() {   # Apache: selected directives and checks — never the full configuration
  local bin conf f
  if has apache2; then bin=apache2; conf="$SYSROOT/etc/apache2"; elif has httpd; then bin=httpd; conf="$SYSROOT/etc/httpd"; else return 1; fi
  out ""; out "Apache: \`$($bin -v 2>/dev/null | head -n1)\`"
  local files=()
  for f in "$conf"/apache2.conf "$conf"/conf/httpd.conf "$conf"/ports.conf "$conf"/conf-enabled/*.conf \
           "$conf"/sites-enabled/* "$conf"/mods-enabled/*.conf "$conf"/conf.d/*.conf; do
    [[ -r "$f" && -f "$f" ]] && files+=("$f")
  done
  ((${#files[@]})) || { skipped sk_cfg_access Apache; return 2; }
  local cfg="$TMPD/apache-cfg.txt"
  for f in "${files[@]}"; do awk -v f="${f#"$SYSROOT"}" '{ sub(/^[[:space:]]+/, "") } !/^(#|$)/ { print f ": " $0 }' "$f"; done > "$cfg"
  h3 "$(m h3_directives Apache)"
  grep -iE ': (ServerName|ServerAlias|Listen|<VirtualHost|DocumentRoot|ServerTokens|ServerSignature|TraceEnable|SSLEngine|SSLProtocol|SSLCertificateFile|Options)[[:space:]>]|: Header[[:space:]]+(always[[:space:]]+)?(set|append)[[:space:]]+(Strict-Transport-Security|X-Frame-Options|X-Content-Type-Options|Content-Security-Policy|Referrer-Policy)' "$cfg" | block
  local v
  v="$(grep -ioE ': ServerTokens[[:space:]]+[A-Za-z]+' "$cfg" | tail -n1 | awk '{ print $NF }')"
  [[ "${v,,}" == prod ]] || finding INFO f_ap_tokens "${v:-Full}"
  v="$(grep -ioE ': ServerSignature[[:space:]]+[A-Za-z]+' "$cfg" | tail -n1 | awk '{ print $NF }')"
  [[ "${v,,}" == off ]] || finding INFO f_ap_signature "${v:-On}"
  grep -qiE ': TraceEnable[[:space:]]+Off' "$cfg" || finding INFO f_ap_trace
  # Options All = every option except MultiViews, so Indexes too
  grep -qiE ': Options[^#]*[[:space:]+](Indexes|All([[:space:]]|$))' "$cfg" && finding WARN f_ap_indexes
  grep -iE ': SSLProtocol' "$cfg" | grep -qE '[[:space:]+](SSLv3|TLSv1|TLSv1\.1)([[:space:]]|$)' && finding WARN f_old_tls Apache
  [[ -e "$conf/mods-enabled/info.load" ]] && finding WARN f_ap_info
  [[ -e "$conf/mods-enabled/status.load" ]] && finding INFO f_ap_status
  if grep -qiE ': SSLEngine[[:space:]]+on' "$cfg"; then
    grep -qiE ': Header.*Strict-Transport-Security' "$cfg" || finding WARN f_no_hsts Apache
    grep -qiE ': Header.*(X-Frame-Options|frame-ancestors)' "$cfg" || finding WARN f_no_xfo Apache
    grep -qiE ': Header.*X-Content-Type-Options' "$cfg" || finding WARN f_no_xcto Apache
  fi
  local r
  while read -r r; do r="${r//\"/}"; share_skip "$r" in && continue; [[ -d "$r" ]] && WEBROOTS+=("$r"); done \
    < <(sed -nE 's/^[^:]*: DocumentRoot[[:space:]]+(.*)$/\1/Ip' "$cfg" | sort -u)
  sed -nE 's/^[^:]*: SSLCertificateFile[[:space:]]+(.*[^[:space:]])[[:space:]]*$/Apache|\1/Ip' "$cfg" | tr -d '"' >> "$TMPD/certs.txt"
  sed -nE 's/^[^:]*: Server(Name|Alias)[[:space:]]+(.*)$/\2/Ip' "$cfg" | tr ' ' '\n' | grep -E '\.' >> "$DOMAINS"
  return 0
}

web_nginx() {   # nginx: selected directives from nginx -T — never the full dump (it may contain tokens)
  has nginx || return 1
  out "nginx: \`$(nginx -v 2>&1 | head -n1)\`"
  needs_root nr_nginx || return 2
  cf nginx.txt && cp "$C/nginx.txt" "$TMPD/nginx.txt"   # already reduced to whitelisted directives by the collector
  [[ -s "$TMPD/nginx.txt" ]] || { finding WARN f_nginx_t_fail; return 2; }
  h3 "$(m h3_directives nginx)"
  awk '
    /^# configuration file / { f = $4; sub(/:$/, "", f); next }
    /^[[:space:]]*(server_name|listen|root|ssl_protocols|server_tokens|ssl_certificate|add_header|client_max_body_size|return)[[:space:]]/ {
      if (f != last) { print "# " f; last = f }
      sub(/^[[:space:]]*/, "  "); print
    }' "$TMPD/nginx.txt" | block
  # One directive per line, as nginx reads it (collect-root.sh, NGX_DIRS): without comments, quotes or other directives.
  local cfg="$TMPD/nginx.txt" r
  grep -qE '^[[:space:]]*server_tokens[[:space:]]+off' "$cfg" || finding INFO f_nginx_tokens
  grep -E '^[[:space:]]*ssl_protocols' "$cfg" | grep -qE 'SSLv|TLSv1([^.]|$)|TLSv1\.1' && finding WARN f_old_tls nginx
  if grep -qE '^[[:space:]]*listen[[:space:]].*(443|ssl)' "$cfg"; then
    grep -qiE '^[[:space:]]*add_header[[:space:]]+Strict-Transport-Security' "$cfg" || finding WARN f_no_hsts nginx
    grep -qiE '^[[:space:]]*add_header[[:space:]]+(X-Frame-Options|Content-Security-Policy[[:space:]].*frame-ancestors)' "$cfg" || finding WARN f_no_xfo nginx
    grep -qiE '^[[:space:]]*add_header[[:space:]]+X-Content-Type-Options' "$cfg" || finding WARN f_no_xcto nginx
    out "_$(m note_headers)_"
  fi
  while read -r r; do share_skip "$r" in && continue; [[ -d "$r" ]] && WEBROOTS+=("$r"); done \
    < <(sed -nE 's/^[[:space:]]*root[[:space:]]+([^;]+);.*/\1/p' "$cfg" | sort -u)
  sed -nE 's/^[[:space:]]*ssl_certificate[[:space:]]+([^;]+);.*/nginx|\1/p' "$cfg" >> "$TMPD/certs.txt"
  sed -nE 's/^[[:space:]]*server_name[[:space:]]+([^;]+);.*/\1/p' "$cfg" | tr ' ' '\n' | grep -E '\.' >> "$DOMAINS"
  return 0
}

section_web() {
  h2 "$(m s_web)"
  : > "$TMPD/certs.txt"
  local found=0 known=1 r
  web_nginx; r=$?; (( r == 1 )) || found=1; (( r == 2 )) && known=0
  web_apache; r=$?; (( r == 1 )) || found=1; (( r == 2 )) && known=0
  ((found)) || out "$(m no_webserver)"

  # list: pem-to-read|path-to-show (collector copies certificates from root-only places)
  : > "$TMPD/certlist.txt"
  if cf certs/index.txt; then
    while IFS='|' read -r i f; do echo "$C/certs/$i.pem|$f"; done < "$C/certs/index.txt" >> "$TMPD/certlist.txt"
  else
    cut -d'|' -f2- "$TMPD/certs.txt" | sort -u | while read -r f; do echo "$SYSROOT$f|$f"; done >> "$TMPD/certlist.txt"
  fi
  [[ -s "$TMPD/certlist.txt" ]] || return 0
  h3 "$(m h3_certs)"
  header "$(m h_file)" "CN / SAN" "$(m h_issuer)" "$(m h_valid_until)" "$(m h_days)" "$(m h_key)" "$(m h_used_by)"
  # One row per certificate: the same one under several paths (nginx's fullchain.pem starts with certbot's cert.pem)
  # is merged by its fingerprint. One that neither nginx nor Apache uses gets at most a WARN: certbot renews, and keeps,
  # every certificate it has. When an installed web server's configuration was not read, it counts as used.
  # Thresholds follow the lifetime: renewal starts when a third of it is left (certbot 4+, ACME ARI), and Let's
  # Encrypt issues 64-day certificates from 2027, 45-day ones from 2028. WARN under a third, CRIT under a sixth —
  # at most CERT_WARN_DAYS / CERT_CRIT_DAYS, which is all there is for 90 days of validity or more.
  local -A shown by pem
  local keys=() k f show u n=0 cn san name iss beg end days key life warn crit
  while IFS='|' read -r f show; do
    u="$(awk -F'|' -v p="$show" '$2 == p { print $1 }' "$TMPD/certs.txt")"
    k=""; ! dead_share "$f" > /dev/null && [[ -r "$f" ]] && k="$(openssl x509 -in "$f" -noout -fingerprint -sha256 2>/dev/null)"
    [[ -n "$k" ]] || k="$((++n))"   # unreadable, or not a certificate: a row of its own
    if [[ -z "${shown[$k]+x}" ]]; then keys+=("$k"); pem[$k]="$f"; shown[$k]="$show"
    elif [[ -n "$u" ]]; then shown[$k]="$show, ${shown[$k]}"   # a path a web server uses goes first
    else shown[$k]+=", $show"; fi
    by[$k]="$(printf '%s\n' ${by[$k]:-} $u | sort -u)"
  done < "$TMPD/certlist.txt"
  for k in "${keys[@]}"; do
    f="${pem[$k]}"; u="$(printf '%s\n' ${by[$k]} | paste -sd, | sed 's/,/, /g')"
    (( known )) || [[ -n "$u" ]] || u="?"
    dead_share "$f" > /dev/null && { row "${shown[$k]}" "$(m share_no_answer)" "" "" "" "" "$u"; continue; }
    [[ -r "$f" ]] || { row "${shown[$k]}" "$(m no_access)" "" "" "" "" "$u"; continue; }
    cn="$(openssl x509 -in "$f" -noout -subject -nameopt multiline 2>/dev/null | sed -nE 's/^[[:space:]]*commonName[[:space:]]*= //p')"
    san="$(openssl x509 -in "$f" -noout -ext subjectAltName 2>/dev/null | tail -n +2 | sed -E 's/DNS://g; s/^[[:space:]]+//' | paste -sd' ')"
    iss="$(openssl x509 -in "$f" -noout -issuer -nameopt multiline 2>/dev/null | sed -nE 's/^[[:space:]]*(organizationName|commonName)[[:space:]]*= //p' | paste -sd' ')"
    beg="$(openssl x509 -in "$f" -noout -startdate 2>/dev/null | cut -d= -f2)"
    end="$(openssl x509 -in "$f" -noout -enddate 2>/dev/null | cut -d= -f2)"
    key="$(openssl x509 -in "$f" -noout -text 2>/dev/null | sed -nE 's/^[[:space:]]*Public Key Algorithm: //p; s/^[[:space:]]*Public-Key: \((.*)\)/\1/p' | paste -sd' ')"
    days=""; [[ -n "$end" ]] && days="$(days_until "$end")"   # not a certificate: no dates (date -d "" is today)
    { echo "$cn"; tr ',' '\n' <<<"$san" | sed 's/^ *//'; } >> "$DOMAINS"   # quoted: *.example.com is a name, not a glob
    row "${shown[$k]}" "${cn:-${san:+—}}${san:+ / $san}" "$iss" "$end" "${days:-?}" "$key" "$u"
    # Named in findings by its CN, else (Let's Encrypt's tlsserver and shortlived certificates have none) by the first
    # DNS name in SAN, else by its file.
    name="${cn:-$(awk -F', ' '{ for (i = 1; i <= NF; i++) if ($i !~ /:/) { print $i; exit } }' <<<"$san")}"
    name="${name:-${shown[$k]%%, *}}"
    [[ -n "$days" ]] || continue
    warn=$CERT_WARN_DAYS; crit=$CERT_CRIT_DAYS
    if [[ -n "$beg" ]] && beg="$(date -d "$beg" +%s 2>/dev/null)" && life="$(date -d "$end" +%s 2>/dev/null)"; then
      life=$(( (life - beg + 43200) / 86400 ))   # whole days: Let's Encrypt's "90 days" are 90 days minus 1 second
      (( life / 3 < warn )) && warn=$(( life / 3 ))
      (( life / 6 < crit )) && crit=$(( life / 6 ))
      (( crit > 0 )) || crit=1   # days is 0 from a day before the end until a day after it
    fi
    if [[ -n "$u" ]]; then   # used, or unknown
      if (( days < 0 )); then finding CRIT f_cert_expired "$name" "$end"
      elif (( days < crit )); then finding CRIT f_cert_soon "$name" "$days"
      elif (( days < warn )); then finding WARN f_cert_soon "$name" "$days"
      else finding OK f_cert_ok "$name" "$days"; fi
    elif (( days < 0 )); then finding WARN f_cert_unused_expired "$name" "$end"
    elif (( days < warn )); then finding WARN f_cert_unused_soon "$name" "$days"
    else finding OK f_cert_ok "$name" "$days"; fi
  done
}
