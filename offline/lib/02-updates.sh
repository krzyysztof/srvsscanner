# lib/02-updates.sh — section 2: pending updates, unattended-upgrades, repositories.
# Part of srvsscanner.sh (sourced by it, runs as the calling user). No user-facing texts here: see lang/.

# --- 2. Updates -------------------------------------------------------------------------------------

section_updates() {
  h2 "$(m s_updates)"
  if ! has apt-get; then skipped sk_no_apt; return; fi
  local stamp="$SYSROOT/var/lib/apt/periodic/update-success-stamp" age
  [[ -e "$stamp" ]] || stamp="$SYSROOT/var/lib/apt/lists"
  age="$(file_age_days "$stamp")"
  header "$(m h_item)" "$(m h_value)"
  row "$(m r_packages)" "$(dpkg-query -W -f='${db:Status-Abbrev}\n' 2>/dev/null | grep -c '^ii')"
  row "$(m r_apt_update)" "$(m days_ago "${age:-?}")"
  [[ -n "$age" ]] && (( age > 7 )) && finding WARN f_apt_stale "$age"

  # simulation (-s): no root, no changes; output: package|installed|available|origins
  t 120 apt-get -s -o Debug::NoLocking=1 dist-upgrade 2>/dev/null \
    | sed -nE 's/^Inst ([^ ]+) (\[([^]]*)\] )?\(([^ ]+) (.*) \[[^]]*\]\).*/\1|\3|\4|\5/p' > "$TMPD/apt.txt"
  local all sec new; new="$(m new_pkg)"
  all="$(grep -c . "$TMPD/apt.txt")"
  sec="$(awk -F'|' 'tolower($4) ~ /security/' "$TMPD/apt.txt" | grep -c .)"
  row "$(m r_pending)" "$(m pending_fmt "$all" "$sec")"
  if (( sec > 0 )); then finding WARN f_sec_updates "$sec"
  elif (( all == 0 )); then finding OK f_no_updates; fi

  local uu on lists uu_age
  uu="$(dpkg-query -W -f='${db:Status-Abbrev}' unattended-upgrades 2>/dev/null)"
  on="$(apt-config dump 2>/dev/null | sed -nE 's/^APT::Periodic::Unattended-Upgrade "([^"]*)";/\1/p' | tail -n1)"
  lists="$(apt-config dump 2>/dev/null | sed -nE 's/^APT::Periodic::Update-Package-Lists "([^"]*)";/\1/p' | tail -n1)"
  if [[ "$uu" == ii* ]]; then
    row "unattended-upgrades" "$(m uu_fmt "${lists:-—}" "${on:-—}")"
    uu_age="$(file_age_days "$SYSROOT/var/lib/apt/periodic/unattended-upgrades-stamp")"
    row "$(m r_uu_last)" "${uu_age:+$(m days_ago "$uu_age")}"
    if [[ "${on:-0}" == 0 ]]; then finding WARN f_uu_off
    else
      finding OK f_uu_on
      [[ -n "$uu_age" ]] && (( uu_age > 3 )) && finding WARN f_uu_idle "$uu_age"
    fi
  else
    row "unattended-upgrades" "$(m missing)"
    finding WARN f_uu_missing
  fi
  local held; held="$(apt-mark showhold 2>/dev/null | join_list)"
  row "$(m r_held)" "${held:-—}"
  [[ -n "$held" ]] && finding INFO f_held "$held"

  if (( sec > 0 && sec <= 40 )); then
    h3 "$(m h3_sec_updates)"
    header "$(m h_package)" "$(m h_installed)" "$(m h_available)"
    local p s n
    awk -F'|' 'tolower($4) ~ /security/ { print $1 "|" $2 "|" $3 }' "$TMPD/apt.txt" | sort \
      | while IFS='|' read -r p s n; do row "$p" "${s:-$new}" "$n"; done
  elif (( sec > 40 )); then
    out ""; out "$(m sec_list_appx "$sec")"
    appx ""; appx "### $(m h3_sec_updates)"; appx ""
    awk -F'|' -v nw="$new" 'tolower($4) ~ /security/ { print $1 " " ($2 == "" ? nw : $2) " -> " $3 }' "$TMPD/apt.txt" | sort | block_to "$APPENDIX"
  fi
  if (( all > sec )); then
    appx ""; appx "### $(m h3_other_updates)"; appx ""
    awk -F'|' -v nw="$new" 'tolower($4) !~ /security/ { print $1 " " ($2 == "" ? nw : $2) " -> " $3 }' "$TMPD/apt.txt" | sort | block_to "$APPENDIX"
  fi

  h3 "$(m h3_repos)"
  header "$(m h_file)" "URI" "$(m h_third_party)"
  local f u foreign
  for f in "$SYSROOT"/etc/apt/sources.list "$SYSROOT"/etc/apt/sources.list.d/*.list "$SYSROOT"/etc/apt/sources.list.d/*.sources; do
    [[ -r "$f" ]] || continue
    if [[ "$f" == *.sources ]]; then sed -nE 's/^URIs:[[:space:]]*//p' "$f" | tr ' ' '\n'
    else sed -nE 's/^[[:space:]]*deb(-src)?[[:space:]]+(\[[^]]*\][[:space:]]+)?([^[:space:]]+).*/\3/p' "$f"; fi \
      | grep -v '^$' | sort -u | while read -r u; do
        foreign="$(m yes)"
        [[ "$u" =~ (archive|security|ports|esm)\.ubuntu\.com|\.debian\.org|canonical\.com ]] && foreign="$(m no)"
        [[ "$u" == *launchpadcontent.net* || "$u" == *ppa.launchpad* ]] && foreign="$(m yes) (PPA)"
        row "${f#"$SYSROOT"}" "$u" "$foreign"
      done
  done
}
