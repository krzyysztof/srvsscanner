# lib/07-accounts.sh — section 7: accounts, privileged groups, sudo.
# Part of srvsscanner.sh (sourced by it, runs as the calling user). No user-facing texts here: see lang/.

# --- 7. Accounts ------------------------------------------------------------------------------------

section_accounts() {
  h2 "$(m s_accounts)"
  h3 "$(m h3_shell_accounts)"
  header "$(m h_account)" "UID" "$(m h_shell)" "$(m h_home)"
  local n uid sh home
  getent passwd | awk -F: '$7 !~ /(nologin|false|sync|shutdown|halt)$/ { print $1 "|" $3 "|" $7 "|" $6 }' \
    | sort -t'|' -k2,2n | while IFS='|' read -r n uid sh home; do row "$n" "$uid" "$sh" "$home"; done
  for n in $(getent passwd | awk -F: '$3 == 0 && $1 != "root" { print $1 }'); do
    finding CRIT f_uid0 "$n"
  done

  h3 "$(m h3_priv_groups)"
  header "$(m h_group)" "$(m h_members)" "$(m h_meaning)"
  local g line mem desc
  for g in sudo admin wheel docker lxd adm; do
    line="$(getent group "$g")" || continue
    mem="${line##*:}"
    case "$g" in
      sudo|admin|wheel) desc="$(m grp_sudo)" ;;
      docker|lxd) desc="$(m grp_root)" ;;
      adm) desc="$(m grp_adm)" ;;
    esac
    row "$g" "${mem//,/, }" "$desc"
    [[ "$g" == docker && -n "$mem" ]] && finding INFO f_docker_group "${mem//,/, }"
  done

  if needs_root nr_sudoers; then
    local w
    while read -r w; do
      [[ -n "$w" ]] && finding WARN f_nopasswd "$w"
    done < <(cat "$C/nopasswd.txt" 2>/dev/null)
    while read -r n; do   # collected with passwd -S: status only, no hashes
      [[ -n "$n" ]] && finding CRIT f_no_password "$n" "$n" "$n"
    done < <(cat "$C/no_password.txt" 2>/dev/null)
  fi
}
