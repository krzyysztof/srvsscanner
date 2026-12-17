# lib/08-fail2ban.sh — section 8: fail2ban.
# Part of srvsscanner.sh (sourced by it, runs as the calling user). No user-facing texts here: see lang/.

# --- 8. fail2ban ------------------------------------------------------------------------------------

section_fail2ban() {
  h2 "$(m s_fail2ban)"
  if ! has fail2ban-client; then
    out "$(m no_fail2ban)"
    [[ -x "$SYSROOT/usr/sbin/sshd" ]] && finding WARN f_f2b_missing
    return
  fi
  local st; st="$(systemctl is-active fail2ban 2>/dev/null)"
  out "$(m service_state "${st:-?}")"
  [[ "$st" == active ]] || { finding WARN f_f2b_down "${st:-?}"; return; }
  needs_root nr_jails || return
  local jails="" j now tot fail
  out ""
  header "Jail" "$(m h_banned_now)" "$(m h_banned_total)" "$(m h_failed_total)"
  while IFS='|' read -r j now tot fail; do
    [[ -n "$j" ]] || continue
    jails+=" $j"; row "$j" "$now" "$tot" "$fail"
  done < <(cat "$C/fail2ban.txt" 2>/dev/null)
  if [[ " $jails " == *" sshd "* ]]; then finding OK f_f2b_ssh
  else finding WARN f_f2b_no_sshd; fi
}
