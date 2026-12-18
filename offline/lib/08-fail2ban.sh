# lib/08-fail2ban.sh — section 8: brute-force protection (fail2ban, sshguard, CrowdSec).
# Part of srvsscanner.sh (sourced by it, runs as the calling user). No user-facing texts here: see lang/.

# --- 8. Brute-force protection ----------------------------------------------------------------------
# SSH brute force is blocked by: fail2ban with a jail named sshd; sshguard (Debian's configuration reads sshd's log);
# CrowdSec — its engine only decides, its firewall bouncer blocks. The sshd scenarios come with CrowdSec's default
# install (crowdsecurity/linux); a missing one is reported only where /etc/crowdsec/scenarios can be looked at.

section_fail2ban() {
  h2 "$(m s_fail2ban)"
  local f2b="" jail="" sg cs cb cs_ssh=yes guard="" said=0 j now tot fail jails="" sc="$SYSROOT/etc/crowdsec/scenarios"
  read -r sg cs cb <<<"$(systemctl is-active sshguard crowdsec crowdsec-firewall-bouncer 2>/dev/null | tr '\n' ' ')"
  if has fail2ban-client; then
    f2b="$(systemctl is-active fail2ban 2>/dev/null)"; f2b="${f2b:-?}"
    out "- $(m tool_state fail2ban "$f2b")"
  else
    out "- $(m no_fail2ban)"
  fi
  [[ -n "$sg" && "$sg" != inactive ]] && out "- $(m tool_state sshguard "$sg")"
  [[ "$cs$cb" =~ ^(inactive)*$ ]] || out "- $(m tool_state CrowdSec "$cs"), $(m tool_state crowdsec-firewall-bouncer "$cb")"
  if [[ "$f2b" == active ]]; then
    jail="?"   # without root data the jails are unknown: nothing is claimed
    if needs_root nr_jails; then
      out ""
      header "Jail" "$(m h_banned_now)" "$(m h_banned_total)" "$(m h_failed_total)"
      while IFS='|' read -r j now tot fail; do
        [[ -n "$j" ]] || continue
        jails+=" $j"; row "$j" "$now" "$tot" "$fail"
      done < <(cat "$C/fail2ban.txt" 2>/dev/null)
      if [[ " $jails " == *" sshd "* ]]; then jail=yes; else jail=no; fi
    fi
  fi
  [[ -x "$sc" && ! -L "$sc/ssh-bf.yaml" && ! -e "$sc/ssh-bf.yaml" ]] && cs_ssh=no
  [[ "$jail" == yes ]] && guard+=" fail2ban"
  [[ "$sg" == active ]] && guard+=" sshguard"
  [[ "$cs" == active && "$cb" == active && "$cs_ssh" == yes ]] && guard+=" CrowdSec"
  for j in $guard; do finding OK f_ssh_guard "$j"; done
  if [[ -n "$f2b" && "$f2b" != active ]]; then   # with SSH guarded otherwise only noted: it may guard other services
    if [[ -n "$guard" ]]; then finding INFO f_f2b_down "$f2b"; else finding WARN f_f2b_down "$f2b"; fi
    said=1
  fi
  # Below: nothing is known to guard SSH. Nothing to say when it is unknown or there is no SSH server.
  if [[ -n "$guard" || "$jail" == "?" || ! -x "$SYSROOT/usr/sbin/sshd" ]]; then return 0; fi
  [[ "$jail" == no ]] && { finding WARN f_f2b_no_sshd; said=1; }
  if [[ "$cs" == active ]]; then
    if [[ "$cb" != active ]]; then finding WARN f_cs_no_bouncer; else finding WARN f_cs_no_ssh; fi
    said=1
  elif [[ "$cb" == active ]]; then
    finding INFO f_cs_remote "${cs:-?}"; said=1
  fi
  (( said )) || finding WARN f_f2b_missing
}
