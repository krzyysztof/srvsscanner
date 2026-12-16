# lib/04-services.sh — section 4: systemd services and timers.
# Part of srvsscanner.sh (sourced by it, runs as the calling user). No user-facing texts here: see lang/.

# --- 4. Services ------------------------------------------------------------------------------------

section_services() {
  h2 "$(m s_services)"
  has systemctl || { skipped sk_no_systemd; return; }
  local running failed u
  running="$(systemctl list-units --type=service --state=running --no-legend --plain 2>/dev/null | awk '{ print $1 }' | sort)"
  out "$(m running_services "$(grep -c . <<<"$running")")"; out ""
  printf '%s\n' "$running" | block
  failed="$(systemctl list-units --failed --no-legend --plain 2>/dev/null | awk '{ print $1 }')"
  if [[ -n "$failed" ]]; then
    for u in $failed; do finding WARN f_failed_unit "$u"; done
  else
    finding OK f_no_failed
  fi
  h3 "$(m h3_timers)"
  systemctl list-timers --all --no-legend --plain 2>/dev/null | awk '{ print $(NF-1) " -> " $NF }' | sort | block
}
