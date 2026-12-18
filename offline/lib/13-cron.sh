# lib/13-cron.sh — section 13: cron.
# Part of srvsscanner.sh (sourced by it, runs as the calling user). No user-facing texts here: see lang/.

# --- 13. Cron ---------------------------------------------------------------------------------------

CRON_JOBS=0

# Variables set in a crontab (NAME=value) often hold passwords and tokens: only these well-known ones keep their value.
CRON_VARS='SHELL|PATH|HOME|LANG|LANGUAGE|LC_[A-Z_]+|TZ|CRON_TZ|MAILTO|MAILFROM|LOGNAME|USER|RANDOM_DELAY|START_HOURS_RANGE'
cron_vars() { sed -E "/^[[:space:]]*($CRON_VARS)[[:space:]]*=/b; s/^([[:space:]]*[A-Za-z_][A-Za-z0-9_]*[[:space:]]*=[[:space:]]*).+/\1***/"; }

show_cron() {   # label file
  local lines; lines="$(grep -vE '^[[:space:]]*(#|$)' "$2" 2>/dev/null)"
  [[ -n "$lines" ]] || return 0
  CRON_JOBS=$((CRON_JOBS + $(grep -c . <<<"$lines")))
  out "**$(md "$1")**"; out ""
  printf '%s\n' "$lines" | cron_vars | block
  grep -qE '>[[:space:]]*/dev/null' <<<"$lines" && finding INFO f_cron_devnull "$1"
  return 0
}

section_cron() {
  h2 "$(m s_cron)"
  local st s2; st="$(systemctl is-active cron 2>/dev/null)"
  [[ "$st" == active ]] || { s2="$(systemctl is-active crond 2>/dev/null)"; [[ "$s2" == active ]] && st="$s2"; }
  out "$(m service_state "${st:-?}")"
  h3 "$(m h3_crontabs)"
  local f d
  if [[ -n "$C" ]]; then
    for f in "$C"/cron/*; do [[ -f "$f" ]] && show_cron "$(basename "$f")" "$f"; done
  else
    crontab -l > "$TMPD/crontab.txt" 2>/dev/null && show_cron "$(id -un)" "$TMPD/crontab.txt"
    out "_$(m note_cron_nosudo)_"
  fi
  h3 "$(m h3_cron_system)"
  for f in /etc/crontab /etc/cron.d/*; do [[ -f "$f" ]] && show_cron "$f" "$f"; done
  header "$(m h_directory)" "$(m h_scripts)"
  for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    [[ -d "$d" ]] && row "$d" "$(ls -1 "$d" 2>/dev/null | grep -v '^\.placeholder$' | join_list)"
  done
  (( CRON_JOBS > 0 )) && [[ "$st" != active ]] && finding WARN f_cron_down "${st:-?}"
  return 0
}
