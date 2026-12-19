# lib/01-system.sh — section 1: system, support status, kernel, disks.
# Part of srvsscanner.sh (sourced by it, runs as the calling user). No user-facing texts here: see lang/.

# --- 1. System --------------------------------------------------------------------------------------

OS_ID=""; OS_VERSION=""; OS_NAME=""; OS_CODENAME=""

section_system() {
  h2 "$(m s_system)"
  local osr="$SYSROOT/etc/os-release"
  if [[ -r "$osr" ]]; then
    OS_NAME="$(. "$osr" && echo "${PRETTY_NAME:-}")"
    OS_ID="$(. "$osr" && echo "${ID:-}")"
    OS_VERSION="$(. "$osr" && echo "${VERSION_ID:-}")"
    OS_CODENAME="$(. "$osr" && echo "${VERSION_CODENAME:-}")"
  fi
  header "$(m h_item)" "$(m h_value)"
  row "Host" "$HOST"
  row "$(m r_os)" "${OS_NAME:-?}"

  # end of support: offline, from distro-info-data
  local csv="$SYSROOT/usr/share/distro-info/${OS_ID}.csv" rec="" eol="" ext="" d de
  if [[ -n "$OS_CODENAME" && -r "$csv" ]]; then
    rec="$(awk -F, -v k="$OS_CODENAME" '$3 == k' "$csv" | head -n1)"
    eol="$(cut -d, -f6 <<<"$rec")"
    if [[ "$OS_ID" == ubuntu ]]; then ext="$(cut -d, -f8 <<<"$rec")"; else ext="$(cut -d, -f7 <<<"$rec")"; fi
  fi
  if [[ -n "$eol" ]] && d="$(days_until "$eol")"; then
    row "$(m r_support)" "$(m in_days "$eol" "$d")"
    [[ -n "$ext" ]] && row "$(m r_support_ext)" "$ext"
    if (( d < 0 )); then
      if [[ -n "$ext" ]] && de="$(days_until "$ext")" && (( de >= 0 )); then finding WARN f_os_ext "$eol" "$ext"
      else finding CRIT f_os_eol "$eol"; fi
    elif (( d < 180 )); then finding WARN f_os_soon "$d" "$eol"
    else finding OK f_os_ok "$eol"; fi
  else
    row "$(m r_support)" "$(m unknown_distro_info)"
  fi

  local kern newest flavour="" k
  kern="$(uname -r)"
  [[ "$kern" == *-*-* ]] && flavour="${kern#*-*-}"   # 6.8.0-45-generic → generic, 6.1.0-28-cloud-amd64 → cloud-amd64
  # Newest installed kernel of the running one's flavour (another flavour, e.g. a VPS provider's kernel, is not
  # an update). The running kernel takes part, so one newer than everything in /boot is not "older".
  newest="$({ echo "$kern"; ls -1 "$SYSROOT"/boot/vmlinuz-* 2>/dev/null | sed 's#.*/vmlinuz-##' \
    | while read -r k; do [[ -z "$flavour" || "${k#*-*-}" == "$flavour" ]] && echo "$k"; done; } | sort -V | tail -n1)"
  row "$(m r_kernel)" "$kern"
  if [[ "$newest" != "$kern" ]]; then
    row "$(m r_kernel_new)" "$newest"
    finding WARN f_kernel_old "$kern" "$newest"
  fi
  row "$(m r_arch)" "$(uname -m)"
  if [[ -e "$SYSROOT/var/run/reboot-required" ]]; then
    local pk; pk="$(sort -u "$SYSROOT/var/run/reboot-required.pkgs" 2>/dev/null | join_list)"
    row "$(m r_reboot)" "$(m yes)${pk:+ ($pk)}"
    finding WARN f_reboot "${pk:+ ($pk)}"
  else
    row "$(m r_reboot)" "$(m no)"
  fi
  local virt=""; has systemd-detect-virt && virt="$(systemd-detect-virt 2>/dev/null)"
  row "$(m r_virt)" "${virt:-?}"
  row "$(m r_uptime)" "$(uptime -s 2>/dev/null) ($(uptime -p 2>/dev/null))"
  row "$(m r_cpu)" "$(m cores "$(nproc)") $(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^[[:space:]]*//')"
  local mem; read -r -a mem < <(awk '/^MemTotal/{t=$2} /^MemAvailable/{a=$2} /^SwapTotal/{s=$2} /^SwapFree/{f=$2}
    END { printf "%.1f %.1f %.1f %.1f", t/1048576, a/1048576, s/1048576, f/1048576 }' /proc/meminfo)
  row "$(m r_memory)" "$(m memory_fmt "${mem[@]}")"
  if has timedatectl; then
    local tz ntp
    tz="$(timedatectl show -p Timezone --value 2>/dev/null)"; ntp="$(timedatectl show -p NTPSynchronized --value 2>/dev/null)"
    row "$(m r_timezone)" "${tz:-?}"
    row "$(m r_ntp)" "${ntp:-?}"
    [[ "$ntp" == no ]] && finding WARN f_ntp
  fi

  h3 "$(m h3_disks)"
  # A network share (NFS, SMB, sshfs…) that stopped answering makes df wait forever. df -l asks only the local file
  # systems (it leaves the others out without touching them); each share gets a df of its own, with a time limit.
  local x=(-x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs -x fuse.snapfuse) fs pct mnt typ l rc shares=() more=""
  while read -r fs mnt typ _; do   # remote as df sees it: host:path, //host/share for SMB, AFS
    [[ "$fs" == *:* || ( "$fs" == //* && "$typ" =~ ^(smbfs|smb3|cifs)$ ) || "$typ" =~ ^(afs|auristorfs)$ ]] \
      && shares+=("$(printf '%b' "$mnt")")   # /proc/mounts writes a space as \040
  done < <(cat "$SYSROOT/proc/self/mounts" 2>/dev/null)
  for mnt in "${shares[@]}"; do
    l="$(t "$DF_SHARE_WAIT" df -hPT -- "$mnt" 2>/dev/null)"; rc=$?
    if (( rc == 124 || rc == 137 )); then finding WARN f_share_hung "$mnt" "$DF_SHARE_WAIT"; continue; fi
    l="$(tail -n +2 <<<"$l")"; [[ -n "$l" ]] || continue
    more+="$l"$'\n'; pct="$(awk '{ sub("%", "", $6); print $6; exit }' <<<"$l")"
    [[ "$pct" =~ ^[0-9]+$ ]] && (( pct >= 90 )) && finding WARN f_disk "$mnt" "$pct"
  done
  l="$(t 30 df -lhPT "${x[@]}" 2>/dev/null)"; rc=$?
  if (( rc == 124 || rc == 137 )); then skipped sk_df_time 30; return 0; fi   # a local disk that hangs: the rest would too
  printf '%s\n%s' "$l" "$more" | block
  while read -r fs pct mnt; do
    [[ "$pct" =~ ^[0-9]+$ ]] && (( pct >= 90 )) && finding WARN f_disk "$mnt" "$pct"
  done < <(t 30 df -lP "${x[@]}" 2>/dev/null | awk 'NR > 1 { sub("%", "", $5); print $1, $5, $6 }')
  while read -r fs pct mnt; do
    [[ "$pct" =~ ^[0-9]+$ ]] && (( pct >= 90 )) && finding WARN f_inodes "$mnt" "$pct"
  done < <(t 30 df -liP "${x[@]}" 2>/dev/null | awk 'NR > 1 { sub("%", "", $5); print $1, $5, $6 }')
}
