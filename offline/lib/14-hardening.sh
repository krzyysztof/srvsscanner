# lib/14-hardening.sh — section 14: system hardening.
# Part of srvsscanner.sh (sourced by it, runs as the calling user). No user-facing texts here: see lang/.

# --- 14. System hardening ---------------------------------------------------------------------------

# key|recommended — recommended 0: must be 0; otherwise: at least that. Meaning: m sysctl_<key>
SYSCTL_CHECKS=(
  "kernel.randomize_va_space|2" "kernel.kptr_restrict|1" "kernel.dmesg_restrict|1" "kernel.yama.ptrace_scope|1"
  "kernel.unprivileged_bpf_disabled|1" "fs.protected_symlinks|1" "fs.protected_hardlinks|1" "fs.suid_dumpable|0"
  "net.ipv4.tcp_syncookies|1" "net.ipv4.conf.all.rp_filter|1" "net.ipv4.conf.all.accept_redirects|0"
  "net.ipv4.conf.all.send_redirects|0" "net.ipv4.conf.all.accept_source_route|0" "net.ipv6.conf.all.accept_redirects|0"
  "net.ipv4.icmp_echo_ignore_broadcasts|1"
)

# file|max mode
FILE_PERMS=( "/etc/passwd|644" "/etc/group|644" "/etc/shadow|640" "/etc/gshadow|640" "/etc/sudoers|440"
             "/etc/ssh/sshd_config|644" "/etc/crontab|644" )

section_hardening() {
  h2 "$(m s_hardening)"

  h3 "$(m h3_sysctl)"
  header "$(m h_key)" "$(m h_value)" "$(m h_recommended)" "$(m h_meaning)"
  local e key rec val bad=()
  for e in "${SYSCTL_CHECKS[@]}"; do
    IFS='|' read -r key rec <<<"$e"
    val="$(sysctl -n "$key" 2>/dev/null)" || continue
    row "$key" "$val" "$([[ $rec == 0 ]] && echo 0 || echo "≥ $rec")" "$(m "sysctl_$key")"
    if [[ "$val" =~ ^[0-9]+$ ]] && { { [[ $rec == 0 ]] && (( val != 0 )); } || { [[ $rec != 0 ]] && (( val < rec )); }; }; then
      bad+=("$key=$val")
    fi
  done
  row "net.ipv4.ip_forward" "$(sysctl -n net.ipv4.ip_forward 2>/dev/null)" "—" "$(m sysctl_net.ipv4.ip_forward)"
  [[ " ${bad[*]} " == *" kernel.randomize_va_space="* ]] && finding WARN f_aslr
  ((${#bad[@]})) && finding INFO f_sysctl "${bad[*]}"

  h3 "$(m h3_mac_files)"
  header "$(m h_item)" "$(m h_state)"
  local aa=0 se="" prof=""
  [[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" == Y ]] && aa=1
  (( aa )) && cf aa_enforce.txt && prof="$(cat "$C/aa_enforce.txt")"
  row "AppArmor" "$(yn "$aa")${prof:+ ($(m aa_profiles "$prof"))}"
  has getenforce && { se="$(getenforce 2>/dev/null)"; row "SELinux" "$se"; }
  (( aa )) || [[ "$se" == Enforcing ]] || finding WARN f_no_mac
  local f max perm own
  for e in "${FILE_PERMS[@]}"; do
    IFS='|' read -r f max <<<"$e"
    [[ -e "$f" ]] || continue
    perm="$(stat -c '%a' "$f")"; own="$(stat -c '%U:%G' "$f")"
    row "$f" "$own $perm"
    (( 8#$perm & ~8#$max & 8#777 )) && finding WARN f_perm_broad "$f" "$perm" "$max"
    [[ "$own" == root:* ]] || finding WARN f_not_root "$f" "$own"
  done
  for f in /etc/ssh/ssh_host_*_key; do
    [[ -e "$f" ]] || continue
    perm="$(stat -c '%a' "$f")"
    (( 8#$perm & 8#004 )) && finding CRIT f_hostkey_world "$f" "$perm"
  done
  local tmpopt; tmpopt="$(findmnt -no OPTIONS /tmp 2>/dev/null)"
  row "/tmp" "${tmpopt:-/}"
  local homes="" d dead=()   # /home/*: names only; a home on a share that does not answer is not touched
  if d="$(dead_share /home)"; then dead+=("$d")
  else
    for f in /home/*; do
      if d="$(dead_share "$f")"; then dead+=("$d"); continue; fi
      [[ -d "$f" ]] && perm="$(stat -c '%a' "$f")" && (( 8#$perm & 8#005 )) && homes+="${homes:+, }$f ($perm)"
    done
  fi
  row "$(m r_homes_open)" "${homes:-—}"
  [[ -n "$homes" ]] && finding INFO f_homes_open "$homes"
  if ((${#dead[@]})); then out ""; for d in "${dead[@]}"; do share_skip "$d"; done; fi

  h3 "$(m h3_world_writable)"
  local ww wd=()
  for d in /etc /usr/local /opt /srv /var/www; do share_skip "$d" in || wd+=("$d"); done
  ww="$( ((${#wd[@]})) && t 120 find "${wd[@]}" -xdev \( -type f -perm -0002 -o -type d -perm -0002 ! -perm -1000 \) -print 2>/dev/null | sort | head -n 30)"
  if [[ -n "$ww" ]]; then
    printf '%s\n' "$ww" | block
    finding WARN f_world_writable "$(grep -c . <<<"$ww")"
  else
    out "$(m none_in "${wd[*]}")"
  fi

  if needs_root nr_hardening; then
    h3 "$(m h3_suid)"
    local suid=() orphans=""
    mapfile -t suid < <(grep . "$C/suid.txt" 2>/dev/null)
    if ((${#suid[@]})) && has dpkg-query; then
      orphans="$(for f in "${suid[@]}"; do dpkg -S "$f" >/dev/null 2>&1 || dpkg -S "${f#/usr}" >/dev/null 2>&1 || echo "$f"; done)"
    fi
    out "$(m suid_count "${#suid[@]}")"
    if [[ -n "$orphans" ]]; then
      printf '%s\n' "$orphans" | block
      finding WARN f_suid_orphans "$(join_list <<<"$orphans")"
    else
      out "$(m suid_all_packaged)"
    fi

    h3 "$(m h3_stale_libs)"
    local stale
    stale="$(join_list < "$C/stale_libs.txt" 2>/dev/null)"
    if [[ -n "$stale" ]]; then block < "$C/stale_libs.txt"; finding WARN f_stale_libs "$stale"   # process names: anyone chooses them
    else out "$(m none)"; fi

    if cf dpkg_verify.txt; then
      h3 "$(m h3_dpkg_verify)"
      local changed bins
      changed="$(cat "$C/dpkg_verify.txt")"
      bins="$(grep -E '^/(usr/)?(s?bin|lib|lib64)/' <<<"$changed")"
      out "$(m modified_count "$(grep -c . <<<"$changed")")"
      if [[ -n "$bins" ]]; then
        printf '%s\n' "$bins" | head -n 30 | block
        finding WARN f_modified_bins "$(grep -c . <<<"$bins")"
      fi
    fi
  fi
}
