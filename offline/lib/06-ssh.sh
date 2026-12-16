# lib/06-ssh.sh — section 6: SSH configuration and keys.
# Part of srvsscanner.sh (sourced by it, runs as the calling user). No user-facing texts here: see lang/.

# --- 6. SSH -----------------------------------------------------------------------------------------

PRL=""   # effective PermitRootLogin

section_ssh() {
  h2 "$(m s_ssh)"
  local bin; bin="$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)"
  if [[ ! -x "$bin" && ! -s "$TMPD/sshd.txt" ]]; then out "$(m no_sshd)"; return; fi
  out "$(m ssh_version "$(t 5 ssh -V 2>&1 | head -n1)" "$(package_of "$bin")")"
  out ""
  out "$(m ssh_dropins "$(ls -1 /etc/ssh/sshd_config.d/ 2>/dev/null | join_list)")"

  if needs_root nr_sshd; then
    if [[ ! -s "$TMPD/sshd.txt" ]]; then
      finding WARN f_sshd_t_fail
    else
      h3 "$(m h3_sshd_t)"
      header "$(m h_setting)" "$(m h_value)"
      local k v
      for k in port listenaddress permitrootlogin passwordauthentication kbdinteractiveauthentication \
               pubkeyauthentication permitemptypasswords usepam authenticationmethods allowusers allowgroups \
               denyusers denygroups maxauthtries logingracetime x11forwarding allowtcpforwarding allowagentforwarding; do
        v="$(awk -v k="$k" '$1 == k { $1 = ""; sub(/^ /, ""); print }' "$TMPD/sshd.txt" | paste -sd' ')"
        row "$k" "$v"
      done
      sv() { awk -v k="$1" '$1 == k { print $2; exit }' "$TMPD/sshd.txt"; }
      PRL="$(sv permitrootlogin)"
      case "$PRL" in
        yes) finding CRIT f_root_login ;;
        without-password|prohibit-password) finding WARN f_root_key "$PRL" ;;
        no) finding OK f_root_off ;;
      esac
      [[ "$(sv permitemptypasswords)" == yes ]] && finding CRIT f_empty_pw
      local pw kbd
      pw="$(sv passwordauthentication)"; kbd="$(sv kbdinteractiveauthentication)"
      [[ "$pw" == yes ]] && finding WARN f_ssh_pw
      [[ "$kbd" == yes && "$(sv usepam)" == yes ]] && finding WARN f_ssh_kbd
      [[ "$pw" == no && "$kbd" != yes ]] && finding OK f_ssh_keys_only
      [[ -z "$(sv allowusers)$(sv allowgroups)" ]] && finding INFO f_no_allowusers
      v="$(sv maxauthtries)"; [[ "$v" =~ ^[0-9]+$ ]] && (( v > 6 )) && finding INFO f_maxauthtries "$v"
      [[ "$(sv x11forwarding)" == yes ]] && finding INFO f_x11
      local weak
      weak="$(for k in ciphers macs kexalgorithms; do sv "$k" | tr ',' '\n'; done \
        | grep -E -- '-cbc$|arcfour|3des|hmac-md5|-96$|diffie-hellman-group1-|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1' | join_list)"
      [[ -n "$weak" ]] && finding WARN f_weak_algos "$weak"
      unset -f sv
    fi
  fi

  h3 "$(m h3_authkeys)"
  [[ -n "$C" ]] || out "_$(m note_keys_nosudo)_"
  header "$(m h_account)" "$(m h_type)" "$(m h_bits)" "$(m h_count)"
  local name home f r bits rest type n entry
  : > "$TMPD/keys.txt"
  { if cf keys.txt; then cat "$C/keys.txt"; else
    while IFS=: read -r name _ _ _ _ home _; do
      for f in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
        # another account's file: it may be a named pipe or a link to a device — normal files only, with a time limit
        r="$(readlink -f -- "$f")" && [[ -f "$r" && -r "$r" && "$r" != /proc/* && "$r" != /sys/* ]] || continue
        t 10 ssh-keygen -lf "$r" 2>/dev/null | while read -r bits _ rest; do type="${rest##*(}"; echo "$name|${type%)}|$bits"; done
      done
    done < <(getent passwd); fi; } | sort | uniq -c | while read -r n entry; do
    IFS='|' read -r name type bits <<<"$entry"
    row "$name" "$type" "$bits" "$n"
    echo "$entry" >> "$TMPD/keys.txt"
  done
  while IFS='|' read -r name type bits; do
    [[ "$type" == DSA ]] && finding WARN f_key_dsa "$name"
    [[ "$type" == RSA ]] && (( bits < 2048 )) && finding WARN f_key_rsa "$name" "$bits"
    [[ "$name" == root && "$PRL" == no ]] && finding INFO f_root_keys
  done < <(sort -u -t'|' -k1,2 "$TMPD/keys.txt")

  if cf ssh_fails.txt; then
    local fails; fails="$(cat "$C/ssh_fails.txt")"
    out ""; out "$(m ssh_fails "${fails:-?}")"
    [[ "${fails:-0}" -gt 0 ]] && finding INFO f_ssh_fails "$fails"
  fi
}
