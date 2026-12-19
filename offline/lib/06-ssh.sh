# lib/06-ssh.sh — section 6: SSH configuration and keys.
# Part of srvsscanner.sh (sourced by it, runs as the calling user). No user-facing texts here: see lang/.

# --- 6. SSH -----------------------------------------------------------------------------------------

PRL=""   # effective PermitRootLogin (the most open one, when a Match block opens more)

# What these values let in: root_yes, root_key, empty, pw, kbd. A password counts only when it is enough alone:
# AuthenticationMethods "publickey,password" wants a key and then a password ("-" or nothing = any).
ssh_risks() {   # $1 PermitRootLogin $2 PermitEmptyPasswords $3 PasswordAuthentication $4 KbdInteractive… $5 UsePAM $6 AuthenticationMethods
  local r=" " l pwl=0 kbl=0 m="${6:-any}"; local -a lists
  case "$1" in yes) r+="root_yes " ;; without-password|prohibit-password) r+="root_key " ;; esac
  [[ "$2" == yes ]] && r+="empty "
  [[ "$m" == - ]] && m=any
  read -ra lists <<<"$m"
  for l in "${lists[@]}"; do   # each list is one way in, and it needs all its methods
    [[ "$l" == any ]] && { pwl=1; kbl=1; continue; }
    [[ ",$l," =~ ,(publickey|hostbased|gssapi-with-mic)(:[^,]*)?, ]] && continue
    [[ ",$l," == *,password,* ]] && pwl=1
    [[ ",$l," =~ ,keyboard-interactive(:[^,]*)?, ]] && kbl=1
  done
  [[ "$3" == yes ]] && (( pwl )) && r+="pw "
  [[ "$4" == yes && "$5" == yes ]] && (( kbl )) && r+="kbd "
  printf '%s' "$r"
}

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
      local emp pw kbd pam am g opened="" cond kv x v1 v2 v3 v4 v5
      emp="$(sv permitemptypasswords)"; pw="$(sv passwordauthentication)"; kbd="$(sv kbdinteractiveauthentication)"
      pam="$(sv usepam)"; am="$(awk '$1 == "authenticationmethods" { $1 = ""; sub(/^ /, ""); print; exit }' "$TMPD/sshd.txt")"
      g="$(ssh_risks "$PRL" "$emp" "$pw" "$kbd" "$pam" "$am")"
      [[ "$g" == *" root_yes "* ]] && finding CRIT f_root_login
      [[ "$g" == *" root_key "* ]] && finding WARN f_root_key "$PRL"
      [[ "$g" == *" empty "* ]] && finding CRIT f_empty_pw
      [[ "$g" == *" pw "* ]] && finding WARN f_ssh_pw
      [[ "$g" == *" kbd "* ]] && finding WARN f_ssh_kbd
      # Match blocks (sshd -T leaves them out): a condition's own values over the global ones; a finding only for
      # what it opens more than the global settings. The first value of a setting wins.
      if cf sshd_match.txt && [[ -s "$C/sshd_match.txt" ]]; then
        h3 "$(m h3_sshd_match)"
        header "$(m h_condition)" "$(m h_setting)" "$(m h_value)"
        awk -F'\t' '{ k = $2; sub(/ .*/, "", k) } !seen[$1, k]++' "$C/sshd_match.txt" > "$TMPD/sshd_match.txt"
        while IFS=$'\t' read -r cond kv; do row "$cond" "${kv%% *}" "${kv#* }"; done < "$TMPD/sshd_match.txt"
        while IFS=$'\t' read -r cond v1 v2 v3 v4 v5; do
          for x in $(ssh_risks "$v1" "$v2" "$v3" "$v4" "$pam" "$v5"); do
            [[ "$g" == *" $x "* || ( "$x" == root_key && "$g" == *" root_yes "* ) ]] && continue
            opened+=" $x"
            case "$x" in
              root_yes) finding CRIT f_root_login_m "$cond"; PRL=yes ;;
              root_key) finding WARN f_root_key_m "$cond" "$v1"; [[ "$PRL" == yes ]] || PRL="$v1" ;;
              empty) finding CRIT f_empty_pw_m "$cond" ;;
              pw) finding WARN f_ssh_pw_m "$cond" ;;
              kbd) finding WARN f_ssh_kbd_m "$cond" ;;
            esac
          done
        done < <(SSH_G="${PRL:--}"$'\t'"${emp:--}"$'\t'"${pw:--}"$'\t'"${kbd:--}"$'\t'"${am:--}" awk -F'\t' '
          BEGIN { n = split("permitrootlogin permitemptypasswords passwordauthentication kbdinteractiveauthentication authenticationmethods", K, " ")
                  split(ENVIRON["SSH_G"], G, "\t") }
          { k = $2; sub(/ .*/, "", k); v = $2; sub(/^[^ ]* */, "", v)
            if (!($1 in seen)) { seen[$1] = 1; o[++c] = $1 }
            if (v != "" && !(($1, k) in val)) val[$1, k] = v }
          END { for (i = 1; i <= c; i++) { l = o[i]
                  for (j = 1; j <= n; j++) l = l "\t" (((o[i], K[j]) in val) ? val[o[i], K[j]] : G[j])
                  print l } }' "$TMPD/sshd_match.txt")
      fi
      [[ "$PRL" == no ]] && finding OK f_root_off
      if [[ "$g$opened " != *" pw "* && "$g$opened " != *" kbd "* ]]; then
        if [[ -z "$am" || "$am" == any ]]; then finding OK f_ssh_keys_only; else finding OK f_ssh_key_needed "$am"; fi
      fi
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
  local name home f r bits rest type n entry d dead=()
  : > "$TMPD/keys.txt"
  ((${#DEAD_SHARES[@]})) && mapfile -t dead < <(getent passwd | cut -d: -f6 | while IFS= read -r home; do dead_share "$home"; done | sort -u)
  { if cf keys.txt; then cat "$C/keys.txt"; else
    while IFS=: read -r name _ _ _ _ home _; do
      dead_share "$home" > /dev/null && continue   # its share does not answer (a note under the table)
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
  if ((${#dead[@]})); then out ""; for d in "${dead[@]}"; do skipped sk_share_keys "$(md "$d")"; done; fi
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
