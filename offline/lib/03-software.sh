# lib/03-software.sh — section 3: software versions on the host.
# Part of srvsscanner.sh (sourced by it, runs as the calling user). No user-facing texts here: see lang/.

# --- 3. Software ------------------------------------------------------------------------------------

PROGRAMS=(   # program|version arguments
  "php|-v" "composer|--version" "python3|--version" "pip3|--version" "node|--version" "npm|--version"
  "java|-version" "go|version" "ruby|--version" "perl|-v"
  "docker|--version" "containerd|--version" "runc|--version"
  "nginx|-v" "apache2|-v" "httpd|-v" "caddy|version" "haproxy|-v"
  "psql|--version" "mysql|--version" "mariadb|--version" "redis-server|--version"
  "sshd|-V" "ssh|-V" "openssl|version" "gpg|--version"
  "git|--version" "curl|--version" "wget|--version" "rsync|--version" "rclone|version"
  "sudo|--version" "bash|--version" "systemctl|--version"
  "certbot|--version" "fail2ban-client|--version" "ufw|version" "nft|--version" "iptables|--version"
  "dotnet|--version" "rustc|--version" "deno|--version" "bun|--version"
  "mysqld|--version" "mariadbd|--version" "mongod|--version" "memcached|-V" "varnishd|-V"
  "lighttpd|-v" "traefik|version" "supervisord|--version"
  "postconf|-d mail_version" "exim4|-bV" "dovecot|--version" "named|-v" "smbd|--version"
  "vsftpd|-v" "proftpd|-v" "openvpn|--version" "wg|--version"
  "podman|--version" "k3s|--version" "helm|version --short" "lxd|--version" "kubectl|version --client"
  "7z|" "7zz|" "ollama|--version" "tailscale|version" "snap|version"
)

package_of() {   # "package version" from dpkg for a file (usrmerge: /bin ↔ /usr/bin)
  has dpkg-query || return 0
  local p="" r c
  r="$(readlink -f "$1")"
  for c in "$1" "$r" "${1#/usr}" "${r#/usr}"; do
    p="$(dpkg -S "$c" 2>/dev/null | head -n1 | cut -d: -f1)"
    [[ -n "$p" ]] && break
  done
  [[ -n "$p" && "$p" != *","* && "$p" != diversion* ]] || return 0
  printf '%s %s' "$p" "$(dpkg-query -W -f='${Version}' "$p" 2>/dev/null)"
}

section_software() {
  h2 "$(m s_software)"
  header "$(m h_program)" "$(m h_version)" "$(m h_path)" "$(m h_package)"
  local e name args path ver pkg manual=()
  for e in "${PROGRAMS[@]}"; do
    name="${e%%|*}"; args="${e#*|}"
    path="$(command -v "$name" 2>/dev/null)" && [[ "$path" == /* ]] || continue
    # From "/": a go.mod or rust-toolchain file where the scan was started would make go / rustup download a
    # toolchain. The variables keep them (and dotnet's telemetry) off the network anyway.
    # shellcheck disable=SC2086
    ver="$(cd / && GOTOOLCHAIN=local RUSTUP_AUTO_INSTALL=0 DOTNET_CLI_TELEMETRY_OPTOUT=1 COMPOSER_ALLOW_SUPERUSER=1 \
      t 10 "$path" $args 2>&1 | version_of)"
    pkg="$(package_of "$path")"
    if [[ -z "$pkg" ]]; then
      if [[ "$path" == /snap/* ]]; then pkg="snap"; else pkg="$(m not_apt)"; manual+=("$name"); fi
    fi
    row "$name" "$ver" "$path" "$pkg"
  done
  ((${#manual[@]})) && finding INFO f_manual "$(printf '%s\n' "${manual[@]}" | join_list)"

  local py; py="$(ls -d /usr/local/lib/python3*/dist-packages/*.dist-info 2>/dev/null | sed -E 's#.*/##; s#\.dist-info$##' | sort)"
  if [[ -n "$py" ]]; then
    h3 "$(m h3_pip)"
    printf '%s\n' "$py" | block
    finding INFO f_pip "$(grep -c . <<<"$py")"
  fi
  local d v npm=""
  for d in /usr/local/lib/node_modules/* /usr/local/lib/node_modules/@*/* /usr/lib/node_modules/* /usr/lib/node_modules/@*/*; do
    [[ -f "$d/package.json" ]] || continue
    v="$(sed -nE 's/^[[:space:]]*"version":[[:space:]]*"([^"]+)".*/\1/p' "$d/package.json" | head -n1)"
    npm+="${d#*node_modules/} $v"$'\n'
  done
  [[ -n "$npm" ]] && { h3 "$(m h3_npm)"; printf '%s' "$npm" | sort -u | block; }
  if has snap; then
    local snaps; snaps="$(t 15 snap list 2>/dev/null)"
    if [[ -n "$snaps" ]]; then
      out ""; out "$(m snap_count "$(( $(grep -c . <<<"$snaps") - 1 ))")"
      appx ""; appx "### Snap"; appx ""; printf '%s\n' "$snaps" | block_to "$APPENDIX"
    fi
  fi
  if has flatpak; then
    local fp; fp="$(t 15 flatpak list --columns=application,version 2>/dev/null)"
    [[ -n "$fp" ]] && { appx ""; appx "### Flatpak"; appx ""; printf '%s\n' "$fp" | block_to "$APPENDIX"; }
  fi
}
