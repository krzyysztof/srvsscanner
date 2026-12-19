# lib/05-network.sh — section 5: listening ports and firewall.
# Part of srvsscanner.sh (sourced by it, runs as the calling user). No user-facing texts here: see lang/.

# --- 5. Network & firewall --------------------------------------------------------------------------

detect_ssh_ports() {
  local bin p=""
  bin="$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)"
  cf sshd.txt && cp "$C/sshd.txt" "$TMPD/sshd.txt"
  [[ -x "$bin" || -s "$TMPD/sshd.txt" ]] || return 0
  [[ -s "$TMPD/sshd.txt" ]] && p="$(awk '$1 == "port" { print $2 }' "$TMPD/sshd.txt" | paste -sd' ')"
  [[ -n "$p" ]] || p="$(grep -hsiE '^[[:space:]]*Port[[:space:]]+[0-9]+' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf | awk '{ print $2 }' | head -n1)"
  SSH_PORTS="${p:-22}"
}

expected_port() { [[ " $SSH_PORTS 80 443 " == *" $1 "* ]]; }
# services that should almost never be public (databases, caches, internal APIs)
risky_port() {
  case "$1" in
    3306) echo "MySQL/MariaDB" ;; 5432) echo "PostgreSQL" ;; 6379) echo "Redis" ;; 11211) echo "Memcached" ;;
    27017) echo "MongoDB" ;; 9200|9300) echo "Elasticsearch" ;; 5984) echo "CouchDB" ;; 8086) echo "InfluxDB" ;;
    2379) echo "etcd" ;; 11434) echo "Ollama" ;; 9000) echo "PHP-FPM/MinIO" ;; 33060) echo "MySQL X Protocol" ;; *) return 1 ;;
  esac
}

# How ufw treats incoming TCP to PORT, from "ufw status verbose" (root data). Rules: To, Action, From, as in
#   3306/tcp                   ALLOW IN    10.0.0.0/8
#   80,443/tcp (Nginx Full)    ALLOW IN    Anywhere (v6)
#   6379 on eth1               ALLOW IN    Anywhere
# Prints "any" (an ALLOW or LIMIT from anywhere covers it), "from|SOURCES" (only from these), "blocked" (deny by
# default, nothing lets it in), or nothing: not known (ufw off, allow by default). When in doubt it counts as open: a
# rule to one address of the host counts for all, a name without ports (ufw status without verbose) for every port.
UFW_ACCESS='
function covers(spec, port,   p, n, i, it, a) {
  if (spec == "") return 1
  p = spec; if (sub(/\/udp$/, "", p)) return 0
  sub(/\/tcp$/, "", p); n = split(p, it, ",")
  for (i = 1; i <= n; i++)
    if (split(it[i], a, ":") == 2) { if (port >= a[1] + 0 && port <= a[2] + 0) return 1 }
    else if (it[i] + 0 == port) return 1
  return 0
}
function trim(s) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", s); return s }
/^Status: / { active = ($2 == "active") }
/^Default: / { deny = ($0 ~ /(deny|reject) \(incoming\)/) }
match($0, / (ALLOW|LIMIT|DENY|REJECT)( (IN|OUT|FWD))?( |$)/) {
  act = substr($0, RSTART + 1, RLENGTH - 1); to = substr($0, 1, RSTART - 1); from = substr($0, RSTART + RLENGTH)
  if (act !~ /^(ALLOW|LIMIT)/ || act ~ /(OUT|FWD)/) next
  gsub(/ \([^()]*(\([^()]*\))?[^()]*\)/, "", to); sub(/[[:space:]]#.*$/, "", from); gsub(/ \(v6\)/, "", from)
  ifc = ""; if (match(to, / on [^ ]+/)) { ifc = substr(to, RSTART + 4, RLENGTH - 4); to = substr(to, 1, RSTART - 1) }
  n = split(trim(to), w, " "); spec = (n && w[n] ~ /^[0-9][0-9,:]*(\/(tcp|udp))?$/) ? w[n] : ""
  if (!covers(spec, port + 0)) next
  from = trim(from)
  if (from == "Anywhere" && ifc == "") { any = 1; next }
  s = from (ifc == "" ? "" : " on " ifc)
  if (!(s in seen)) { seen[s] = 1; list = list (list == "" ? "" : ", ") s }
}
END { if (!active || !deny) exit; if (any) print "any"; else if (list != "") print "from|" list; else print "blocked" }'
ufw_access() { cf ufw.txt && awk -v port="$1" "$UFW_ACCESS" "$C/ufw.txt"; }   # PORT → as UFW_ACCESS

addr_scope() {   # listening address as ss prints it → all | local | private | multicast | public
  local a="${1#\[}"; a="${a%%]*}"; a="${a%%\%*}"
  [[ "${a,,}" == ::ffff:*.*.*.* ]] && a="${a:7}"   # IPv4 on an IPv6 socket (often Java): [::ffff:127.0.0.1]
  case "$a" in
    0.0.0.0|\*|::) echo all ;;
    127.*|::1) echo local ;;
    22[4-9].*|23[0-9].*|[fF][fF][0-9a-fA-F][0-9a-fA-F]:*) echo multicast ;;                # group addresses, not a host's own
    10.*|192.168.*|169.254.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) echo private ;;
    100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) echo private ;;          # shared range, e.g. Tailscale
    [fF][cCdD][0-9a-fA-F][0-9a-fA-F]:*|[fF][eE][89aAbB][0-9a-fA-F]:*) echo private ;;      # IPv6 unique local, link-local
    *) echo public ;;
  esac
}

# Where the Docker daemon serves its API over TCP: "hosts" in daemon.json, -H / --host in the service files and in
# the running unit. Other tcp:// addresses there are not the API (log drivers: syslog-address, gelf, fluentd).
# Also used by section 9.
docker_tcp_hosts() {   # [FILES…] → one tcp://… per line
  local f opt="(^|[[:space:]\"'=])(-H|--host)(=|[[:space:]]*)[\"']?tcp://[^\"'[:space:],;]*"
  {
    if (($# == 0)); then
      set -- /etc/docker/daemon.json /var/snap/docker/current/config/daemon.json /etc/default/docker \
        /lib/systemd/system/docker.service /usr/lib/systemd/system/docker.service /etc/systemd/system/docker.service \
        /etc/systemd/system/docker.service.d/*.conf
      systemctl show docker -p ExecStart --value 2>/dev/null | grep -oE "$opt"
    fi
    for f in "$@"; do
      [[ -f "$f" && -r "$f" ]] || continue
      if [[ "$f" == *.json ]]; then tr '\n' ' ' < "$f" | grep -oE '"hosts"[[:space:]]*:[[:space:]]*\[[^]]*'   # JSON: may span lines
      else grep -vE '^[[:space:]]*#' "$f" | grep -oE "$opt"; fi
    done
  } | grep -oE "tcp://[^\"'[:space:],;]*"
}

# TCP ports of the Docker API. Other dockerd ports (metrics, Swarm 2377/7946) are not the API.
docker_api_ports() { docker_tcp_hosts "$@" | sed -nE 's#.*:([0-9]+)/?$#\1#p' | sort -u | paste -sd' '; }

section_network() {
  h2 "$(m s_network)"
  if has ss; then
    h3 "$(m h3_ports)"
    [[ -n "$C" ]] || { out "_$(m note_ports_nosudo)_"; out ""; }
    header "$(m h_protocol)" "$(m h_address)" "Port" "$(m h_process)" "$(m h_scope)"
    local proto loc proc addr port scope svc sfx api acc
    local -A seen=()
    api=" $(docker_api_ports) "
    while read -r proto loc proc; do
      addr="${loc%:*}"; port="${loc##*:}"; proc="${proc//|/?}"   # the name is chosen by whoever starts it: "|" would shift the columns
      printf '%s|%s|%s|%s|%s\n' "$proto" "$addr" "$port" "$proc" "$(addr_scope "$addr")"
    done < <({ if cf ss.txt; then cat "$C/ss.txt"; else ss -H -tulpn 2>/dev/null; fi; } | awk '{ p = ""; if (match($0, /users:\(\("[^"]+"/)) p = substr($0, RSTART + 9, RLENGTH - 10); print $1, $5, p }') \
      | sort -t'|' -k3,3n -k1,1 -k2,2 -u > "$TMPD/ports.txt"
    while IFS='|' read -r proto addr port proc scope; do
      row "$proto" "$addr" "$port" "$proc" "$(m "scope_$scope")"
      [[ -n "${seen[$proto/$port]:-}" ]] && continue
      sfx=""; [[ "$scope" == public ]] && sfx=_pub   # a public address is reachable like all interfaces
      if [[ "$port" == 2375 || "$port" == 2376 ]] || [[ "$proc" == dockerd && "$api" == *" $port "* ]]; then
        seen[$proto/$port]=1; finding CRIT f_docker_tcp "$addr:$port"
      elif [[ "$scope" == all || "$scope" == public ]] && [[ "$proto" == tcp ]] && ! expected_port "$port"; then
        seen[$proto/$port]=1
        acc=""; [[ "$proc" == docker-proxy ]] || acc="$(ufw_access "$port")"   # Docker publishes around ufw
        if svc="$(risky_port "$port")"; then
          case "$acc" in
            blocked) finding WARN "f_risky_ufw$sfx" "$svc" "$port" ;;
            from\|*) finding WARN "f_risky_from$sfx" "$svc" "$port" "${acc#from|}" ;;
            *)       finding CRIT "f_risky_port$sfx" "$svc" "$port" ;;
          esac
        elif [[ "$proc" == docker-proxy ]]; then finding WARN f_container_port "$port"
        else
          case "$acc" in   # another port: only a note when ufw keeps it closed, or open to some addresses only
            blocked) finding INFO "f_open_port_ufw$sfx" "$port" "${proc:-?}" ;;
            from\|*) finding INFO "f_open_port_from$sfx" "$port" "${proc:-?}" "${acc#from|}" ;;
            *)       finding WARN "f_open_port$sfx" "$port" "${proc:-?}" ;;
          esac
        fi
      elif [[ "$scope" == all || "$scope" == public ]] && [[ "$proto" == udp && "$port" != 68 && "$port" != 546 ]]; then
        seen[$proto/$port]=1; finding INFO "f_open_udp$sfx" "$port" "${proc:-?}"
      fi
    done < "$TMPD/ports.txt"
  else
    skipped sk_no_ss
  fi

  h3 "$(m h3_firewall)"
  header "$(m h_item)" "$(m h_state)"
  local ufw_state="" ufw_def="" nft_n="" ipt_n="" in_n=""
  if [[ -x /usr/sbin/ufw ]] || has ufw; then
    if cf ufw.txt; then
      cp "$C/ufw.txt" "$TMPD/ufw.txt"
      ufw_state="$(sed -nE 's/^Status: //p' "$TMPD/ufw.txt")"; ufw_def="$(sed -nE 's/^Default: //p' "$TMPD/ufw.txt")"
      row "ufw" "${ufw_state:-?}"; row "$(m r_ufw_default)" "${ufw_def:-?}"
    else
      if grep -qs '^ENABLED=yes' /etc/ufw/ufw.conf; then ufw_state="active"; else ufw_state="inactive"; fi
      row "ufw" "$(m ufw_from_conf "$ufw_state")"
    fi
  else
    row "ufw" "$(m missing)"
  fi
  if [[ -n "$C" ]]; then
    nft_n="$(cat "$C/nft_lines.txt" 2>/dev/null)"; ipt_n="$(cat "$C/ipt_rules.txt" 2>/dev/null)"
    in_n="$(cat "$C/input_filter.txt" 2>/dev/null)"
    row "$(m r_nft)" "${nft_n:-—}"; row "$(m r_iptables)" "${ipt_n:-—}"; row "$(m r_input_filter)" "${in_n:-—}"
  fi
  if [[ "$ufw_state" == active* ]]; then
    finding OK f_ufw_on
    [[ -n "$ufw_def" && "$ufw_def" != *"deny (incoming)"* && "$ufw_def" != *"reject (incoming)"* ]] && finding WARN f_ufw_allow "$ufw_def"
  elif [[ "$in_n" =~ ^[0-9]+$ ]] && (( in_n > 0 )); then
    finding INFO f_input_rules   # only rules on incoming traffic count: Docker's many rules do not protect the host
  elif [[ -z "$C" ]]; then
    out ""; needs_root nr_fw_rules   # nftables/iptables rules are root-only: no claim either way
  else
    finding WARN f_no_firewall   # a provider firewall (outside the server) is out of sight: the text says so
  fi
  [[ -s "$TMPD/ufw.txt" ]] && { out ""; out "$(m ufw_rules):"; out ""; block < "$TMPD/ufw.txt"; }
  return 0
}
