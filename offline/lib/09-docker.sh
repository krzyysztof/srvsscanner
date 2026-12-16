# lib/09-docker.sh — section 9: Docker engine, containers, images.
# Part of srvsscanner.sh (sourced by it, runs as the calling user). No user-facing texts here: see lang/.

# --- 9. Docker --------------------------------------------------------------------------------------

# Whitelisted docker inspect fields — no Env and no Cmd/Args (that is where passwords live).
# Values an IMAGE chooses (USER, VOLUME paths, labels) may contain "|" or a newline: either would shift the fields after
# them (privileged, network, mounts) and hide findings. Docker's own template turns both into "?" before bash splits.
tpl_safe() { printf '{{join (split (join (split %s "|") "?") "\\n") "?"}}' "$1"; }
CONTAINER_TPL='{{.Name}}|{{.Config.Image}}|{{.Image}}|{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}'\
'|{{.RestartCount}}|{{.State.OOMKilled}}|{{.HostConfig.RestartPolicy.Name}}|'"$(tpl_safe .Config.User)"\
'|{{.HostConfig.Privileged}}|{{.HostConfig.NetworkMode}}|{{.HostConfig.Memory}}|{{range .HostConfig.CapAdd}}{{.}} {{end}}'\
'|{{range .HostConfig.SecurityOpt}}'"$(tpl_safe .)"' {{end}}|{{range $p, $b := .HostConfig.PortBindings}}{{range $b}}{{.HostIp}}:{{.HostPort}}->{{$p}} {{end}}{{end}}'\
'|{{range .Mounts}}'"$(tpl_safe .Source)->$(tpl_safe .Destination)"'({{if .RW}}rw{{else}}ro{{end}}) {{end}}'\
'|'"$(tpl_safe '(index .Config.Labels "com.docker.compose.project")')|$(tpl_safe '(index .Config.Labels "com.docker.compose.service")')"'|{{.Id}}'

# Probe run inside a container (sh): base OS and runtime versions. Read-only.
PROBE='. /etc/os-release 2>/dev/null; echo "system|${PRETTY_NAME:-?}|${ID:-}|${VERSION_ID:-}"
for b in php php-fpm node python3 python nginx httpd apache2 postgres psql redis-server mysqld mariadbd mongod java ollama openssl; do
  command -v "$b" >/dev/null 2>&1 || continue
  case "$b" in
    php) v=$(php -r "echo PHP_VERSION;" 2>/dev/null) ;;
    php-fpm|nginx|httpd|apache2) v=$("$b" -v 2>&1 | head -n 1) ;;
    node) v=$(node --version 2>/dev/null) ;;
    java) v=$(java -version 2>&1 | head -n 1) ;;
    ollama) v=$(ollama --version 2>&1 | grep -i version | tail -n 1) ;;
    openssl) v=$(openssl version 2>/dev/null) ;;
    *) v=$("$b" --version 2>&1 | head -n 1) ;;
  esac
  echo "$b|$v"
done'

# Container packages: dpkg (source package — as used by vulnerability databases) or apk.
PROBE_PACKAGES='if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f="\${db:Status-Abbrev}|\${source:Package}|\${source:Version}|\${Package}|\${Version}\n" 2>/dev/null | grep "^ii"; elif command -v apk >/dev/null 2>&1; then apk info -v 2>/dev/null | sed "s/^/apk|/"; fi'

# apk packages → inventory lines. The ecosystem comes from the container's os-release, which the image chooses: it is
# passed to awk as data (-v), never pasted into a program (GNU sed's "e" flag would run it as a command on the host).
apk_inventory() {   # ECO CONTAINER < "apk|name-version-rN" lines
  awk -F'|' -v e="$1" -v g="container $2" '$1 == "apk" && match($2, /-[0-9][^-]*-r[0-9]+$/) && RSTART > 1 {
    print e "|" substr($2, 1, RSTART - 1) "|" substr($2, RSTART + 1) "|" g }'
}

# Whitelisted PHP settings (not php -i — it prints environment variables).
PHP_INI='foreach (["expose_php","display_errors","log_errors","allow_url_fopen","allow_url_include","memory_limit","max_execution_time","upload_max_filesize","post_max_size","disable_functions","open_basedir","opcache.enable","session.cookie_secure","session.cookie_httponly","default_socket_timeout"] as $k) { $v = ini_get($k); echo $k, "|", ($v === false ? "-" : ($v === "" ? "\"\"" : $v)), PHP_EOL; }'

section_docker() {
  h2 "$(m s_docker)"
  if ! has docker; then out "$(m no_docker)"; return; fi
  local info
  info="$(t 20 docker info --format '{{.ServerVersion}}|{{.Driver}}|{{.DockerRootDir}}|{{.LiveRestoreEnabled}}|{{.CgroupVersion}}|{{.Containers}}|{{.ContainersRunning}}|{{.ContainersStopped}}|{{.Images}}|{{json .SecurityOptions}}' 2>/dev/null)"
  if [[ -z "$info" ]]; then skipped sk_docker_access; return; fi
  local ver drv dir live cgv c_all c_run c_stop imgs sec
  IFS='|' read -r ver drv dir live cgv c_all c_run c_stop imgs sec <<<"$info"
  sec="$(tr -d '[]"' <<<"$sec" | sed -E 's/,name=/, /g; s/^name=//')"
  header "$(m h_item)" "$(m h_value)"
  row "Engine" "$ver"
  row "Compose" "$(t 10 docker compose version --short 2>/dev/null)"
  row "Driver / cgroup" "$drv / v$cgv"
  row "Data root" "$dir"
  row "$(m r_containers)" "$(m containers_fmt "$c_all" "$c_run" "$c_stop")"
  row "$(m r_images)" "$imgs"
  row "Security options" "$sec"
  row "live-restore" "$live"
  [[ "$sec" == *rootless* ]] && finding OK f_rootless
  if [[ -S /var/run/docker.sock ]]; then
    local sock; sock="$(stat -c '%U:%G %a' /var/run/docker.sock)"
    row "docker.sock" "$sock"
    (( 8#${sock##* } & 8#006 )) && finding CRIT f_sock_world "$sock"
  fi
  [[ -n "$(docker_tcp_hosts)" ]] && finding CRIT f_docker_tcp_cfg   # "hosts" / -H only: log drivers also use tcp://
  [[ -r /etc/docker/daemon.json ]] && { h3 "daemon.json"; block < /etc/docker/daemon.json; }
  h3 "Compose"
  t 15 docker compose ls -a 2>/dev/null | block

  local ids=()
  mapfile -t ids < <(t 15 docker ps -aq --no-trunc 2>/dev/null)
  : > "$TMPD/containers.txt"; : > "$TMPD/containers-state.txt"
  ((${#ids[@]})) && t 30 docker inspect --format "$CONTAINER_TPL" "${ids[@]}" > "$TMPD/containers.txt" 2>/dev/null
  h3 "$(m h3_containers)"
  if [[ ! -s "$TMPD/containers.txt" ]]; then
    if ((${#ids[@]})); then skipped sk_docker_inspect "${#ids[@]}"; else out "$(m none)"; fi   # never "none" by mistake
  else
    header "$(m h_container)" "$(m h_image)" "$(m h_state)" "$(m h_restarts)" "$(m h_user)" "$(m h_ports)" "$(m h_ram_limit)" "Compose"
    local name image image_id state health restarts oom policy user priv net mem caps secopt ports mounts project service id e
    local public no_limit=() details=""
    while IFS='|' read -r name image image_id state health restarts oom policy user priv net mem caps secopt ports mounts project service id; do
      name="${name#/}"
      ports="$(sed -E 's/(^| ):([0-9])/\10.0.0.0:\2/g; s/^ +//; s/ +$//' <<<"$ports")"   # empty HostIp = all interfaces
      row "$name" "$image" "$state${health:+ ($health)}" "$restarts" "${user:-root}" "${ports:-—}" \
        "$([[ "$mem" == 0 ]] && echo "—" || human "$mem")" "${project:+$project/$service}"
      details+="$(md "- **$name**: restart $policy; network $net; privileged $priv; cap_add ${caps:-—}; security_opt ${secopt:-—}; mounts: ${mounts:-—}")"$'\n'   # the image chooses VOLUME paths
      printf '%s|%s|%s\n' "$id" "$name" "$state" >> "$TMPD/containers-state.txt"
      public=""
      for e in $ports; do case "$e" in 0.0.0.0:*|:::*|"[::]":*) public+="$e " ;; esac; done
      [[ -n "$public" ]] && finding WARN f_c_public "$name" "${public% }"
      [[ "$priv" == true ]] && finding CRIT f_c_priv "$name"
      [[ "$mounts" == *"/docker.sock->"* ]] && finding CRIT f_c_sock "$name"
      [[ " $mounts" == *" /->"* ]] && finding CRIT f_c_rootfs "$name"
      [[ "$net" == host ]] && finding WARN f_c_hostnet "$name"
      [[ "$caps" =~ (SYS_ADMIN|ALL|NET_ADMIN|SYS_PTRACE|SYS_MODULE) ]] && finding WARN f_c_caps "$name" "${caps% }"
      [[ "$secopt" == *unconfined* ]] && finding WARN f_c_unconfined "$name" "${secopt% }"
      [[ "$oom" == true ]] && finding WARN f_c_oom "$name"
      [[ "$health" == unhealthy ]] && finding WARN f_c_unhealthy "$name"
      [[ "$state" == restarting ]] && finding WARN f_c_restarting "$name"
      [[ "$restarts" =~ ^[0-9]+$ ]] && (( restarts > 5 )) && finding WARN f_c_restarts "$name" "$restarts"
      [[ "$state" == running && "$mem" == 0 ]] && no_limit+=("$name")
    done < "$TMPD/containers.txt"
    ((${#no_limit[@]})) && finding INFO f_c_no_limit "$(printf '%s\n' "${no_limit[@]}" | join_list)"
    h3 "$(m h3_container_details)"
    printf '%s' "$details" | sed '/^$/d' >> "$BODY"
    section_docker_inside
  fi
  section_docker_images
}

section_docker_inside() {
  if ((NO_CONTAINERS)); then skipped sk_no_containers; return; fi
  h3 "$(m h3_inside)"
  out "_$(m note_php_cli)_"
  local id name state res k v r1 r2 eco procs mods pkgs
  while IFS='|' read -r id name state; do
    [[ "$state" == running ]] || continue
    out ""; out "**$name**"; out ""
    res="$(t 30 docker exec "$id" sh -c "$PROBE" 2>/dev/null)"
    [[ -n "$res" ]] || { out "$(m no_shell)"; continue; }
    header "$(m h_item)" "$(m h_value)"
    eco=""
    while IFS='|' read -r k v r1 r2; do
      if [[ "$k" == system ]]; then row "$(m r_base_os)" "$v"; eco="$(os_ecosystem "$r1" "$r2" "$v")"
      else row "$k" "$v"; fi
    done <<<"$res"
    procs="$(t 15 docker top "$id" -eo pid,user,comm 2>/dev/null | awk 'NR > 1 { print $2 " → " $3 }' | sort -u | join_list)"
    row "$(m r_processes)" "$procs"
    if grep -q '^php|' <<<"$res"; then
      mods="$(t 20 docker exec "$id" php -m 2>/dev/null | grep -vE '^\[|^$' | sort -u | paste -sd' ')"
      row "PHP modules" "$mods"
      while IFS='|' read -r k v; do
        [[ -n "$k" ]] || continue
        row "PHP $k" "$v"
        [[ "$k" == allow_url_include && "$v" =~ ^(1|On|on)$ ]] && finding CRIT f_php_include "$name"
        [[ "$k" == expose_php && "$v" =~ ^(1|On|on)$ ]] && finding INFO f_php_expose "$name"
      done < <(t 20 docker exec "$id" php -r "$PHP_INI" 2>/dev/null)
    fi
    pkgs="$(t 60 docker exec "$id" sh -c "$PROBE_PACKAGES" 2>/dev/null)"
    if [[ -n "$pkgs" ]]; then
      row "$(m r_sys_packages)" "$(m see_appx "$(grep -c . <<<"$pkgs")")"
      appx ""; appx "### $(m appx_packages_of "$name")"; appx ""
      if [[ "$pkgs" == apk\|* ]]; then
        cut -d'|' -f2 <<<"$pkgs" | sort | block_to "$APPENDIX"
        [[ -n "$eco" ]] && apk_inventory "$eco" "$name" <<<"$pkgs" >> "$INVENTORY"
      else
        awk -F'|' '{ print $4 " " $5 }' <<<"$pkgs" | sort | block_to "$APPENDIX"
        [[ -n "$eco" ]] && awk -F'|' -v e="$eco" -v g="container $name" '{ print e "|" $2 "|" $3 "|" g }' <<<"$pkgs" | sort -u >> "$INVENTORY"
      fi
    fi
  done < "$TMPD/containers-state.txt"
}

section_docker_images() {
  h3 "$(m h3_images)"
  local imgs=()
  mapfile -t imgs < <(t 15 docker image ls -q --no-trunc 2>/dev/null | sort -u)
  ((${#imgs[@]})) || { out "$(m none)"; return; }
  t 30 docker image inspect --format '{{.Id}}|{{range .RepoTags}}{{.}} {{end}}|{{range .RepoDigests}}{{.}} {{end}}|{{.Created}}|{{.Size}}' \
    "${imgs[@]}" > "$TMPD/images.txt" 2>/dev/null
  header "$(m h_image)" "ID" "$(m h_created)" "$(m h_age_days)" "$(m h_size)" "$(m h_in_use)" "Digest"
  local id tags digests created size age used dig dangling=0 unused=0
  while IFS='|' read -r id tags digests created size; do
    tags="${tags% }"; digests="${digests% }"
    used=0; grep -q "|$id|" "$TMPD/containers.txt" 2>/dev/null && used=1
    [[ -z "$tags" ]] && dangling=$((dangling + 1))
    (( used )) || unused=$((unused + 1))
    age=""; [[ "$created" =~ ^(19[0-9][0-9]|0001)- ]] || age="$(days_since "$created")"   # reproducible builds: 1970/1980, Go zero time: 0001
    dig="${digests%% *}"; dig="${dig##*@}"
    row "${tags:-<untagged>}" "$(cut -c1-12 <<<"${id#sha256:}")" "${created%%T*}" "${age:-?}" "$(human "$size")" "$(yn "$used")" "${dig:0:19}"
    (( used )) || continue
    [[ -n "$age" ]] && (( age > IMAGE_MAX_DAYS )) && finding WARN f_img_old "${tags:-${id:7:12}}" "$age"
    [[ -n "$digests" && " $tags" == *":latest"* ]] && finding WARN f_img_latest "$tags"
  done < "$TMPD/images.txt"
  (( dangling > 0 )) && finding INFO f_img_dangling "$dangling"
  (( unused > dangling )) && finding INFO f_img_unused "$((unused - dangling))"

  h3 "$(m h3_networks)"
  header "$(m h_network)" "Driver" "$(m h_internal)" "$(m h3_containers)"
  local n d i c
  t 15 docker network inspect --format '{{.Name}}|{{.Driver}}|{{.Internal}}|{{len .Containers}}' $(t 10 docker network ls -q 2>/dev/null) 2>/dev/null \
    | sort | while IFS='|' read -r n d i c; do row "$n" "$d" "$(yn "$i")" "$c"; done
  local vols; vols="$(t 15 docker volume ls -q 2>/dev/null | sort)"
  out ""; out "$(m volumes_fmt "$(grep -c . <<<"$vols")" "$(join_list <<<"$vols")")"
}
