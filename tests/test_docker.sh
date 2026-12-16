#!/usr/bin/env bash
# tests/test_docker.sh — lib/09-docker.sh against a fake docker CLI (tests/fixtures/docker).
# The fake answers any request for environment variables with a secret — it must never reach the report.
set -uo pipefail
source "$ROOT/tests/lib.sh"
load_engine

SHIM_LOG="$(mktemp)"; export SHIM_LOG
PATH="$ROOT/tests/fixtures:$PATH"
W="$(mktemp -d)"; cd "$W" || exit 1   # a command run by mistake would leave its file here
SECTION="9. Docker"
section_docker
close_section
body="$(cat "$BODY")"; findings="$(cut -f1,3 "$FINDINGS")"; calls="$(cat "$SHIM_LOG")"

echo "-- never asks for secrets"
assert_not_contains "no environment variables requested" "$calls" ".Config.Env"
assert_not_contains "no docker compose config"           "$calls" "compose config"
assert_not_contains "no php -i"                          "$calls" "php -i"
assert_not_contains "no env/printenv in containers"      "$calls" "printenv"
assert_not_contains "trap secret not in report"          "$body$findings" "TRAP_SECRET"
assert_not_contains "inspect template has no Env"        "$CONTAINER_TPL" "Env"
assert_not_contains "inspect template has no Cmd/Args"   "$CONTAINER_TPL" "Args"

echo "-- findings"
assert_contains "privileged container → CRIT"    "$findings" $'CRIT\tlegacy-1: privileged'
assert_contains "docker.sock mounted → CRIT"     "$findings" $'CRIT\tlegacy-1: docker.sock mounted'
assert_contains "public port → WARN"             "$findings" $'WARN\tshop-cache-1: port 0.0.0.0:6379->6379/tcp is public'
assert_not_contains "127.0.0.1 port not public"  "$findings" "shop-app-1: port"
assert_contains "OOMKilled → WARN"               "$findings" $'WARN\tshop-cache-1: killed for lack of memory'
assert_contains "unhealthy → WARN"               "$findings" $'WARN\tshop-cache-1: unhealthy'
assert_contains "many restarts → WARN"           "$findings" $'WARN\tshop-cache-1: 7 restarts'
assert_contains "host network → WARN"            "$findings" $'WARN\tlegacy-1: host network'
assert_contains "cap_add SYS_ADMIN → WARN"       "$findings" $'WARN\tlegacy-1: cap_add SYS_ADMIN'
assert_contains "seccomp unconfined → WARN"      "$findings" $'WARN\tlegacy-1: seccomp=unconfined'
assert_contains "no RAM limit → INFO"            "$findings" $'INFO\tNo RAM limit: shop-app-1'
assert_contains "PHP allow_url_include → CRIT"   "$findings" $'CRIT\tshop-app-1: PHP allow_url_include=On'

echo "-- values the image chooses (USER, VOLUME path, label, seccomp profile) cannot shift the fields"
assert_contains "| in USER: privileged still found"      "$findings" $'CRIT\tevil-1: privileged'
assert_contains "| in VOLUME path: docker.sock found"    "$findings" $'CRIT\tevil-1: docker.sock mounted'
assert_contains "host network still found"               "$findings" $'WARN\tevil-1: host network'
assert_contains "USER shown with ? for | and newline"    "$body" "| evil-1 | evil:1 | running | 0 | app?false?bridge?1??????x?y |"
assert_contains "| in a label: container id intact"      "$calls" "docker exec ddd444 "
assert_contains "| in security_opt: shown as ?"          "$body" 'security_opt seccomp={"comment":"a?b"}'
assert_contains "... mounts still in their place"        "$body" "mounts: /var/lib/docker/volumes/abc/_data->"
assert_contains "Markdown in a VOLUME path: plain text"  "$body" '_data->/data?x\<!--\[v\](https://e.example/v)(rw)'
assert_contains "old image in use → WARN"        "$findings" $'WARN\tImage redis:latest:'
assert_contains "image from 2019 → WARN"         "$findings" $'WARN\tImage nginx:1.25:'
assert_not_contains "date 0001 (no real date): no age" "$findings" "Image evil:1:"
assert_contains "... shown as unknown"           "$body" "| evil:1 | img4 | 0001-01-01 | ? |"
assert_contains "pulled :latest tag → WARN"      "$findings" $'WARN\tImage redis:latest: :latest tag'
assert_not_contains "locally built :latest ok"   "$findings" "shop-app:latest: :latest tag"

echo "-- report content"
assert_contains "container table"                "$body" "| shop-app-1 | shop-app | running |"
assert_contains "base OS inside container"       "$body" "Debian GNU/Linux 12 (bookworm)"
assert_contains "processes as user → program"    "$body" "www-data → php-fpm"
assert_contains "internal network shown"         "$body" "| shop_internal | bridge | yes |"
inv="$(cat "$INVENTORY")"
assert_contains "Debian packages → inventory"    "$inv" "Debian:12|openssl|3.0.15-1~deb12u1|container shop-app-1"
assert_contains "Alpine packages → inventory"    "$inv" "Alpine:v3.20|zlib|1:1.2.13|container shop-cache-1"

echo "-- what an image reports (os-release, package list) is data, never a command"
assert_eq "command in VERSION_ID: nothing ran"   "$(ls -A "$W")" ""
assert_contains "apk packages → inventory"       "$inv" "Alpine:v3.20|musl|1.2.5-r0|container evil-1"
assert_contains "... dashes in a name kept"      "$inv" "Alpine:v3.20|py3-six|1.16.0-r9|container evil-1"
assert_eq "apk_inventory: ecosystem only as data" "$(apk_inventory 'Alpine:v3;touch PWNED-BY-ECO;/e;#' c-1 <<<'apk|musl-1.2.5-r0')" \
  'Alpine:v3;touch PWNED-BY-ECO;/e;#|musl|1.2.5-r0|container c-1'
assert_eq "... and nothing ran"                  "$(ls -A "$W")" ""

echo "-- --no-containers"
: > "$SHIM_LOG"; : > "$BODY"; NO_CONTAINERS=1
section_docker
assert_not_contains "no docker exec"             "$(cat "$SHIM_LOG")" "docker exec"

echo "-- docker inspect fails: the report says so instead of \"None.\""
: > "$BODY"; : > "$SKIPPED"; export FAKE_INSPECT_FAIL=1
section_docker
unset FAKE_INSPECT_FAIL
assert_contains "inspect failed → skipped"       "$(cat "$SKIPPED")" "container details: docker inspect failed (4 containers)"

echo "-- Docker API over TCP: only the daemon's own \"hosts\" count, not log drivers"
F="$(mktemp -d)"
eval "real_$(declare -f docker_tcp_hosts)"
docker_tcp_hosts() { real_docker_tcp_hosts "$F/daemon.json"; }   # instead of this machine's configuration
printf '{ "log-driver": "syslog", "log-opts": { "syslog-address": "tcp://192.0.2.10:514" } }\n' > "$F/daemon.json"
: > "$FINDINGS"; section_docker
assert_not_contains "syslog over TCP: no CRIT"   "$(cut -f3 "$FINDINGS")" "Docker listens on TCP"
printf '{\n  "hosts": [\n    "unix:///var/run/docker.sock",\n    "tcp://0.0.0.0:2376"\n  ]\n}\n' > "$F/daemon.json"
: > "$FINDINGS"; section_docker
assert_contains "API in \"hosts\" → CRIT"          "$(cut -f1,3 "$FINDINGS")" $'CRIT\tDocker listens on TCP'
rm -rf "$F"

rm -f "$SHIM_LOG"; cd / && rm -rf "$W"
finish
