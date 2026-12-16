#!/usr/bin/env bash
# tests/test_web.sh — lib/10-web.sh: nginx, Apache, TLS certificates, from fake collect-root.sh data.
set -uo pipefail
source "$ROOT/tests/lib.sh"
load_engine

# Pretend nginx is installed and Apache is not, whatever this machine has.
has() {
  case "$1" in nginx) return 0 ;; apache2|httpd) return 1 ;; *) command -v "$1" >/dev/null 2>&1 ;; esac
}
nginx() { echo "nginx version: nginx/1.24.0" >&2; }

run() { reset_state; SECTION="10. Web & TLS"; web_nginx; close_section
        body="$(cat "$BODY")"; findings="$(cut -f1,3 "$FINDINGS")"; }

echo "-- nginx: old TLS, no security headers, version shown"
C="$(new_collected)"
cat > "$C/nginx.txt" <<'EOF'
# configuration file /etc/nginx/sites-enabled/app:
    listen 443 ssl;
    server_name app.example.com;
    ssl_protocols TLSv1 TLSv1.2;
EOF
run
assert_contains "TLSv1 → WARN"                  "$findings" $'WARN\tnginx allows SSLv3/TLSv1/TLSv1.1 — keep TLSv1.2+'
assert_contains "no HSTS → WARN"                "$findings" $'WARN\tnginx: no HSTS header'
assert_contains "no X-Frame-Options → WARN"     "$findings" $'WARN\tnginx: no X-Frame-Options / CSP frame-ancestors'
assert_contains "no X-Content-Type-Options → WARN" "$findings" $'WARN\tnginx: no X-Content-Type-Options'
assert_contains "server_tokens on → INFO"       "$findings" $'INFO\tnginx reveals its version (server_tokens off;)'
assert_contains "directives listed per file"    "$body" $'# /etc/nginx/sites-enabled/app\n  listen 443 ssl;'
rm -rf "$C"

echo "-- nginx: TLSv1.2/1.3 only, all headers, server_tokens off — no warnings"
C="$(new_collected)"
cat > "$C/nginx.txt" <<'EOF'
# configuration file /etc/nginx/sites-enabled/app:
    listen 443 ssl;
    server_name app.example.com;
    server_tokens off;
    ssl_protocols TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Frame-Options DENY always;
    add_header X-Content-Type-Options nosniff always;
EOF
run
assert_not_contains "TLSv1.2 is not old TLS"    "$findings" "allows SSLv3/TLSv1/TLSv1.1"
assert_not_contains "HSTS present"              "$findings" "no HSTS"
assert_not_contains "X-Frame-Options present"   "$findings" "no X-Frame-Options"
assert_not_contains "X-Content-Type-Options present" "$findings" "no X-Content-Type-Options"
assert_not_contains "server_tokens off"         "$findings" "reveals its version"
rm -rf "$C"

finish
