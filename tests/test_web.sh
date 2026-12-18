#!/usr/bin/env bash
# tests/test_web.sh — lib/10-web.sh: nginx, Apache, TLS certificates, from fake collect-root.sh data
# and fake Apache configuration files under SYSROOT.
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

echo "-- nginx: a comment after a directive is not configuration (nginx.conf of Ubuntu 24.04)"
C="$(new_collected)"
cat > "$C/nginx.txt" <<'EOF'
# configuration file /etc/nginx/nginx.conf:
	ssl_protocols TLSv1.2 TLSv1.3; # Dropping SSLv3 (POODLE), TLS 1.0, 1.1
# configuration file /etc/nginx/sites-enabled/app:
    listen 80;# 443 ssl later
EOF
run
assert_not_contains "SSLv3 only in a comment: no old TLS" "$findings" "allows SSLv3/TLSv1/TLSv1.1"
assert_not_contains "443 only in a comment: no TLS header checks" "$findings" "no HSTS"
assert_contains "directive listed with its comment" "$body" "ssl_protocols TLSv1.2 TLSv1.3; # Dropping SSLv3 (POODLE), TLS 1.0, 1.1"
rm -rf "$C"

echo "-- nginx: old protocols before a comment are still found (nginx.conf of Ubuntu 22.04)"
C="$(new_collected)"
cat > "$C/nginx.txt" <<'EOF'
# configuration file /etc/nginx/nginx.conf:
	ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; # Dropping SSLv3, ref: POODLE
EOF
run
assert_contains "TLSv1/TLSv1.1 before a comment → WARN" "$findings" $'WARN\tnginx allows SSLv3/TLSv1/TLSv1.1 — keep TLSv1.2+'
rm -rf "$C"

# Apache: now pretend Apache is installed and nginx is not.
has() {
  case "$1" in apache2) return 0 ;; nginx|httpd) return 1 ;; *) command -v "$1" >/dev/null 2>&1 ;; esac
}
apache2() { echo "Server version: Apache/2.4.58 (Ubuntu)"; }
put() { mkdir -p "$(dirname "$SYSROOT$1")"; printf '%s\n' "$2" > "$SYSROOT$1"; }   # fake system file
run_apache() { reset_state; SECTION="10. Web & TLS"; web_apache; close_section
               body="$(cat "$BODY")"; findings="$(cut -f1,3 "$FINDINGS")"; }

echo "-- Apache: defaults left as they are, settings only commented out, directory listing, old TLS, no headers"
SYSROOT="$(mktemp -d)"; C=""
put /etc/apache2/apache2.conf "# ServerTokens and TraceEnable not set: Apache defaults (Full, On). Commented out, so not set:
#ServerTokens Prod
# Header always set Strict-Transport-Security \"max-age=31536000\"
ServerSignature On
<Directory /var/www/>
    Options Indexes FollowSymLinks
</Directory>"
put /etc/apache2/sites-enabled/app.conf "<VirtualHost *:443>
    ServerName app.example.com
    SSLEngine on
    SSLProtocol all -SSLv3 +TLSv1
</VirtualHost>"
put /etc/apache2/mods-enabled/info.load "LoadModule info_module /usr/lib/apache2/modules/mod_info.so"
put /etc/apache2/mods-enabled/status.load "LoadModule status_module /usr/lib/apache2/modules/mod_status.so"
run_apache
assert_contains "ServerTokens commented out → INFO (Full)" "$findings" $'INFO\tApache reveals version/OS (ServerTokens Full'
assert_contains "ServerSignature On → INFO"      "$findings" $'INFO\tApache ServerSignature On'
assert_contains "TraceEnable not Off → INFO"     "$findings" $'INFO\tApache TraceEnable not Off'
assert_contains "Options Indexes → WARN"         "$findings" $'WARN\tApache: directory listing enabled'
assert_contains "+TLSv1 → WARN"                  "$findings" $'WARN\tApache allows SSLv3/TLSv1/TLSv1.1'
assert_contains "HSTS commented out → WARN"      "$findings" $'WARN\tApache: no HSTS header'
assert_contains "SSL without X-Frame-Options → WARN" "$findings" $'WARN\tApache: no X-Frame-Options'
assert_contains "SSL without X-Content-Type-Options → WARN" "$findings" $'WARN\tApache: no X-Content-Type-Options'
assert_contains "mod_info → WARN"                "$findings" $'WARN\tApache mod_info enabled'
assert_contains "mod_status → INFO"              "$findings" $'INFO\tApache mod_status enabled'
assert_contains "directives with the real path"  "$body" "/etc/apache2/sites-enabled/app.conf: SSLProtocol all -SSLv3 +TLSv1"
assert_not_contains "commented-out directives not listed" "$body" "ServerTokens Prod"
assert_not_contains "test directory never shown" "$body$findings" "$SYSROOT"
rm -rf "$SYSROOT"

echo "-- Apache: hardened — no warnings (-Indexes, +TLSv1.2 and AllowOverride All are not matches)"
SYSROOT="$(mktemp -d)"
put /etc/apache2/conf-enabled/security.conf "ServerTokens Prod
ServerSignature Off
TraceEnable Off"
put /etc/apache2/sites-enabled/app.conf "<VirtualHost *:443>
    SSLEngine on
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    Options -Indexes +FollowSymLinks
    AllowOverride All
    Header always set Strict-Transport-Security \"max-age=31536000\"
    Header always set X-Frame-Options DENY
    Header always set X-Content-Type-Options nosniff
</VirtualHost>"
run_apache
assert_eq "no findings at all"                   "$findings" ""
rm -rf "$SYSROOT"

echo "-- Apache: Options All (every option but MultiViews) includes directory listing"
SYSROOT="$(mktemp -d)"
put /etc/apache2/sites-enabled/files.conf "<Directory /srv/files/>
    Options All
</Directory>"
run_apache
assert_contains "Options All → WARN"             "$findings" $'WARN\tApache: directory listing enabled (Options Indexes or All)'
rm -rf "$SYSROOT"

echo "-- Apache installed, configuration not readable → skipped, nothing claimed"
SYSROOT="$(mktemp -d)"
run_apache
assert_contains "skipped, with the reason"       "$(cat "$SKIPPED")" "Apache configuration (no access)"
assert_eq "no findings"                          "$findings" ""
rm -rf "$SYSROOT"; SYSROOT=""

echo "-- certificates: expired → CRIT, < 14 days → CRIT, < 30 days → WARN, otherwise OK"
# The certificate tests need openssl (so does the scan itself): say so clearly instead of failing obscurely.
if ! command -v openssl >/dev/null 2>&1; then bad "certificates: openssl is not installed"; finish; exit; fi
mkcert() {   # mkcert FILE CN DAYS — self-signed test certificate, valid for DAYS days from now
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout /dev/null \
    -subj "/CN=$2" -days "$3" -out "$1" 2>/dev/null || bad "certificates: openssl could not make a test certificate"
}
# openssl cannot make a certificate that is already expired (-not_after needs OpenSSL 3.4+), so the
# certificates are valid for N days from now and the scan pretends that "now" is 10 days later.
C="$(new_collected)"; mkdir "$C/certs"
i=0
for spec in "expired.example.com 1" "crit.example.com 15" "warn.example.com 30" "ok.example.com 400"; do
  read -r cn days <<<"$spec"; i=$((i + 1))
  mkcert "$C/certs/$i.pem" "$cn" "$days"
  echo "$i|/etc/ssl/$cn.pem" >> "$C/certs/index.txt"
done
has() { return 1; }   # no nginx, no Apache: only the certificates part runs
NOW=$(( $(date +%s) + 10 * 86400 ))
reset_state; SECTION="10. Web & TLS"; section_web 2>/dev/null; close_section
body="$(cat "$BODY")"; findings="$(cut -f1,3 "$FINDINGS")"
assert_contains "expired → CRIT"                "$findings" $'CRIT\tCertificate expired.example.com expired'
assert_contains "~5 days left → CRIT"            "$findings" $'CRIT\tCertificate crit.example.com expires in '
assert_contains "~20 days left → WARN"           "$findings" $'WARN\tCertificate warn.example.com expires in '
assert_contains "~390 days left → OK"            "$findings" $'OK\tCertificate ok.example.com valid for 3'
assert_contains "table row: file and CN"        "$body" "| /etc/ssl/ok.example.com.pem | ok.example.com"
rm -rf "$C"

echo "-- certificate named in a fake Apache configuration: read under SYSROOT, shown with its real path"
SYSROOT="$(mktemp -d)"; C=""
has() { case "$1" in apache2) return 0 ;; nginx|httpd) return 1 ;; *) command -v "$1" >/dev/null 2>&1 ;; esac; }
put /etc/apache2/sites-enabled/app.conf "<VirtualHost *:443>
    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/app.pem
</VirtualHost>"
mkdir -p "$SYSROOT/etc/ssl/certs"; mkcert "$SYSROOT/etc/ssl/certs/app.pem" sysroot.example.com 400
reset_state; SECTION="10. Web & TLS"; section_web 2>/dev/null; close_section
body="$(cat "$BODY")"; findings="$(cut -f1,3 "$FINDINGS")"
assert_contains "read under SYSROOT, real path shown" "$body" "| /etc/ssl/certs/app.pem | sysroot.example.com"
assert_contains "... and checked"                "$findings" $'OK\tCertificate sysroot.example.com valid for'
rm -rf "$SYSROOT"; SYSROOT=""

finish
