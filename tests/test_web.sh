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
# collect-root.sh's program for the "nginx -T" dump: only the whitelisted directives leave root
NGX_DIRS=""; eval "$(sed -n "/^NGX_DIRS='/,/'\$/p" "$ROOT/offline/collect-root.sh")"
ngx_dirs() { printf '%s\n' "$1" | awk "$NGX_DIRS"; }
ngx() { C="$(new_collected)"; ngx_dirs "$1" > "$C/nginx.txt"; run; rm -rf "$C"; }   # fake dump → collector → module

echo "-- nginx: old TLS, no security headers, version shown"
ngx '# configuration file /etc/nginx/sites-enabled/app:
    listen 443 ssl;
    server_name app.example.com;
    ssl_protocols TLSv1 TLSv1.2;'
assert_contains "TLSv1 → WARN"                  "$findings" $'WARN\tnginx allows SSLv3/TLSv1/TLSv1.1 — keep TLSv1.2+'
assert_contains "no HSTS → WARN"                "$findings" $'WARN\tnginx: no HSTS header'
assert_contains "no X-Frame-Options → WARN"     "$findings" $'WARN\tnginx: no X-Frame-Options / CSP frame-ancestors'
assert_contains "no X-Content-Type-Options → WARN" "$findings" $'WARN\tnginx: no X-Content-Type-Options'
assert_contains "server_tokens on → INFO"       "$findings" $'INFO\tnginx reveals its version (server_tokens off;)'
assert_contains "directives listed per file"    "$body" $'# /etc/nginx/sites-enabled/app\n  listen 443 ssl;'

echo "-- nginx: TLSv1.2/1.3 only, all headers, server_tokens off — no warnings"
ngx '# configuration file /etc/nginx/sites-enabled/app:
    listen 443 ssl;
    server_name app.example.com;
    server_tokens off;
    ssl_protocols TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Frame-Options DENY always;
    add_header X-Content-Type-Options nosniff always;'
assert_not_contains "TLSv1.2 is not old TLS"    "$findings" "allows SSLv3/TLSv1/TLSv1.1"
assert_not_contains "HSTS present"              "$findings" "no HSTS"
assert_not_contains "X-Frame-Options present"   "$findings" "no X-Frame-Options"
assert_not_contains "X-Content-Type-Options present" "$findings" "no X-Content-Type-Options"
assert_not_contains "server_tokens off"         "$findings" "reveals its version"

echo "-- nginx: a comment after a directive is not configuration (nginx.conf of Ubuntu 24.04)"
ngx $'# configuration file /etc/nginx/nginx.conf:\n\tssl_protocols TLSv1.2 TLSv1.3; # Dropping SSLv3 (POODLE), TLS 1.0, 1.1
# configuration file /etc/nginx/sites-enabled/app:\n    listen 80;# 443 ssl later'
assert_not_contains "SSLv3 only in a comment: no old TLS" "$findings" "allows SSLv3/TLSv1/TLSv1.1"
assert_not_contains "443 only in a comment: no TLS header checks" "$findings" "no HSTS"
assert_contains "the directive is listed"       "$body" "  ssl_protocols TLSv1.2 TLSv1.3;"
assert_not_contains "... its comment is not: comments never leave root" "$body" "Dropping"

echo "-- nginx: old protocols before a comment are still found (nginx.conf of Ubuntu 22.04)"
ngx $'# configuration file /etc/nginx/nginx.conf:\n\tssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; # Dropping SSLv3, ref: POODLE'
assert_contains "TLSv1/TLSv1.1 before a comment → WARN" "$findings" $'WARN\tnginx allows SSLv3/TLSv1/TLSv1.1 — keep TLSv1.2+'

echo "-- nginx: read as nginx reads it — a block on one line, a directive on several lines, several on one line"
: > "$DOMAINS"
ngx $'# configuration file /etc/nginx/sites-enabled/old:\nserver { listen 443 ssl; server_name old.example.com\n    www.old.example.com; ssl_protocols TLSv1 TLSv1.2; root /var/www/old; }'
assert_contains "a server block on one line: old TLS found" "$findings" $'WARN\tnginx allows SSLv3/TLSv1/TLSv1.1 — keep TLSv1.2+'
assert_contains "... and listed"                 "$body" $'# /etc/nginx/sites-enabled/old\n  listen 443 ssl;'
assert_contains "both names of a server_name on two lines go to the masked domains" "$(cat "$DOMAINS")" \
  $'old.example.com\nwww.old.example.com'
ngx $'# configuration file /etc/nginx/sites-enabled/app:\nserver {\n  listen 443 ssl; server_tokens off; ssl_protocols TLSv1.2 TLSv1.3;
  add_header Strict-Transport-Security "max-age=31536000" always; add_header X-Frame-Options DENY always; add_header X-Content-Type-Options nosniff always;\n}'
assert_eq "several directives on one line: all of them count → nothing to report" "$findings" ""
ngx $'# configuration file /etc/nginx/nginx.conf:\nssl_protocols\n    TLSv1.2\n    TLSv1.1;'
assert_contains "ssl_protocols on three lines → WARN" "$findings" $'WARN\tnginx allows SSLv3/TLSv1/TLSv1.1 — keep TLSv1.2+'

echo "-- collect-root.sh: from the nginx -T dump only the whitelisted directives leave root, as nginx reads them"
assert_contains "the collector uses NGX_DIRS"    "$(cat "$ROOT/offline/collect-root.sh")" 'nginx -T 2>/dev/null | awk "$NGX_DIRS"'
assert_eq "other directives and comments on the same line stay in root" \
  "$(ngx_dirs $'# configuration file /etc/nginx/sites-enabled/api:\n    listen 443 ssl; proxy_set_header X-Api-Key FakeKey0123456789; # admin password FakeAdmin99\n    set $token FakeToken123; server_tokens off;')" \
  $'# configuration file /etc/nginx/sites-enabled/api:\nlisten 443 ssl;\nserver_tokens off;'
assert_eq "commented-out directives are not directives" \
  "$(ngx_dirs $'#server_tokens off;\n  # listen 80;\nlisten 8080; #ssl_protocols SSLv3;')" 'listen 8080;'
assert_eq "\"#\" inside a word or quotes is no comment, \";\" and \"{\" inside quotes end nothing" \
  "$(ngx_dirs $'add_header Content-Security-Policy "frame-ancestors \'self\'; default-src {x} #y" always;\nreturn 200 ok#1;')" \
  $'add_header Content-Security-Policy frame-ancestors \'self\'; default-src {x} #y always;\nreturn 200 ok#1;'
assert_eq "\${var}: its braces open no block" \
  "$(ngx_dirs $'location / { return 301 https://${host}$request_uri; }\nserver_tokens off;')" \
  $'return 301 https://${host}$request_uri;\nserver_tokens off;'
assert_eq "escapes and a value over two lines, as nginx reads them" \
  "$(ngx_dirs $'add_header X-Note "a \\"b\\" c\\td\ne";')" 'add_header X-Note a "b" c d e;'
assert_eq "exact names only: ssl_certificate_key is not ssl_certificate" \
  "$(ngx_dirs $'ssl_certificate /etc/ssl/a.pem;\nssl_certificate_key /etc/ssl/a.key;')" 'ssl_certificate /etc/ssl/a.pem;'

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

echo "-- certificates nginx uses: expired → CRIT, < 14 days → CRIT, < 30 days → WARN, otherwise OK"
# The certificate tests need openssl (so does the scan itself): say so clearly instead of failing obscurely.
if ! command -v openssl >/dev/null 2>&1; then bad "certificates: openssl is not installed"; finish; exit; fi
mkcert() {   # mkcert FILE CN DAYS — self-signed test certificate, valid for DAYS days from now
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout /dev/null \
    -subj "/CN=$2" -days "$3" -out "$1" 2>/dev/null || bad "certificates: openssl could not make a test certificate"
}
web() { reset_state; SECTION="10. Web & TLS"; section_web 2>/dev/null; close_section
        body="$(cat "$BODY")"; findings="$(cut -f1,3 "$FINDINGS")"; }
row_of() { grep -F "| $1 |" <<<"$body"; }   # the table row that starts with these paths
# openssl cannot make a certificate that is already expired (-not_after needs OpenSSL 3.4+), so the
# certificates are valid for N days from now and the scan pretends that "now" is 100 days later.
# With 90 days of validity or more the thresholds are the plain ones: 30 days (WARN) and 14 days (CRIT).
C="$(new_collected)"; mkdir "$C/certs"
printf '%s\n' '# configuration file /etc/nginx/sites-enabled/app:' 'listen 443 ssl;' > "$C/nginx.txt"
i=0
for spec in "expired.example.com 95" "crit.example.com 105" "warn.example.com 120" "ok.example.com 490"; do
  read -r cn days <<<"$spec"; i=$((i + 1))
  mkcert "$C/certs/$i.pem" "$cn" "$days"
  echo "$i|/etc/ssl/$cn.pem" >> "$C/certs/index.txt"
  echo "ssl_certificate /etc/ssl/$cn.pem;" >> "$C/nginx.txt"
done
has() { [[ "$1" == nginx ]]; }   # nginx (the fake data above), no Apache
NOW=$(( $(date +%s) + 100 * 86400 ))
web
assert_contains "expired → CRIT"                "$findings" $'CRIT\tCertificate expired.example.com expired'
assert_contains "~5 days left → CRIT"            "$findings" $'CRIT\tCertificate crit.example.com expires in '
assert_contains "~20 days left → WARN"           "$findings" $'WARN\tCertificate warn.example.com expires in '
assert_contains "~390 days left → OK"            "$findings" $'OK\tCertificate ok.example.com valid for 3'
assert_contains "table row: file and CN"        "$body" "| /etc/ssl/ok.example.com.pem | ok.example.com"
assert_contains "... and who uses it"           "$(row_of /etc/ssl/ok.example.com.pem)" "| nginx |"
rm -rf "$C"

echo "-- the same certificate under two paths (nginx: fullchain.pem, certbot: live/*/cert.pem) → one row, one finding"
C="$(new_collected)"; mkdir "$C/certs"; L=/etc/letsencrypt/live/a.example.com
mkcert "$C/certs/1.pem" a.example.com 110; cp "$C/certs/1.pem" "$C/certs/2.pem"   # the collector copies the first one
printf '%s\n' "1|$L/cert.pem" "2|$L/fullchain.pem" > "$C/certs/index.txt"
printf '%s\n' '# configuration file /etc/nginx/sites-enabled/a:' "ssl_certificate $L/fullchain.pem;" > "$C/nginx.txt"
web
assert_contains "one row, the path nginx uses first" "$body" "| $L/fullchain.pem, $L/cert.pem | a.example.com"
assert_contains "... used by nginx"             "$(row_of "$L/fullchain.pem, $L/cert.pem")" "| nginx |"
assert_eq "one finding for it"                  "$(grep -c 'Certificate a.example.com' <<<"$findings")" 1
assert_contains "used, ~10 days left → CRIT"     "$findings" $'CRIT\tCertificate a.example.com expires in '
rm -rf "$C"

echo "-- certificates neither nginx nor Apache uses (certbot renews, and keeps, every one it has) → at most WARN"
C="$(new_collected)"; mkdir "$C/certs"; L=/etc/letsencrypt/live
mkcert "$C/certs/1.pem" old.example.com 95; mkcert "$C/certs/2.pem" soon.example.com 105
mkcert "$C/certs/3.pem" fine.example.com 490
printf '%s\n' "1|$L/old.example.com/cert.pem" "2|$L/soon.example.com/cert.pem" "3|$L/fine.example.com/cert.pem" \
  > "$C/certs/index.txt"
printf '%s\n' '# configuration file /etc/nginx/nginx.conf:' 'server_tokens off;' > "$C/nginx.txt"
web
assert_contains "expired, unused → WARN, with what to do" "$findings" \
  $'WARN\tCertificate old.example.com expired'
assert_contains "... and why it is only a WARN" "$findings" \
  "— not used by nginx or Apache; if unneeded, delete it (certbot delete)"
assert_contains "~5 days left, unused → WARN"    "$findings" $'WARN\tCertificate soon.example.com expires in '
assert_not_contains "never CRIT"                "$findings" "CRIT"
assert_contains "valid → OK"                    "$findings" $'OK\tCertificate fine.example.com valid for'
assert_contains "the table says nothing here uses it" "$(row_of "$L/old.example.com/cert.pem")" "| — |"
: > "$C/nginx.txt"   # nginx -T failed: who uses which certificate is unknown
web
assert_contains "configuration not read: counts as used → CRIT" "$findings" $'CRIT\tCertificate old.example.com expired'
assert_contains "the table says it is unknown"  "$(row_of "$L/old.example.com/cert.pem")" "| ? |"
rm -rf "$C"

echo "-- shorter certificates (Let's Encrypt: 64 days from 2027, 45 from 2028): thresholds follow the lifetime"
# Renewal starts when a third of the lifetime is left (certbot 4+, ACME ARI): a 45-day certificate with 20 days left
# is fine. WARN under a third (at most 30 days), CRIT under a sixth (at most 14 days).
C="$(new_collected)"; mkdir "$C/certs"; T0=$(date +%s)
mkcert "$C/certs/1.pem" short.example.com 45; echo "1|/etc/ssl/short.pem" > "$C/certs/index.txt"
printf '%s\n' '# configuration file /etc/nginx/sites-enabled/s:' 'ssl_certificate /etc/ssl/short.pem;' > "$C/nginx.txt"
NOW=$(( T0 + 25 * 86400 )); web
assert_contains "45 days, ~20 left: not due for renewal yet → OK" "$findings" $'OK\tCertificate short.example.com valid for'
NOW=$(( T0 + 35 * 86400 )); web
assert_contains "~10 left (under a third) → WARN" "$findings" $'WARN\tCertificate short.example.com expires in'
NOW=$(( T0 + 40 * 86400 )); web
assert_contains "~5 left (under a sixth) → CRIT"  "$findings" $'CRIT\tCertificate short.example.com expires in'
mkcert "$C/certs/1.pem" short.example.com 3; NOW=$(( T0 + 3 * 86400 + 3600 )); web   # days is 0 here, too
assert_contains "3 days, expired an hour ago → CRIT" "$findings" $'CRIT\tCertificate short.example.com'
rm -rf "$C"; NOW=$(( T0 + 100 * 86400 ))

echo "-- a readable file that is not a certificate: no dates, no finding"
C="$(new_collected)"; mkdir "$C/certs"; echo "not a certificate" > "$C/certs/1.pem"
echo "1|/etc/ssl/junk.pem" > "$C/certs/index.txt"
printf '%s\n' '# configuration file /etc/nginx/sites-enabled/j:' 'ssl_certificate /etc/ssl/junk.pem;' > "$C/nginx.txt"
web
assert_not_contains "no finding about it"       "$findings" $'\tCertificate '
assert_contains "days unknown, used by nginx"   "$(row_of /etc/ssl/junk.pem)" "| ? | — | nginx |"
rm -rf "$C"

echo "-- certificate without a CN (Let's Encrypt tlsserver, shortlived): named by its first DNS name"
mknocn() {   # mknocn FILE [SAN] — certificate without a CN, valid 45 days; no SAN given: no names at all
  local ext=() s; [[ -n "${2:-}" ]] && ext=(-addext "subjectAltName=$2")
  for s in / /O=Example; do   # an empty subject, or one without a CN where openssl wants something
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout /dev/null -subj "$s" \
      "${ext[@]}" -days 45 -out "$1" 2>/dev/null && return
  done
  bad "certificates: openssl could not make a certificate without a CN"
}
C="$(new_collected)"; mkdir "$C/certs"; L=/etc/letsencrypt/live/app.example.com; T0=$(date +%s)
mknocn "$C/certs/1.pem" "IP:192.0.2.1,DNS:app.example.com,DNS:*.example.com"; mknocn "$C/certs/2.pem"
printf '%s\n' "1|$L/fullchain.pem" "2|/etc/ssl/noname.pem" > "$C/certs/index.txt"
printf '%s\n' '# configuration file /etc/nginx/sites-enabled/app:' "ssl_certificate $L/fullchain.pem;" \
  'ssl_certificate /etc/ssl/noname.pem;' > "$C/nginx.txt"
NOW=$(( T0 + 40 * 86400 ))
: > "$DOMAINS"; cd "$C" || exit; : > x.example.com   # a file the wildcard name would match: it must stay a name
web; cd - >/dev/null || exit
assert_contains "first DNS name in SAN (not the IP)" "$findings" $'CRIT\tCertificate app.example.com expires in '
assert_contains "no names at all: the file"     "$findings" $'CRIT\tCertificate /etc/ssl/noname.pem expires in '
assert_not_contains "never a finding without a name" "$findings" "Certificate  "
assert_contains "the table: no CN, then SAN"    "$(row_of "$L/fullchain.pem")" \
  "| — / IP Address:192.0.2.1, app.example.com, *.example.com |"
assert_eq "wildcard kept for masking, not matched against files" "$(grep -F 'example.com' "$DOMAINS" | sort | paste -sd' ')" \
  "*.example.com app.example.com"
rm -rf "$C"; NOW=$(( T0 + 100 * 86400 ))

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
assert_contains "... used by Apache"            "$(grep -F '| /etc/ssl/certs/app.pem |' <<<"$body")" "| Apache |"
rm -rf "$SYSROOT"; SYSROOT=""

echo "-- web roots and certificates on a network share that does not answer: never touched, a note"
C="$(new_collected)"
printf '%s\n' '# configuration file /etc/nginx/sites-enabled/app:' 'root /srv/nfs/app;' 'root /var/www;' > "$C/nginx.txt"
has() { [[ "$1" == nginx ]]; }
reset_state; DEAD_SHARES=(/srv/nfs /var/www/up); WEBROOTS=(); SECTION="10. Web & TLS"; web_nginx 2>/dev/null; close_section
body="$(cat "$BODY")"
assert_contains "a root on the share: a note"   "$body" "_Skipped: /srv/nfs (network share does not respond)._"
assert_contains "a share inside a root: a note" "$body" "_Skipped: /var/www (network share /var/www/up inside does not respond)._"
assert_eq "neither is searched later as a web root" "${WEBROOTS[*]}" ""
rm -rf "$C"; C=""
SYSROOT="$(mktemp -d)"
has() { case "$1" in apache2) return 0 ;; nginx|httpd) return 1 ;; *) command -v "$1" >/dev/null 2>&1 ;; esac; }
put /etc/apache2/sites-enabled/app.conf "SSLCertificateFile /srv/nfs/app.pem
SSLCertificateFile /etc/ssl/ok.pem"
mkdir -p "$SYSROOT/srv/nfs" "$SYSROOT/etc/ssl"
mkcert "$SYSROOT/srv/nfs/app.pem" nfs.example.com 400; mkcert "$SYSROOT/etc/ssl/ok.pem" ok.example.com 400
reset_state; DEAD_SHARES=("$SYSROOT/srv/nfs"); SECTION="10. Web & TLS"; section_web 2>/dev/null; close_section
body="$(cat "$BODY")"; findings="$(cut -f1,3 "$FINDINGS")"
assert_contains "a certificate on the share: not read" "$body" "| /srv/nfs/app.pem | no answer (network share) |"
assert_not_contains "... nothing from it"        "$body$findings" "nfs.example.com"
assert_contains "the others are checked"         "$findings" $'OK\tCertificate ok.example.com valid for'
rm -rf "$SYSROOT"; SYSROOT=""

finish
