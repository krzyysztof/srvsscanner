#!/usr/bin/env bash
# tests/test_core.sh — lib/core.sh: secret redaction, anonymization, table cells, texts.
# All "secrets" below are fake values made up for the test.
set -uo pipefail
source "$ROOT/tests/lib.sh"
load_engine

echo "-- redact_secrets: secrets are masked"
r() { printf '%s\n' "$1" | redact_secrets; }
assert_eq "KEY=value"                "$(r 'DB_PASSWORD=FakeSecret1')"                    'DB_PASSWORD=***'
assert_eq "quoted export"            "$(r 'export API_KEY="abc123def456"')"              'export API_KEY="***"'
assert_eq "JSON token"               "$(r '"token": "tok_FAKEVALUE"')"                   '"token": "***"'
assert_eq "URL with login"           "$(r 'https://user:FakePass@example.com/x')"        'https://***:***@example.com/x'
assert_eq "URL with token as user"   "$(r 'https://ghp_FAKEFAKEFAKEFAKEFAKE12@github.com/a/b')" 'https://***@github.com/a/b'
assert_eq "GitHub token"             "$(r 'ghp_ABCDEFGHIJKLMNOPQRSTUVWX12')"             'ghp_***'
assert_eq "Anthropic/OpenAI key"     "$(r 'key sk-ant-api03-FAKEFAKEFAKEFAKE123')"       'key sk-***'
assert_eq "AWS key id"               "$(r 'AKIAIOSFODNN7FAKE123')"                       'AKIA***'
assert_eq "JWT"                      "$(r 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.FAKESIGNATURE1')" '[JWT ***]'
assert_eq "Laravel APP_KEY"          "$(r 'APP_KEY=base64:FAKEBASE64VALUE1234567890=')" 'APP_KEY=***'
assert_eq "Bearer header"            "$(r 'curl -H "Authorization: Bearer FAKEBEARER123456"')" 'curl -H "Authorization: Bearer ***"'
assert_eq "mysqldump -p"             "$(r 'mysqldump -u root -pFAKEPASS db')"            'mysqldump -u root -p*** db'
assert_eq "--password flag"          "$(r '--password=FAKEFLAG --db-password FAKEFLAG2')" '--password=*** --db-password ***'
assert_eq "private key block"        "$(printf '%s\n' '-----BEGIN OPENSSH PRIVATE KEY-----' 'FAKEKEYDATA' '-----END OPENSSH PRIVATE KEY-----' | redact_secrets)" '[PRIVATE KEY REMOVED]'
keys() { printf '%s\n' "$@" | redact_secrets; }
assert_eq "encrypted key, with headers" "$(keys '-----BEGIN RSA PRIVATE KEY-----' 'Proc-Type: 4,ENCRYPTED' 'DEK-Info: AES-128-CBC,0011' '' \
  'FAKEKEYDATA+/=' '-----END RSA PRIVATE KEY-----' 'next line')" $'[PRIVATE KEY REMOVED]\nnext line'
assert_eq "no END: key-shaped lines only" "$(keys '  -----BEGIN PRIVATE KEY-----' 'FAKEKEYDATA' '| table | row |')" $'[PRIVATE KEY REMOVED]\n| table | row |'
assert_eq "whole key in one line"    "$(keys '{"pem": "-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----\n"}' 'next')" \
  $'{"pem": "[PRIVATE KEY REMOVED]\\n"}\nnext'
assert_eq "marker in a name: nothing else removed" "$(keys '- /srv/app/.env -----BEGIN PRIVATE KEY----- is world-readable' '- next finding' 'rest')" \
  $'- /srv/app/.env -----BEGIN PRIVATE KEY----- is world-readable\n- next finding\nrest'
assert_eq "URL, password only"       "$(r 'redis://:FakePass@localhost:6379/0')"         'redis://***:***@localhost:6379/0'
assert_eq "curl -u"                  "$(r 'curl -s -u admin:FakePass https://api.example.com')" 'curl -s -u *** https://api.example.com'
assert_eq "curl --user, quoted"      "$(r "curl --user 'admin:FakePass' https://x")"     "curl --user '***' https://x"
assert_eq "curl, two logins"         "$(r 'curl --user=a:FakePass1 -u b:FakePass2 x')"   'curl --user=*** -u *** x'
assert_eq "redis-cli -a"             "$(r 'redis-cli -h 127.0.0.1 -a FakePass ping')"    'redis-cli -h 127.0.0.1 -a *** ping'
assert_eq "nginx add_header"         "$(r 'add_header X-Api-Key "FakeKey123";')"         'add_header X-Api-Key "***";'
assert_eq "nginx fastcgi_param"      "$(r 'fastcgi_param DB_PASSWORD FakePass;')"        'fastcgi_param DB_PASSWORD ***;'
assert_eq "Apache SetEnv"            "$(r 'SetEnv APP_SECRET FakeSecret')"               'SetEnv APP_SECRET ***'
assert_eq "Apache Header set"        "$(r 'Header always set X-Auth-Token "FakeToken"')" 'Header always set X-Auth-Token "***"'
assert_eq "Stripe key"               "$(r 'sk_live_FAKEFAKEFAKEFAKE1234')"               'sk_live_***'
assert_eq "Slack webhook"            "$(r 'https://hooks.slack.com/services/T0FAKE/B0FAKE/FAKEFAKEFAKE')" 'https://hooks.slack.com/services/***'
assert_eq "Discord webhook"          "$(r 'https://discord.com/api/webhooks/123456/FAKE_token-1')" 'https://discord.com/api/webhooks/***'
assert_eq "Telegram bot token"       "$(r 'https://api.telegram.org/bot123456789:FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE12/sendMessage')" \
                                     'https://api.telegram.org/bot***/sendMessage'

echo "-- redact_secrets: names with the key word inside, quoted values, cron commands"
assert_eq "key word, then more name"  "$(r 'SECRET_KEY_BASE=FakeSecret3 bundle exec rake')" 'SECRET_KEY_BASE=*** bundle exec rake'
assert_eq "... password not at the end" "$(r 'DB_PASSWORD_PROD=FakePass4 php artisan')"   'DB_PASSWORD_PROD=*** php artisan'
assert_eq "quoted value with spaces"  "$(r 'PASSWORD="correct horse FAKE staple" ./x')"  'PASSWORD="***" ./x'
assert_eq "... single quotes"         "$(r "export TOKEN='a b FakeTok'")"                 "export TOKEN='***'"
assert_eq "Authorization: Token"      "$(r 'curl -H "Authorization: Token FakeTok99" x')" 'curl -H "Authorization: Token ***" x'
assert_eq "Authorization: bare key"   "$(r "curl -H 'Authorization: FakeRaw98' x")"       "curl -H 'Authorization: ***' x"
assert_eq "htpasswd -b"               "$(r 'htpasswd -b /etc/nginx/.htpasswd admin FakePass5')" 'htpasswd -b /etc/nginx/.htpasswd admin ***'
assert_eq "htpasswd -nb, redirect"    "$(r 'htpasswd -nb admin FakePass5 2>/dev/null')"   'htpasswd -nb admin *** 2>/dev/null'
assert_eq "echo … | sudo -S"          "$(r 'echo FakePass6 | sudo -S apt-get update')"   'echo *** | sudo -S apt-get update'
assert_eq "echo … | chpasswd"         "$(r "echo 'user:FakePass6' | chpasswd")"           'echo *** | chpasswd'
assert_eq "mongosh -p"                "$(r 'mongosh -u admin -p FakePass7 --eval x')"     'mongosh -u admin -p *** --eval x'
assert_eq "zip -P"                    "$(r 'zip -rP FakePass8 /b/a.zip /var/www')"        'zip -rP *** /b/a.zip /var/www'
assert_eq "7z -p"                     "$(r '7z a -pFakeSecret14 /b/a.7z /var/www')"       '7z a -p*** /b/a.7z /var/www'
assert_eq "openssl -k"                "$(r 'openssl enc -aes-256-cbc -k FakeKey13 -in a')" 'openssl enc -aes-256-cbc -k *** -in a'
assert_eq "ldapsearch -w"             "$(r 'ldapsearch -x -D cn=admin -w FakePass9 -b dc=x')" 'ldapsearch -x -D cn=admin -w *** -b dc=x'
assert_eq "smbclient -U user%password" "$(r 'smbclient //nas/b -U backup%FakePass10 -c ls')" 'smbclient //nas/b -U backup%*** -c ls'
assert_eq "smbclient password after share" "$(r 'smbclient //nas/b FakeSecret10 -U backup')" 'smbclient //nas/b *** -U backup'
assert_eq "docker login -p"           "$(r 'docker login -u ci -p FakeSecret20 reg.example')" 'docker login -u ci -p *** reg.example'
assert_eq "-password (one dash)"      "$(r 'influx -username a -password FakeSecret25 -execute x')" 'influx -username a -password *** -execute x'
assert_eq "--password in brackets"    "$(r '(--password FakeSecret26) x')"                '(--password *** x'
assert_eq "cron ping link"            "$(r 'curl -fsS https://hc-ping.com/0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b')" 'curl -fsS https://hc-ping.com/***'
assert_eq "... ping key and name"     "$(r 'curl https://hc-ping.com/FakePingKey12/backup')" 'curl https://hc-ping.com/***/backup'
assert_eq "UUIDs in a link"           "$(r 'https://a.example/x/0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b/y/1a2b3c4d-1111-2222-3333-444455556666')" \
                                      'https://a.example/x/***/y/***'
assert_eq "signed link: sig="         "$(r 'https://x.example/a?sv=2024&sig=FakeSig24')"  'https://x.example/a?sv=2024&sig=***'

echo "-- redact_secrets: normal text is untouched"
for line in '| passwordauthentication | no |' 'PasswordAuthentication yes' 'ssl_certificate_key /etc/nginx/ssl/site.key;' \
            'image pgvector/pgvector:pg16 sha256:abcdef0123456789abcdef0123456789' 'ssh://git@github.com/owner/repo.git' \
            'ubuntu ALL=(ALL) NOPASSWD:ALL' '| session.cookie_secure | 1 |' 'Security options | apparmor, seccomp,profile=builtin' \
            'curl --user-agent Mozilla https://example.com' 'sudo -u www-data php artisan schedule:run' \
            'add_header X-Frame-Options DENY;' 'add_header Strict-Transport-Security "max-age=31536000" always;' \
            'fastcgi_param HTTP_AUTHORIZATION $http_authorization;' 'redis://localhost:6379/0' 'http://example.com:8080/a@b' \
            'htpasswd -c /etc/nginx/.htpasswd admin' 'mongosh -u admin -p --authenticationDatabase admin' \
            'ldapsearch -x -W -D cn=admin -b dc=x' 'smbclient -L //nas -N' '7z a -p /b/a.7z /var/www' \
            'net.ipv4.tcp_syncookies = 1' '"authorization-plugins": ["authz"]' 'ssh -o PasswordAuthentication=no host' \
            'echo done | mail -s Backup root' 'apt install libpam-passwdqc foo' 'mysql -u root -p mydb'; do
  assert_eq "unchanged: ${line:0:45}" "$(r "$line")" "$line"
done

echo "-- mask_ips"
ip() { printf '%s\n' "$1" | mask_ips; }
assert_eq "public IPv4 shortened"      "$(ip '203.0.113.45:443')"                 '203.0.113.x:443'
assert_eq "two IPs on one line"        "$(ip 'ALLOW 85.221.12.9 1.2.3.4')"        'ALLOW 85.221.12.x 1.2.3.x'
assert_eq "0.0.0.0 kept"               "$(ip '0.0.0.0:22')"                       '0.0.0.0:22'
assert_eq "127.x kept"                 "$(ip '127.0.0.53%lo:53 127.0.0.1:9001')"  '127.0.0.53%lo:53 127.0.0.1:9001'
assert_eq "package version untouched"  "$(ip 'libc6 2.43-2ubuntu2.4 1:9.20.24-1')" 'libc6 2.43-2ubuntu2.4 1:9.20.24-1'
assert_eq "global IPv6 shortened"      "$(ip '2a01:4f8:c17:1234::1 port')"        '2a01:4f8:x:: port'
assert_eq "IPv6 localhost kept"        "$(ip '[::1]:631')"                        '[::1]:631'
assert_eq "IPv4 as ::ffff: shortened"  "$(ip '[::ffff:203.0.113.5]:9300')"        '[::ffff:203.0.113.x]:9300'
assert_eq "localhost as ::ffff: kept"  "$(ip '[::ffff:127.0.0.1]:9200')"          '[::ffff:127.0.0.1]:9200'
assert_eq "IPv4 after a word and :"    "$(ip 'inet addr:203.0.113.45')"           'inet addr:203.0.113.x'
assert_eq "IPv4 range a-b"             "$(ip '--src-range 203.0.113.10-203.0.113.20')" '--src-range 203.0.113.x-203.0.113.x'
assert_eq "IPv4, end of a sentence"    "$(ip 'from 203.0.113.45. Next')"          'from 203.0.113.x. Next'
assert_eq "... end of a note"          "$(ip '_skipped: 203.0.113.45._')"         '_skipped: 203.0.113.x._'
assert_eq "IPv6 in capitals"           "$(ip '[2A02:A311:1234:5678::10]:443')"    '[2A02:A311:x::]:443'
assert_eq "IPv6 link-local (MAC in it)" "$(ip 'fe80::1a2b:3cff:fe4d:5e6f%eth0')"  'fe80::x%eth0'
assert_eq "IPv6 private (ULA)"         "$(ip 'fd12:3456:789a::1 53')"             'fd12:x:: 53'
assert_eq "IPv6 prefix untouched"      "$(ip 'fe80::/64 fd00::/8')"               'fe80::/64 fd00::/8'
assert_eq "version with epoch untouched" "$(ip '1:2.3.4.5-1 1.2.3.4-1ubuntu1')"  '1:2.3.4.5-1 1.2.3.4-1ubuntu1'

echo "-- names and domains"
assert_eq "mask_name long"             "$(mask_name deploy)"                      'dep***'
assert_eq "mask_name short"            "$(mask_name git)"                         'g***'
assert_eq "registrable domain"         "$(registrable_domain www.Example.org)"    'example org'
assert_eq "registrable domain .com.pl" "$(registrable_domain shop.example.com.pl)" 'example com.pl'
assert_eq "... customer's name before duckdns.org" "$(registrable_domain www.acme.duckdns.org)" 'acme duckdns.org'
pub() { public_domain "$1" && echo public || echo own; }
assert_eq "public: GitHub's raw links" "$(pub raw.githubusercontent.com)"         'public'
assert_eq "public: mail at wp.pl"      "$(pub poczta.wp.pl)"                      'public'
assert_eq "public: .example"           "$(pub e.example)"                         'public'
assert_eq "not public: a GitHub Pages site" "$(pub acme.github.io)"               'own'
assert_eq "not public: any other"      "$(pub api.acme-corp.pl)"                  'own'
assert_eq "repo: owner shortened"      "$(mask_repo_url https://github.com/someowner/app.git)" 'https://github.com/som***/app.git'
assert_eq "repo: every group"          "$(mask_repo_url git@gitlab.com:acme-group/backend/shop-api.git)" 'git@gitlab.com:acm***/bac***/shop-api.git'
assert_eq "repo: ssh with a port"      "$(mask_repo_url ssh://git@git.example:2222/team/app.git)" 'ssh://git@git.example:2222/tea***/app.git'
assert_eq "repo: short owner"          "$(mask_repo_url https://github.com/ab/app)" 'https://github.com/a***/app'
assert_eq "repo: local path"           "$(mask_repo_url /srv/git/acme/shop.git)"  '/srv/git/acm***/shop.git'
getent() {   # this computer's accounts must not decide the test: personal ones are jkowalski, ola and LDAP's anna.nowak
  local l=('root:x:0:0::/root:/bin/bash' 'www-data:x:33:33::/var/www:/usr/sbin/nologin' 'ubuntu:x:1000:1000::/home/ubuntu:/bin/bash'
           'jkowalski:x:1001:1001:Jan Kowalski:/home/jkowalski:/bin/bash' 'ola:x:1002:1002::/home/ola:/bin/bash')
  [[ "$1" == passwd ]] || return 2
  if [[ -n "${2:-}" ]]; then printf '%s\n' "${l[@]}" | grep "^$2:"; else printf '%s\n' "${l[@]}"; fi
}
C="$(new_collected)"; mkdir "$C/cron"; : > "$C/cron/anna.nowak"; : > "$C/cron/www-data"   # crontab owners
echo "www.example.org" > "$DOMAINS"
REPORT="$TMPD/report-text.md"   # the report's text: the domains in its links, e-mail addresses and image names
printf '%s\n' '*/5 * * * * curl -fsS https://api.klient-sklep.pl/cron/run' '| app | registry.firma-xyz.pl/shop/worker:2.1 |' \
  'rsync -a /srv backup.acme-old.pl:/data' 'MAILTO=jan.kowalski@acme-mail.pl' 'deb https://download.docker.com/linux/ubuntu' \
  'https://github.com/someowner/app.git' '- postgresql@16-main.service' > "$REPORT"
HOST="testhost"; prepare_anonymization "$REPORT"
an() { printf '%s\n' "$1" | sed -E -f "$TMPD/anon.sed"; }
assert_eq "domain masked everywhere"   "$(an 'cert for www.example.org and example.org')" 'cert for www.exa***.org and exa***.org'
assert_eq "hostname masked"            "$(an 'host testhost.')"                    'host tes***.'
assert_eq "other words untouched"      "$(an 'examples and testhosts')"            'examples and testhosts'
assert_eq "hostname inside a name"     "$(an '/backup/testhost-db.sql testhost_worker')" '/backup/tes***-db.sql tes***_worker'
assert_eq "hostname in capitals"       "$(an 'TESTHOST')"                          'tes***'
assert_eq "domain from a link: everywhere" "$(an 'curl https://api.klient-sklep.pl/x; see klient-sklep.pl')" 'curl https://api.kli***.pl/x; see kli***.pl'
assert_eq "... from an image name"     "$(an '| app | registry.firma-xyz.pl/shop/worker:2.1 |')" '| app | registry.fir***.pl/shop/worker:2.1 |'
assert_eq "... from host:path"         "$(an 'rsync -a /srv backup.acme-old.pl:/data')" 'rsync -a /srv backup.acm***.pl:/data'
assert_eq "e-mail: name and domain"    "$(an 'MAILTO=jan.kowalski@acme-mail.pl')"  'MAILTO=jan***@acm***.pl'
assert_eq "e-mail: short name"         "$(an 'to jo@acme-mail.pl')"                'to j***@acm***.pl'
assert_eq "e-mail: role name stays"    "$(an 'root@acme-mail.pl git@github.com:x/y')" 'root@acm***.pl git@github.com:x/y'
assert_eq "e-mail at a public service" "$(an 'jan.nowak@gmail.com')"               'jan***@gmail.com'
assert_eq "systemd units untouched"    "$(an 'user@1000.service postgresql@16-main.service')" 'user@1000.service postgresql@16-main.service'
assert_eq "public services untouched"  "$(an 'https://download.docker.com/linux/ubuntu https://github.com/x/y')" \
                                       'https://download.docker.com/linux/ubuntu https://github.com/x/y'
assert_eq "bucket link"                "$(an 'aws s3 cp /b s3://acme-backups/db/')"  'aws s3 cp /b s3://acm***/db/'
assert_eq "account in a file name"     "$(an '/b/backup-jkowalski.tar.gz jkowalski_old')" '/b/backup-jko***.tar.gz jko***_old'
assert_eq "short account: whole word only" "$(an 'ola:ola x-ola')"                 'o***:o*** x-ola'
assert_eq "crontab owner from LDAP"    "$(an 'cron of anna.nowak')"                'cron of ann***'
assert_eq "system account untouched"   "$(an 'www-data:www-data ubuntu')"          'www-data:www-data ubuntu'
assert_eq "any home directory"         "$(an '/home/anna.nowak/x /home/jo/x /home/ubuntu/x')" '/home/ann***/x /home/j***/x /home/ubuntu/x'
assert_eq "... two short names in a row" "$(an '/home/jo /home/al')"               '/home/j*** /home/a***'
assert_eq "... not /home/ inside a link" "$(an 'https://shop.example/home/index')"  'https://shop.example/home/index'
HOST="ubuntu"; prepare_anonymization
assert_eq "generic hostname untouched" "$(an 'ubuntu-advantage-tools on ubuntu')"  'ubuntu-advantage-tools on ubuntu'
unset -f getent; rm -rf "$C"; C=""; : > "$DOMAINS"; HOST="testhost"; prepare_anonymization

echo "-- os-release values (inside a container the image chooses them): only the version's digits are used"
assert_eq "Ubuntu LTS"                 "$(os_ecosystem ubuntu 24.04 'Ubuntu 24.04.1 LTS')" 'Ubuntu:24.04:LTS'
assert_eq "Debian: major version"      "$(os_ecosystem debian 12.7 'Debian GNU/Linux 12')" 'Debian:12'
assert_eq "Alpine: major.minor"        "$(os_ecosystem alpine 3.20.3 'Alpine Linux v3.20')" 'Alpine:v3.20'
assert_eq "text after the digits: gone" "$(os_ecosystem alpine '3.20;touch x;/e;#' x)"     'Alpine:v3.20'
assert_eq "no digits: no ecosystem"    "$(os_ecosystem alpine 'x;/e;#' x)"                ''

echo "-- control characters (names chosen by other accounts)"
sc() { printf '%s\n' "$1" | strip_ctl; }
assert_eq "terminal escapes removed"   "$(sc $'a\e[7mb\a\rc\x7fd')"              'a[7mbcd'
assert_eq "C1, broken UTF-8 removed"   "$(sc $'x\xc2\x9by\xc2\x85z\x9b!')"       'xyz!'
assert_eq "tab, Polish letters kept"   "$(sc $'a\tb zażółć ęąśńź — →')"          $'a\tb zażółć ęąśńź — →'

echo "-- the report file"
: > "$FINDINGS"; : > "$BODY"; OUTPUT="$TMPD/report-test.md"
printf 'WARN\t12. Projects\t/srv/app/.env -----BEGIN PRIVATE KEY----- is world-readable (644)\n' >> "$FINDINGS"
printf 'WARN\t14. Hardening\tSUID/SGID files not from any package: /var/tmp/.x\n' >> "$FINDINGS"
SECTION="12. Projects"   # below: names other accounts or images choose, each trying to add a link, an image or HTML
finding WARN f_env_world '/srv/<!--/.env' 644
finding WARN f_env_world '/srv/[f](https://e.example/f)/.env' 644
header A B C
row '![t](https://e.example/t.png)' '[click](https://e.example/c)' '<b>bold</b>'
row '!eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.FAKESIGNATURE1(https://e.example/j.png)' 'Bearer FAKEBEARER123456\[x](https://e.example/b)' '<!-- hide'
out "**\`$(code '/srv/a`[l](https://e.example/l)`/composer.lock')\`**"
printf '%s\n' '   ```' '[after](https://e.example/a)' | block
printf '%s\n' '*/5 * * * * curl -fsS https://api.klient-sklep.pl/run' 'MAILTO=jan.kowalski@klient-sklep.pl' | block
out "Backups go to klient-sklep.pl too."   # the same domain, without a link: shortened as well
printf 'WARN\t13. Cron\tA job calls api.klient-sklep.pl\n' >> "$FINDINGS"
printf '## 14. Hardening\n\nlast line of the body\n' >> "$BODY"
term="$(build_report 1 2>&1)"; report="$(cat "$OUTPUT")"
assert_contains "domain from a link: shortened"           "$report" 'https://api.kli***.pl/run'
assert_contains "... and the e-mail address"              "$report" 'MAILTO=jan***@kli***.pl'
assert_contains "... and without a link"                  "$report" 'Backups go to kli***.pl too.'
assert_not_contains "... nowhere in full"                 "$report" 'klient-sklep'
assert_not_contains "... nor on the terminal"             "$term" 'klient-sklep'
assert_eq "the unmasked text is not left behind"          "$(ls "$TMPD"/report.raw 2>/dev/null)" ''
assert_contains "key marker in a name: next finding kept" "$report" "SUID/SGID files not from any package"
assert_contains "... and the rest of the report"          "$report" "last line of the body"
assert_contains "... and on the terminal"                 "$term" "SUID/SGID files not from any package"
assert_contains "name in a finding: escaped in the report" "$report" '/srv/\<!--/.env is world-readable'
assert_contains "... shown as it is on the terminal"      "$term" '/srv/<!--/.env is world-readable'
if python3 -I -c 'import markdown_it' 2>/dev/null; then
  html="$(python3 -I -c 'import sys; from markdown_it import MarkdownIt
print(MarkdownIt("commonmark").enable("table").render(sys.stdin.read()))' < "$OUTPUT")"
  assert_not_contains "rendered: no link from a name"     "$html" "<a "
  assert_not_contains "rendered: no image from a name"    "$html" "<img"
  assert_not_contains "rendered: no HTML from a name"     "$html" "<b>"
  assert_not_contains "rendered: no comment hiding the rest" "$html" "<!--"
  assert_contains "rendered: the name shown as text"      "$html" "![t](https://e.example/t.png)"
  assert_contains "rendered: the end of the report shown" "$html" "last line of the body"
else
  echo "  skipped: rendering (python3 markdown-it is not installed)"
fi
assert_contains "saved: its path shown"                   "$term" "Report: $OUTPUT"
OUTPUT="$TMPD/no-such-dir/report.md"
term="$(build_report 1 2>&1)"; st=$?
assert_eq "cannot be saved: exit status not 0"            "$(( st != 0 ))" 1
assert_contains "... saying so"                           "$term" "Could not save the report: $OUTPUT"
assert_not_contains "... never \"Report: …\""             "$term" "Report: "

echo "-- Markdown: names from outside are plain text"
assert_eq "md escapes \\ \` < [ ]"     "$(md 'a[b](c) <x> `y` \z')"               'a\[b\](c) \<x> \`y\` \\z'
assert_eq "md: one line"               "$(md $'a\nb')"                            'a b'
assert_eq "cell: an image is text"     "$(cell '![t](https://e.example/t.png)')"  '!\[t\](https://e.example/t.png)'
assert_eq "cell: \\ before | is text"  "$(cell 'a\|b')"                           'a\\\|b'
assert_eq "code span: \` cannot end it" "$(code 'a`b')"                           "a'b"
assert_eq "terminal: names as they are" "$(md 'a[b] \[c <d `e`' | md_plain)"      'a[b] \[c <d `e`'
assert_eq "mask + (: not a link"       "$(r '!eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.FAKESIGNATURE1(https://e.example/j.png)' | md_masks)" \
  '![JWT ***]\(https://e.example/j.png)'
F="$(mktemp)"; printf '%s\n' '  ```' 'x' '````' | block_to "$F"
assert_eq "code block: no early end"   "$(command grep -cE '^ {0,3}```' "$F")"    2
rm -f "$F"
unescaped() { sed -E 's/\\\\//g; s/\\[][<`|]//g; s/\[(JWT \*\*\*|PRIVATE KEY REMOVED)\]//g; s/[^][<`|]//g'; }
for s in 'base64:FAKEBASE64VALUE1234567890' 'Authorization: Bearer FAKEBEARER123456' 'https://user:FakePass@example.com' \
         'DB_PASSWORD=FakeSecret1' 'ghp_ABCDEFGHIJKLMNOPQRSTUVWX12' 'curl -u admin:FakePass' 'mysqldump -u root -pFAKEPASS' \
         'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.FAKESIGNATURE1' 'redis-cli -a FakePass' 'sk-ant-api03-FAKEFAKEFAKEFAKE123' \
         'PASSWORD="Fake pass"' 'Authorization: Token FakeTok99' 'htpasswd -b f admin FakePass5' 'mongosh -p FakePass7' \
         'smbclient //n/s -U u%FakePass10' 'https://hc-ping.com/0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b' 'zip -P FakePass8' \
         'echo FakePass6 | sudo -S x' 'SECRET_KEY_BASE=FakeSecret3'; do
  assert_eq "redaction keeps escapes: ${s:0:30}" \
    "$(cell "$s\\[x](https://e.example)<y>\`z\`|$s[w]\\|v" | redact_secrets | md_masks | unescaped)" ''
done

echo "-- table cells and texts"
assert_eq "cell escapes |"             "$(cell 'a|b')"                            'a\|b'
assert_eq "cell joins lines"           "$(cell $'a\nb')"                          'a b'
assert_eq "empty cell"                 "$(cell '')"                               '—'
assert_eq "text with value"            "$(m f_disk / 95)"                         'Disk / is 95% full'
assert_eq "missing key falls back"     "$(m no_such_key)"                         'no_such_key'
LANG_CODE=pl; load_lang
assert_eq "Polish text"                "$(m f_disk / 95)"                         'Dysk / zajęty w 95%'

echo "-- network shares that do not answer: names compared, nothing touched"
LANG_CODE=en; load_lang
DEAD_SHARES=(/mnt/nfs /home/jan)
assert_eq "the share itself"                  "$(dead_share /mnt/nfs)"                   /mnt/nfs
assert_eq "a path on it"                      "$(dead_share /mnt/nfs/a/b)"               /mnt/nfs
assert_eq "trailing slash"                    "$(dead_share /home/jan/)"                 /home/jan
assert_eq "a longer name is another place"    "$(dead_share /mnt/nfs2 || echo none)"     none
assert_eq "its parent is not on it"           "$(dead_share /home || echo none)"         none
assert_eq "... but with in, one is inside"    "$(dead_share /home in)"                   /home/jan
assert_eq "/ holds every share"               "$(dead_share / in)"                       /mnt/nfs
reset_state; DEAD_SHARES=(/mnt/nfs); SECTION="A"
share_skip /mnt/nfs/x; share_skip /mnt/nfs/y; share_skip /mnt in; share_skip /mnt in
SECTION="B"; share_skip /mnt/nfs
assert_eq "one note per share, path and section" "$(cat "$SKIPPED")" \
  $'A — /mnt/nfs (network share does not respond)\nA — /mnt (network share /mnt/nfs inside does not respond)\nB — /mnt/nfs (network share does not respond)'
assert_contains "... in the report too"       "$(cat "$BODY")" "_Skipped: /mnt (network share /mnt/nfs inside does not respond)._"
share_skip /srv && r=skipped || r=checked
assert_eq "a path elsewhere is checked"       "$r" checked
reset_state

finish
