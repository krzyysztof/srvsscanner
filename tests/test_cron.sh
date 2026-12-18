#!/usr/bin/env bash
# tests/test_cron.sh — lib/13-cron.sh: crontabs from fake collect-root.sh data.
set -uo pipefail
source "$ROOT/tests/lib.sh"
load_engine

echo "-- every account's crontab, without comments; the account name stays plain text"
C="$(new_collected)"; mkdir "$C/cron"
printf '# comment\n*/5 * * * * php /srv/app/artisan schedule:run > /dev/null 2>&1\n' > "$C/cron/deploy"
printf '0 3 * * * /usr/local/bin/backup\n' > "$C/cron/<!--x"   # a name that would hide the rest of the report
reset_state; SECTION="13. Cron"; section_cron 2>/dev/null
body="$(cat "$BODY")"; findings="$(cut -f1,3 "$FINDINGS")"
assert_contains "crontab in a code block"         "$body" $'**deploy**\n\n```\n*/5 * * * * php /srv/app/artisan schedule:run > /dev/null 2>&1\n```'
assert_not_contains "comments left out"           "$body" "# comment"
assert_contains "output to /dev/null → INFO"      "$findings" $'INFO\tCron (deploy): errors go to /dev/null'
assert_contains "name with Markdown: plain text"  "$body" '**\<!--x**'
assert_not_contains "... never raw"               "$body" '**<!--x**'
rm -rf "$C"

echo "-- variables in a crontab: only the well-known ones keep their value (fake values below)"
C="$(new_collected)"; mkdir "$C/cron"
printf '%s\n' 'SHELL=/bin/bash' 'PATH=/usr/local/bin:/usr/bin:/bin' 'MAILTO=root' 'DB_PASS=FakePass1' \
  'BACKUP_TARGET = "s3 bucket FakeName"' 'PATHX=FakeValue2' '0 3 * * * /usr/local/bin/backup' > "$C/cron/deploy"
reset_state; SECTION="13. Cron"; section_cron 2>/dev/null
body="$(cat "$BODY")"
assert_contains "SHELL, PATH, MAILTO shown"       "$body" $'SHELL=/bin/bash\nPATH=/usr/local/bin:/usr/bin:/bin\nMAILTO=root'
assert_contains "other values hidden"             "$body" $'DB_PASS=***\nBACKUP_TARGET = ***\nPATHX=***'
assert_not_contains "... not shown anywhere"      "$body" "Fake"
assert_contains "jobs shown as they are"          "$body" '0 3 * * * /usr/local/bin/backup'
rm -rf "$C"

finish
