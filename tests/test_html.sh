#!/usr/bin/env bash
# tests/test_html.sh — the HTML page (lib/html.sh): made from the finished .md, every text escaped, no scripts and nothing
# loaded, each part of the report in its place; the files build_report writes for each format.
set -uo pipefail
source "$ROOT/tests/lib.sh"
load_engine
W="$(mktemp -d)"
HOST="web01"; C=""; : > "$DOMAINS"

# Only the tags the converter writes, with only its attributes; links only inside the page (href="#…").
foreign_tag() {   # FILE → the first tag that is not ours (nothing = all fine)
  grep -o '<[^>]*>' "$1" | grep -vE '^<(!DOCTYPE html|/?(html|head|body|title|style|header|main|nav|section|footer|div|p|h[1-4]|dl|dt|dd|ol|ul|li|span|strong|code|pre|details|summary|table|thead|tbody|tr|th|td|a)|meta)( (class|id|lang|aria-labelledby|aria-hidden|charset|name|content|http-equiv)="[^"<>]*"| href="#[a-z0-9-]*")*>$' | head -1
}

echo "-- a report with every kind of block, and names other accounts choose"
reset_state
h2 "1. System"
header "$(m h_item)" "$(m h_value)"
row Host "$HOST"
row Kernel '<script>alert(1)</script>'
row Shop 'https://shop.klient-sklep.pl/x'
finding WARN 'Disk %s used in 91 percent' /var
finding OK 'System supported until %s' 2027-06-01
h3 Disks
printf '%s\n' 'Filesystem Size Used' '## not a heading' '</code></pre><script>alert(2)</script>' | block
h2 "6. SSH"
finding CRIT 'Root login over SSH (%s)' 'PermitRootLogin yes'
finding INFO 'SSH: %s failed logins' 412
header "$(m h_setting)" "$(m h_value)"
row permitrootlogin yes
h2 "12. Projects"
finding INFO 'File readable: %s' '"><img src=x onerror=alert(1)>'
finding WARN 'Name %s' 'x _(6. SSH)_'   # tries to move its finding to another section
header "$(m h_directory)" "$(m h_branch)" "$(m h_notes)"
row '/srv/[a](javascript:alert(1))' main '`whoami`'
row 'a | b' '**not ours**' 'R&amp;D'
out "**\`$(code '/srv/odd\')\`** — lockfile"
out "- \`$(code /srv/a)\` — no python"
skipped needs_sudo "MongoDB config"
h2 "13. Cron"
out "**$(md /etc/crontab)**"; out ""
printf '%s\n' '17 * * * * root cd / && run-parts --report /etc/cron.hourly' | block
close_section
appx ""; appx "### One"; appx ""; printf '%s\n' a | block_to "$APPENDIX"
appx ""; appx "### Two"; appx ""; printf '%s\n' a b | block_to "$APPENDIX"
appx ""; appx "### Five"; appx ""; printf '%s\n' a b c d e | block_to "$APPENDIX"
FORMAT=both; OUTPUT="$W/r.md"
term="$(build_report 3 2>&1)"; html="$(cat "$W/r.html")"
assert_eq "both: the .md and the .html, mode 600"        "$(stat -c '%n %a' "$W"/r.* | sed "s|$W/||" | paste -sd' ')" "r.html 600 r.md 600"
assert_contains "... both paths shown"                    "$term" "Report: $W/r.md"
assert_contains "..."                                     "$term" "Report: $W/r.html"
assert_eq "only our tags, links only inside the page"    "$(foreign_tag "$W/r.html")" ""
assert_contains "CSP: nothing may load or run"            "$html" "content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\""
assert_contains "a tag in a name: shown as text"          "$html" '<td>&lt;script&gt;alert(1)&lt;/script&gt;</td>'
assert_contains "... and quotes"                          "$html" 'File readable: &quot;&gt;&lt;img src=x onerror=alert(1)&gt;'
assert_contains "... inside a code block too"             "$html" '&lt;/code&gt;&lt;/pre&gt;&lt;script&gt;alert(2)&lt;/script&gt;'
assert_contains "a link in a name: text"                  "$html" '<td>/srv/[a](javascript:alert(1))</td>'
assert_contains "backticks in a name: text, not code"     "$html" '<td class="nw">`whoami`</td>'
assert_contains "\"|\" in a name: one cell"               "$html" '<td>a | b</td>'
assert_contains "an entity in a name: shown as written"   "$html" '<td class="nw">R&amp;amp;D</td>'
assert_contains "code ending in a backslash"              "$html" '<p class="label"><strong><code>/srv/odd\</code></strong> — lockfile</p>'
assert_contains "anonymization carried over"              "$html" 'https://shop.kli***.pl/x'
assert_not_contains "... the domain nowhere in full"      "$html" 'klient-sklep'
assert_contains "title from the .md (host shortened)"     "$html" "<title>Security report: web*** — $(date +%Y-%m-%d)</title>"
assert_not_contains "no notice block on the page"         "$html" 'No secrets ('

echo "-- summary, sections, contents"
assert_contains "verdict: critical"                       "$html" '<p class="verdict crit"><strong>Needs urgent attention</strong> — there are critical problems (1). Partial report: some checks need sudo.</p>'
assert_contains "tiles"                                   "$html" '<li class="tile warn"><span class="n">2</span><span class="l">WARNING</span></li>'
assert_contains "to fix: critical and warnings"           "$html" '<h3>To fix (3)</h3>'
assert_contains "... each with its section"               "$html" '<span>Root login over SSH (PermitRootLogin yes)</span><a class="where" href="#s2">→ 6. SSH</a>'
assert_contains "a name cannot move a finding"            "$html" '<span>Name x _(6. SSH)_</span><a class="where" href="#s3">→ 12. Projects</a>'
assert_contains "information folded"                      "$html" '<summary>Information (2)</summary>'
assert_contains "passed folded"                           "$html" '<summary>Passed (1)</summary>'
assert_contains "skipped checks"                          "$html" '<h3>Skipped (1)</h3>'
assert_contains "section heading with its levels"         "$html" '<h2 id="s1-h">1. System <span class="badge warn">1 WARNING</span> <span class="badge ok">1 OK</span></h2>'
assert_contains "its findings on top, OK too"             "$html" '<li class="f ok"><span class="badge ok">OK</span><span>System supported until 2027-06-01</span></li>'
assert_not_contains "the .md's own list not repeated"     "$html" "<strong>$(m findings_label):</strong>"
assert_contains "contents: worst level, number to fix"    "$html" '<li><a href="#s1"><span class="dot warn" aria-hidden="true"></span><span class="name">1. System</span><span class="cnt">1</span>'
assert_contains "... nothing found: hollow dot"           "$html" '<li><a href="#s4"><span class="dot" aria-hidden="true"></span><span class="name">13. Cron</span></a></li>'
assert_eq "\"## \" in a code block: no new section"       "$(grep -c '<section ' "$W/r.html")" 6
assert_contains "... it stays in the block"               "$html" $'Filesystem Size Used\n## not a heading'
assert_contains "a note"                                  "$html" '<p class="muted">Skipped: MongoDB config (needs sudo).</p>'
assert_contains "appendix: folded, 1 line"                "$html" '<summary>Show the list (1 line)</summary>'
assert_contains "... 5 lines"                             "$html" '<summary>Show the list (5 lines)</summary>'
assert_contains "footer: the scanner"                     "$html" "<p>$SCANNER_NAME $VERSION (en) · a file with no scripts"

echo "-- Polish: forms of \"linia\""
LANG_CODE=pl; load_lang
{ echo "# T"; echo; echo "## $(m summary)"; echo; echo "## $(m appendix)"
  for n in 1 2 5 12 22; do echo; echo "### $n"; echo '```'; seq "$n"; echo '```'; done; } > "$W/pl.md"
pl="$(md_to_html "$W/pl.md" 0 0 0 0 0)"
assert_eq "1 linia, 2 linie, 5 linii, 12 linii, 22 linie" "$(grep -o 'Pokaż listę ([^)]*)' <<<"$pl" | paste -sd,)" \
  "Pokaż listę (1 linia),Pokaż listę (2 linie),Pokaż listę (5 linii),Pokaż listę (12 linii),Pokaż listę (22 linie)"
assert_contains "no problems: verdict ok"                 "$pl" '<p class="verdict ok"><strong>Bez poważnych problemów</strong>'
LANG_CODE=en; load_lang

echo "-- HTML only, default names, write errors"
FORMAT=html; OUTPUT="$W/only.html"
term="$(build_report 3 2>&1)"
assert_eq "html: only the .html next to it"               "$(ls "$W" | grep only)" "only.html"
assert_contains "... its path shown"                      "$term" "Report: $W/only.html"
assert_eq "... no other path"                             "$(grep -c 'Report: ' <<<"$term")" 1
FORMAT=both; OUTPUT=""; REAL_HOME="$W/home"; mkdir "$W/home"
build_report 3 > /dev/null 2>&1
assert_eq "default name: same name, .md and .html"        "$(ls "$W/home/$(m report_dir)" | sed -E 's/[0-9-]+\././' | paste -sd' ')" "report-web.html report-web.md"
FORMAT=html; OUTPUT="$W/no-such-dir/x.html"
term="$(build_report 3 2>&1)"; st=$?
assert_eq "cannot be saved: exit status not 0"            "$(( st != 0 ))" 1
assert_contains "... saying so"                           "$term" "Could not save the report: $W/no-such-dir/x.html"
assert_not_contains "... never \"Report: …\""             "$term" "Report: "

echo "-- long hostile lines (time limit)"
long() { head -c "$1" /dev/zero | tr '\0' "$2"; }
{ echo "# T"; echo; echo "## S"; echo; echo "## X"; echo
  echo "| a |"; echo "| --- |"; printf '| %s |\n' "$(long 50000 '*' | sed 's/\*\*/**a /g')"
  printf '%s\n' "$(long 100000 '`')" "$(long 100000 '\')" "$(long 100000 '<')" "**$(long 100000 a)"; } > "$W/long.md"
s=$SECONDS; md_to_html "$W/long.md" 0 0 0 0 0 > "$W/long.html"; d=$((SECONDS - s))
assert_eq "4 lines of 100 000 characters: under 5 s"     "$(( d < 5 ))" 1
assert_eq "... the page still has only our tags"          "$(foreign_tag "$W/long.html")" ""

if command -v busybox >/dev/null && busybox awk 'BEGIN {}' 2>/dev/null; then
  awk() { busybox awk "$@"; }
  md_to_html "$W/r.md" 1 2 2 1 1 > "$W/bb.html"; unset -f awk
  md_to_html "$W/r.md" 1 2 2 1 1 > "$W/def.html"
  assert_eq "busybox awk: the same page"                  "$(cmp -s "$W/bb.html" "$W/def.html" && echo same)" same
else
  echo "  skipped: busybox awk is not installed"
fi

rm -rf "$W"
finish
