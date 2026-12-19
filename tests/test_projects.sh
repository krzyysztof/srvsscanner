#!/usr/bin/env bash
# tests/test_projects.sh — lib/12-projects.sh: nothing planted in scanned or current directories may run.
# Lockfiles: a json.py in the current directory must not be imported by python3.
# Git: git must never run where another account could change the repository. TRAP: every test repository has a
# core.fsmonitor command in its config that leaves a marker file if git ever runs it — the test fails if it appears.
set -uo pipefail
source "$ROOT/tests/lib.sh"
load_engine

echo "-- lockfiles: python3 never imports modules from the current directory"
if has python3; then
  P="$(mktemp -d)"; mkdir -p "$P/proj" "$P/cwd"
  printf '{"packages": [{"name": "acme/lib", "version": "1.2.3"}], "packages-dev": []}\n' > "$P/proj/composer.lock"
  printf '{"require": {"acme/lib": "^1.2"}}\n' > "$P/proj/composer.json"
  printf 'open("%s", "w").close()\n' "$P/TRAP_PY" > "$P/cwd/json.py"   # planted module: leaves a marker if imported
  : > "$BODY"; SEARCH_DIRS="$P/proj"; ROOTS=(); WEBROOTS=()
  (cd "$P/cwd" && section_projects >/dev/null 2>&1)
  assert_eq "planted json.py not imported"    "$([[ -e "$P/TRAP_PY" ]] && echo imported || echo 'not imported')" "not imported"
  assert_contains "lockfile still read"       "$(cat "$BODY")" "| acme/lib | 1.2.3 |"
  rm -rf "$P"
else
  echo "  skipped: python3 is not installed"
fi

echo "-- lockfiles: a directory name with Markdown in it stays plain text"
if has python3; then
  P="$(mktemp -d)"; d="$P/proj/a\`[l](x.example)\`<!--"; mkdir -p "$d"   # ` would end the code span early
  printf '{"packages": [{"name": "acme/lib", "version": "1.2.3"}], "packages-dev": []}\n' > "$d/composer.lock"
  : > "$BODY"; : > "$APPENDIX"; SEARCH_DIRS="$P/proj"; ROOTS=(); WEBROOTS=()
  section_projects >/dev/null 2>&1
  assert_contains "path in a code span: \` cannot end it" "$(cat "$BODY")" "**\`$P/proj/a'[l](x.example)'<!--/composer.lock\`**"
  assert_contains "appendix heading: escaped" "$(cat "$APPENDIX")" "### $P/proj/a"'\`\[l\](x.example)\`\<!--/composer.lock'
  rm -rf "$P"
fi

echo "-- private keys: a name with a newline or | is still one file, and still checked"
K="$(mktemp -d)"; mkdir -p "$K/proj"; chmod 755 "$K" "$K/proj"   # mktemp -d, umask 077: 700, nobody else gets in
: > "$K/proj/"$'two\nlines|x.key'; chmod 644 "$K/proj/"$'two\nlines|x.key'
: > "$BODY"; : > "$FINDINGS"; SEARCH_DIRS="$K/proj"; ROOTS=(); WEBROOTS=()
section_projects >/dev/null 2>&1
assert_contains "one row, newline and | shown as ?"  "$(cat "$BODY")" "| $K/proj/two?lines?x.key |"
assert_contains "world-readable → CRIT"             "$(cut -f1,3 "$FINDINGS")" $'CRIT\tKey '"$K/proj/two?lines?x.key is world-readable (644)"
rm -rf "$K"

echo "-- keys and .env: a directory that keeps others out protects what is in it"
K="$(mktemp -d)"; mkdir -p "$K/proj/open" "$K/proj/closed"; chmod 755 "$K" "$K/proj" "$K/proj/open"
chmod 700 "$K/proj/closed"
: > "$K/proj/closed/a.key"; : > "$K/proj/closed/.env"; : > "$K/proj/open/.env"
chmod 644 "$K/proj/closed/a.key" "$K/proj/closed/.env" "$K/proj/open/.env"   # others may read them…
: > "$BODY"; : > "$FINDINGS"; SEARCH_DIRS="$K/proj"; ROOTS=(); WEBROOTS=()
section_projects >/dev/null 2>&1
fnd="$(cut -f1,3 "$FINDINGS")"; body="$(cat "$BODY")"
assert_not_contains "key behind a 700 directory: no CRIT" "$fnd" "a.key"
assert_contains "... the table says why"         "$(grep -F "| $K/proj/closed/a.key |" <<<"$body")" \
  "| directory $K/proj/closed (700) keeps others out |"
assert_not_contains ".env behind it: no WARN"   "$fnd" "closed/.env"
assert_contains ".env on an open path → WARN"   "$fnd" $'WARN\t'"$K/proj/open/.env is world-readable (644)"
rm -rf "$K"

echo "-- keys in root-only places (collector data): the directories decide who gets there"
K="$(mktemp -d)"; mkdir "$K/proj"; C="$(new_collected)"
printf '%s\n' "/etc/ssl/private/a.key|root:root|644" "/srv/web/b.key|root:root|644" "/root/.ssh/id_ed25519|root:root|644" \
  "/srv/app/c.key|root:www-data|640" "/srv/pub/d.key|root:www-data|640" "/srv/pub/e.key|root:root|644" \
  "/home/jan/proj/f.key|jan:jan|644" > "$C/keys_perm.txt"
dir_mode() { case "$1" in   # fake directories: mode, owner uid, group gid, group name
  /etc/ssl/private) echo "710 0 110 ssl-cert" ;; /srv/web) echo "750 0 33 www-data" ;; /root) echo "700 0 0 root" ;;
  /srv/app) echo "750 0 0 root" ;; /home/jan) echo "750 1001 1001 jan" ;; *) echo "755 0 0 root" ;; esac; }
group_private() { [[ "$1" == "$2" ]]; }   # fake accounts: each one's own group, nobody else in it
: > "$BODY"; : > "$FINDINGS"; SEARCH_DIRS="$K/proj"; ROOTS=(); WEBROOTS=()
section_projects >/dev/null 2>&1
fnd="$(cut -f1,3 "$FINDINGS")"; body="$(cat "$BODY")"
assert_not_contains "/etc/ssl/private (710 root:ssl-cert): no finding" "$fnd" "a.key"
assert_contains "... the table says why"         "$(grep -F "| /etc/ssl/private/a.key |" <<<"$body")" \
  "| directory /etc/ssl/private (710) lets in only group ssl-cert |"
assert_contains "644 behind 750 root:www-data → readable by www-data" "$fnd" \
  $'WARN\tKey /srv/web/b.key is readable by group www-data (644)'
assert_not_contains "/root (700): no finding"   "$fnd" "id_ed25519"
assert_not_contains "group www-data cannot get into /srv/app (750 root:root)" "$fnd" "c.key"
assert_not_contains "a user's own group lets only that user in (/home/jan 750 jan:jan)" "$fnd" "f.key"
assert_contains "open path, group-readable → WARN, as before" "$fnd" $'WARN\tKey /srv/pub/d.key is readable by group www-data (640)'
assert_contains "open path, world-readable → CRIT, as before" "$fnd" $'CRIT\tKey /srv/pub/e.key is world-readable (644)'
source "$ROOT/offline/lib/12-projects.sh"   # the real dir_mode again
rm -rf "$K" "$C"; C=""

has git || { echo "  skipped: git is not installed"; finish; exit; }

export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1   # independent of the developer's git config
umask 022
W="$(mktemp -d)"; R="$W/roots"; MARK="$W/TRAP_RAN"; TODAY="$(date +%F)"
REAL_GIT="$(command -v git)"
# setup only — the trap is switched off here, so building the repositories cannot fire it
gt() { "$REAL_GIT" -c core.fsmonitor=false -c user.name=t -c user.email=t@t -c commit.gpgsign=false -c init.defaultBranch=main "$@"; }
mkrepo() {   # DIR → one commit, one locally modified file, origin, and the trap
  mkdir -p "$1" && gt -C "$1" init -q && echo a > "$1/f" && gt -C "$1" add f && gt -C "$1" commit -q -m init \
    && echo b >> "$1/f" && gt -C "$1" remote add origin https://github.com/someowner/app.git \
    && gt -C "$1" config core.fsmonitor "touch $MARK; false"
}
short() { gt -C "$1" rev-parse --short=7 HEAD; }

mkrepo "$R/own"                                                                          # only we can change it
mkrepo "$R/shared";   chmod o+w "$R/shared/.git/config"                                   # config writable by all
mkrepo "$R/packed";   gt -C "$R/packed" pack-refs --all; chmod o+w "$R/packed/.git"       # commit only in packed-refs
mkrepo "$R/detached"; gt -C "$R/detached" checkout -q --detach; chmod o+w "$R/detached"   # work tree writable by all
mkrepo "$W/base";     gt -C "$W/base" worktree add -q -b feature "$R/linked"              # ".git" is a file
mkrepo "$R/evil";     chmod o+w "$R/evil/.git"; printf 'ref: refs/heads/../../../../etc/passwd\n' > "$R/evil/.git/HEAD"
c_own="$(short "$R/own")"; c_shared="$(short "$R/shared")"; c_packed="$(short "$R/packed")"
c_detached="$(short "$R/detached")"; c_base="$(short "$W/base")"

# fake git in PATH: logs every call, then runs the real one
mkdir -p "$W/bin"
cat > "$W/bin/git" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$W/git.log"
exec "$REAL_GIT" "\$@"
EOF
chmod +x "$W/bin/git"
PATH="$W/bin:$PATH"

run() { : > "$BODY"; : > "$FINDINGS"; : > "$W/git.log"; SEARCH_DIRS="$1"; ROOTS=(); WEBROOTS=(); SHARE_NOTED=()
        section_projects >/dev/null 2>&1
        body="$(cat "$BODY")"; findings="$(cut -f1,3 "$FINDINGS")"; calls="$(cat "$W/git.log")"; }

run "$R"
echo "-- the trap never fires"
assert_eq "no command from a repository config ran" "$([[ -e "$MARK" ]] && echo ran || echo 'did not run')" "did not run"
assert_contains "git runs with fsmonitor off"       "$calls" "core.fsmonitor=false"
assert_contains "git runs with hooks off"           "$calls" "core.hooksPath=/dev/null"
assert_not_contains "no safe.directory='*'"         "$calls" "safe.directory=*"
for x in shared packed detached linked evil; do
  assert_not_contains "git not run in: $x"          "$calls" "$R/$x"
done

echo "-- what the report shows"
assert_contains "own repo: full row from git"       "$body" "| $R/own | main | $c_own | $TODAY | 1 | https://github.com/som***/app.git |"
assert_contains "own repo: local changes → INFO"    "$findings" $'INFO\t'"$R/own: 1 locally modified files"
assert_contains "shared: plain text, no git"        "$body" "| $R/shared | main | $c_shared | — | — | https://github.com/som***/app.git |"
assert_contains "commit from packed-refs"           "$body" "| $R/packed | main | $c_packed | — | — |"
assert_contains "detached HEAD"                     "$body" "| $R/detached | HEAD | $c_detached | — | — |"
assert_contains "linked work tree (.git file)"      "$body" "| $R/linked | feature | $c_base | — | — | https://github.com/som***/app.git |"
assert_contains "HEAD pointing outside ignored"     "$body" "| $R/evil | — | — | — | — |"
assert_not_contains "no INFO without git status"    "$findings" "$R/shared:"
assert_contains "note why git was skipped"          "$body" "another account can modify the repository"

echo "-- only our own repositories: no note"
mkrepo "$W/solo/mine"
run "$W/solo"
assert_not_contains "no note when git ran everywhere" "$body" "another account can modify"
assert_eq "trap still never fired"                  "$([[ -e "$MARK" ]] && echo ran || echo 'did not run')" "did not run"

echo "-- who can write"
assert_eq "root-owned 644 file → trusted"           "$(only_owner_writes /etc/passwd && echo yes || echo no)" yes
assert_eq "/tmp (anyone writes) → not trusted"      "$(only_owner_writes /tmp && echo yes || echo no)" no
U="$EUID"; G="$(id -g)"; : > "$W/gw"; chmod 664 "$W/gw"   # file writable by our group (Ubuntu umask 002)
FAKE_MEMBERS=""; FAKE_WWW_GID=33
getent() {   # fake account database: "me" (our uid, own group) and www-data
  case "$1 ${2:-}" in
    "passwd $U") echo "me:x:$U:$G::/home/me:/bin/bash" ;;
    "group $G")  echo "me:x:$G:$FAKE_MEMBERS" ;;
    "passwd ")   printf '%s\n' "me:x:$U:$G::/home/me:/bin/bash" "www-data:x:33:$FAKE_WWW_GID::/var/www:/usr/sbin/nologin" ;;
  esac
}
ow() { GROUP_PRIVATE=(); only_owner_writes "$W/gw" && echo yes || echo no; }
assert_eq "group write, our private group → trusted"   "$(ow)" yes
FAKE_MEMBERS="www-data"
assert_eq "group write, www-data a member → not"       "$(ow)" no
FAKE_MEMBERS=""; FAKE_WWW_GID="$G"
assert_eq "group write, www-data's main group → not"   "$(ow)" no
unset -f getent

rm -rf "$W"
echo "-- search roots on a network share that does not answer, or with one inside: skipped, with a note"
K="$(mktemp -d)"; mkdir -p "$K/a" "$K/b/nfs" "$K/c"; chmod 755 "$K" "$K/a" "$K/b" "$K/b/nfs" "$K/c"
for d in a b c; do printf 'X=1\n' > "$K/$d/.env"; chmod 644 "$K/$d/.env"; done
DEAD_SHARES=("$K/a" "$K/b/nfs"); run "$K/a $K/b $K/c"; DEAD_SHARES=()
assert_contains "a root on the share: a note"   "$body" "_Skipped: $K/a (network share does not respond)._"
assert_contains "a share inside a root: a note" "$body" "_Skipped: $K/b (network share $K/b/nfs inside does not respond)._"
assert_contains "the other roots are searched"  "$findings" "$K/c/.env is world-readable"
assert_not_contains "... not those two"         "$findings" "$K/a/.env"
assert_not_contains "... (the second one)"      "$findings" "$K/b/.env"
DEAD_SHARES=(/home); run "$K/c"; DEAD_SHARES=()
assert_eq "/home on one: its .ssh not looked at, one note" "$(grep -c '^_Skipped: /home (network share does not respond)._$' <<<"$body")" 1
rm -rf "$K"

finish
