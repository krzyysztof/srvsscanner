#!/usr/bin/env bash
# tests/test_databases.sh — lib/11-databases.sh: PostgreSQL, MySQL/MariaDB, Redis, MongoDB configuration
# from fake files under SYSROOT (and fake collect-root.sh data). All passwords below are fake.
set -uo pipefail
source "$ROOT/tests/lib.sh"
load_engine

MYSQLD=yes
has() { case "$1" in mysqld) [[ "$MYSQLD" == yes ]] ;; mariadbd) return 1 ;; *) command -v "$1" >/dev/null 2>&1 ;; esac; }
REDIS_V=""; redis_major() { printf '%s' "$REDIS_V"; }   # the Redis version is fake too: unknown unless a test sets it

run() { reset_state; SECTION="11. Databases"; section_databases 2>/dev/null; close_section
        body="$(cat "$BODY")"; findings="$(cut -f1,3 "$FINDINGS")"; }

# put FILE CONTENT: write a fake system file under SYSROOT
put() { mkdir -p "$(dirname "$SYSROOT$1")"; printf '%s\n' "$2" > "$SYSROOT$1"; }

echo "-- weak configuration of all four, read straight from the files (no root data)"
SYSROOT="$(mktemp -d)"; C=""
put /etc/postgresql/16/main/postgresql.conf "listen_addresses = '*'   # all
ssl = off
password_encryption = md5"
put /etc/postgresql/16/main/pg_hba.conf "local   all all               trust
host    all all 0.0.0.0/0     trust
hostssl all all ::/0          trust
# host  all all 10.0.0.0/8    trust
host    all all 10.0.0.0/8    trust # internal network
host    all all 127.0.0.1/32  scram-sha-256"
put /etc/mysql/my.cnf "[client]
password = FakeClientPass1
[mysqld]
bind-address = 0.0.0.0
local_infile = 1
skip-grant-tables
!includedir /etc/mysql/conf.d/"
# debian.cnf (maintenance password) normally sits in /etc/mysql/, outside the files read; here it is in conf.d/,
# which my.cnf includes: only the explicit exclusion keeps it out
put /etc/mysql/conf.d/debian.cnf "[client]
password = FakeDebianPass1
[mysqld]
port = 3999"   # a key that is shown: tells whether the file was read at all
put /etc/redis/redis.conf "bind 0.0.0.0
protected-mode no"
put /etc/mongod.conf "net:
  bindIpAll: true"
run
assert_contains "PostgreSQL on * without SSL → WARN" "$findings" $'WARN\tPostgreSQL listens on all interfaces without SSL (/etc/postgresql/16/main/postgresql.conf)'
assert_contains "md5 passwords → INFO"           "$findings" $'INFO\t'"$(m f_pg_md5)"
assert_contains "3 network trust rules → CRIT"   "$findings" $'CRIT\tPostgreSQL (/etc/postgresql/16/main/pg_hba.conf): 3 trust rules'
assert_contains "MySQL on 0.0.0.0 → WARN"        "$findings" $'WARN\tMySQL listens on all interfaces (bind-address 0.0.0.0)'
assert_contains "local_infile → WARN"            "$findings" $'WARN\tMySQL local_infile enabled'
assert_contains "skip-grant-tables → CRIT"       "$findings" $'CRIT\tMySQL skip-grant-tables'
assert_contains "Redis open → CRIT"              "$findings" $'CRIT\tRedis listens on all interfaces without a password'
assert_contains "Redis protected-mode off → WARN" "$findings" $'WARN\tRedis protected-mode off without a password'
assert_contains "MongoDB open → CRIT"            "$findings" $'CRIT\tMongoDB listens on all interfaces without authorization'
assert_contains "real paths shown"               "$body" '**MySQL/MariaDB** (`/etc/mysql/my.cnf`)'
assert_not_contains "test directory never shown" "$body$findings" "$SYSROOT"
assert_not_contains "[client] password not shown" "$body$findings" "FakeClientPass1"
assert_not_contains "debian.cnf password not shown" "$body$findings" "FakeDebianPass1"
assert_not_contains "debian.cnf never read"      "$body" "3999"
rm -rf "$SYSROOT"

echo "-- safe configuration: local only, SSL, passwords set — no warnings, no password values"
SYSROOT="$(mktemp -d)"
put /etc/postgresql/16/main/postgresql.conf "listen_addresses = 'localhost'
ssl = on
password_encryption = scram-sha-256"
put /etc/postgresql/16/main/pg_hba.conf "local all all peer"
put /etc/mysql/my.cnf "[mysqld]
bind-address = 127.0.0.1"
put /etc/redis/redis.conf "bind 127.0.0.1 -::1
requirepass FakeRedisPass1"
put /etc/mongod.conf "net:
  bindIp: 127.0.0.1
security:
  authorization: enabled"
run
assert_eq "no findings at all"                   "$findings" ""
assert_contains "Redis: password required = yes" "$body" "| password required | yes |"
assert_not_contains "Redis password not shown"   "$body" "FakeRedisPass1"
rm -rf "$SYSROOT"

echo "-- root data wins over what the account can read, matched by the real path"
SYSROOT="$(mktemp -d)"; C="$(new_collected)"
put /etc/postgresql/16/main/postgresql.conf "listen_addresses = 'localhost'"
put /etc/postgresql/16/main/pg_hba.conf "local all all peer"
put /etc/redis/redis.conf "bind 127.0.0.1"
echo '/etc/postgresql/16/main/pg_hba.conf|3' > "$C/pg_hba.txt"
echo '/etc/redis/redis.conf|0.0.0.0||0' > "$C/redis.txt"
MYSQLD=no
run
assert_contains "pg_hba from root data → CRIT"   "$findings" $'CRIT\tPostgreSQL (/etc/postgresql/16/main/pg_hba.conf): 3 trust rules'
assert_contains "Redis from root data → CRIT"    "$findings" $'CRIT\tRedis listens on all interfaces without a password'
rm -rf "$SYSROOT" "$C"

echo "-- address lists and booleans: '::' is all of IPv6, ::1 is local only, ssl = true means on"
SYSROOT="$(mktemp -d)"; C=""
put /etc/postgresql/16/main/postgresql.conf "listen_addresses = '::'
ssl = off"
put /etc/postgresql/16/second/postgresql.conf "listen_addresses = '*'
ssl = true"
put /etc/mongod.conf "net:
  bindIp: 127.0.0.1,::1"
run
assert_contains "PostgreSQL on '::' without SSL → WARN" "$findings" $'WARN\tPostgreSQL listens on all interfaces without SSL (/etc/postgresql/16/main/postgresql.conf)'
assert_not_contains "ssl = true is SSL on"       "$findings" "without SSL (/etc/postgresql/16/second/"
assert_contains "MongoDB on 127.0.0.1,::1 → WARN only" "$findings" $'WARN\tMongoDB authorization disabled'
assert_not_contains "... ::1 is not all interfaces" "$findings" "MongoDB listens on all interfaces"
rm -rf "$SYSROOT"

echo "-- PostgreSQL read as the server reads it: includes where they stand, conf.d, then postgresql.auto.conf"
SYSROOT="$(mktemp -d)"; C=""; MYSQLD=no; P=/etc/postgresql/16/main; A=/var/lib/postgresql/16/main/postgresql.auto.conf
pg_row() { grep -F "| $1 |" <<<"$body"; }   # the table row of one setting
put $P/postgresql.conf "data_directory = '/var/lib/postgresql/16/main'
listen_addresses = 'localhost'
ssl = on
include 'extra/ssl.conf'           # relative: from this file's directory
include_if_exists 'missing.conf'   # missing: skipped, as the server does
include_dir = 'conf.d'
port = 5433"
put $P/extra/ssl.conf "ssl = off"
put $P/conf.d/Z-net.conf "listen_addresses = '*'"
put $P/conf.d/a-net.conf "listen_addresses = '0.0.0.0'"   # byte order: Z before a, so this one is read last
put $P/conf.d/.hidden.conf "ssl = on"                       # hidden: the server skips it
put $P/conf.d/b.conf.bak "ssl = on"                         # not .conf: skipped
put $P/conf.d/c-port.conf "port = 6000"                     # the line after include_dir wins
put $A "# Do not edit this file manually!
log_connections = 'on'"
run
assert_contains "conf.d, last file in byte order"   "$(pg_row listen_addresses)" "| 0.0.0.0 | $P/conf.d/a-net.conf |"
assert_contains "include, relative path"         "$(pg_row ssl)" "| off | $P/extra/ssl.conf |"
assert_contains "a line after include_dir wins"  "$(pg_row port)" "| 5433 | $P/postgresql.conf |"
assert_contains "postgresql.auto.conf is read"   "$(pg_row log_connections)" "| on | $A |"
assert_contains "not set anywhere"               "$(pg_row password_encryption)" "| — | — |"
assert_contains "so: all interfaces, no SSL → WARN" "$findings" $'WARN\tPostgreSQL listens on all interfaces without SSL'
assert_not_contains "every file could be read"  "$(cat "$SKIPPED")" "postgresql"
rm -rf "$SYSROOT"

echo "-- postgresql.auto.conf (ALTER SYSTEM) overrides postgresql.conf; nothing else from it leaves"
SYSROOT="$(mktemp -d)"
put $P/postgresql.conf "listen_addresses = 'localhost'   # no data_directory: Debian's default
ssl = off"
put $A "listen_addresses = '*'
primary_conninfo = 'host=10.0.0.5 user=replicator password=FakeReplPass1'"
run
assert_contains "ALTER SYSTEM wins → WARN"       "$findings" $'WARN\tPostgreSQL listens on all interfaces without SSL'
assert_contains "... and the table says where from" "$(pg_row listen_addresses)" "| * | $A |"
assert_not_contains "replication password never shown" "$body$findings" "FakeReplPass1"
rm -rf "$SYSROOT"

echo "-- PostgreSQL syntax: any case, \"=\" optional, quotes, comments"
SYSROOT="$(mktemp -d)"
put $P/postgresql.conf "LISTEN_ADDRESSES '*'   # any case, no equal sign
ssl=off# a comment right after the value
password_encryption = 'md5' # it's md5
log_connections = 'a''b#c'  # a quote inside quotes, and a # that is no comment"
run
assert_contains "upper case, no \"=\""           "$(pg_row listen_addresses)" "| * |"
assert_contains "comment right after a value"    "$(pg_row ssl)" "| off |"
assert_contains "md5 → INFO"                     "$findings" $'INFO\t'"$(m f_pg_md5)"
assert_contains "'' and # inside quotes"         "$(pg_row log_connections)" "| a'b#c |"
rm -rf "$SYSROOT"

echo "-- PostgreSQL: a file that includes itself and a named pipe in conf.d end the read; no access is noted"
SYSROOT="$(mktemp -d)"
put $P/postgresql.conf "include 'postgresql.conf'
include_dir 'conf.d'
listen_addresses = '*'"
mkfifo "$SYSROOT$P/conf.d/pipe.conf"
r="$(timeout 30 bash -c "$(declare -f pg_read); PG_CONF=$(printf '%q' "$PG_CONF"); pg_read \"\$1\" \"\$2\"" _ "$SYSROOT" "$P/postgresql.conf")"
assert_eq "the read ends"                        "$?" 0
assert_contains "... with the value"             "$r" $'listen_addresses\t'"$P/postgresql.conf"$'\t*'
rm -rf "$SYSROOT"; SYSROOT="$(mktemp -d)"
put $P/postgresql.conf "listen_addresses = 'localhost'"; put $A "listen_addresses = '*'"
chmod 000 "$SYSROOT${A%/*}"   # the data directory: postgres only
run
if (( EUID )); then   # root reads everything
  assert_contains "a file this account cannot read is noted" "$(cat "$SKIPPED")" "$A (needs sudo)"
  assert_contains "... under the table, after a blank line" "$body" "| log_connections | — | — |"$'\n\n_'
  assert_not_contains "... and what it would set is unknown" "$findings" "without SSL"
fi
chmod 700 "$SYSROOT${A%/*}"; rm -rf "$SYSROOT"

echo "-- PostgreSQL from root data (collect-root.sh reads the data directory), matched by the real path"
SYSROOT="$(mktemp -d)"; C="$(new_collected)"
put $P/postgresql.conf "listen_addresses = 'localhost'"
printf '%s\t%s\t%s\t%s\n' "$P/postgresql.conf" listen_addresses "$A" "*" "$P/postgresql.conf" ssl "" "" > "$C/pg_conf.txt"
run
assert_contains "root data → WARN"               "$findings" $'WARN\tPostgreSQL listens on all interfaces without SSL'
assert_contains "... with where it comes from"   "$(pg_row listen_addresses)" "| * | $A |"
rm -rf "$SYSROOT" "$C"; C=""

echo "-- collect-root.sh: the same PostgreSQL reader, and its output as the scan reads it"
CR="$ROOT/offline/collect-root.sh"; LB="$ROOT/offline/lib/11-databases.sh"
assert_eq "PG_CONF as in lib/11-databases.sh"    "$(grep '^PG_CONF=' "$CR")" "$(grep '^PG_CONF=' "$LB")"
for x in pg_read pg_conf; do
  assert_eq "$x() as in lib/11-databases.sh"     "$(sed -n "/^$x() {/,/^}/p" "$CR")" "$(sed -n "/^$x() {/,/^}/p" "$LB")"
done
SYSROOT="$(mktemp -d)"; put $P/postgresql.conf "listen_addresses = '*'"
r="$(OUT="$SYSROOT"; eval "$(sed -n '/^for f in \/etc\/postgresql\/\*\/\*\/postgresql.conf/,/^done/p' "$CR" \
       | sed "s#/etc/postgresql/#$SYSROOT/etc/postgresql/#")"; cat "$SYSROOT/pg_conf.txt")"
assert_contains "one line: file, key, where from, value" "$r" \
  "$SYSROOT$P/postgresql.conf"$'\t'"listen_addresses"$'\t'"$SYSROOT$P/postgresql.conf"$'\t*'
rm -rf "$SYSROOT"

echo "-- MongoDB bindIp \"*\" (all interfaces since MongoDB 4.2)"
SYSROOT="$(mktemp -d)"
put /etc/mongod.conf 'net:
  bindIp: "*"'
run
assert_contains "bindIp * → CRIT"                "$findings" $'CRIT\tMongoDB listens on all interfaces without authorization'
rm -rf "$SYSROOT"

echo "-- nothing installed"
SYSROOT="$(mktemp -d)"; C=""
run
assert_contains "says there are none"            "$body" "No database servers installed on the host"
rm -rf "$SYSROOT"

echo "-- MySQL/MariaDB: option files as the server reads them — order, !include(dir), [groups], values"
B="$(mktemp -d)"   # fake server binaries: which product and version my_ver reads from --version
printf '#!/bin/sh\necho "/usr/sbin/mysqld  Ver 8.0.40-0ubuntu0.24.04.1 for Linux on x86_64 ((Ubuntu))"\n' > "$B/mysqld"
chmod +x "$B/mysqld"
assert_eq "my_ver: MySQL 8.0"                    "$(PATH="$B:$PATH" my_ver)" "mysql 8.0"
printf '#!/bin/sh\necho "/usr/sbin/mariadbd  Ver 10.11.6-MariaDB-0+deb12u1 for debian-linux-gnu on x86_64 (Debian 12)"\n' > "$B/mariadbd"
chmod +x "$B/mariadbd"
assert_eq "my_ver: MariaDB 10.11"                "$(PATH="$B:$PATH" my_ver)" "mariadb 10.11"
rm -rf "$B"
MY_V=""; my_ver() { printf '%s' "$MY_V"; }   # from here on the fake server's version: unknown unless a test sets it
UBU=$'!includedir /etc/mysql/conf.d/\n!includedir /etc/mysql/mysql.conf.d/'   # /etc/mysql/my.cnf on Ubuntu
BIND0=$'WARN\tMySQL listens on all interfaces (bind-address 0.0.0.0)'
INFILE=$'WARN\tMySQL local_infile enabled — allows reading client files'
SKIPG=$'CRIT\tMySQL skip-grant-tables — no authentication at all'
my_run() {   # my_run MY.CNF [PATH CONTENT]… — /etc/mysql/my.cnf and other files of a fake server, then the scan
  SYSROOT="$(mktemp -d)"; C=""; MYSQLD=yes; put /etc/mysql/my.cnf "$1"; shift
  while (($#)); do put "$1" "$2"; shift 2; done; run; rm -rf "$SYSROOT"; }
my_run "$UBU" /etc/mysql/conf.d/mysql.cnf $'[mysql]\nlocal-infile = 1' \
  /etc/mysql/mysql.conf.d/mysqld.cnf $'[mysqld]\nbind-address = 127.0.0.1\nmysqlx-bind-address = 127.0.0.1'
assert_eq "Ubuntu files: local-infile in [mysql] is the client's → nothing" "$findings" ""
assert_contains "files listed in the order the server reads them" "$body" \
  '**MySQL/MariaDB** (`/etc/mysql/my.cnf /etc/mysql/conf.d/mysql.cnf /etc/mysql/mysql.conf.d/mysqld.cnf`)'
my_run "$UBU" /etc/mysql/conf.d/zz.cnf $'[mysqld]\nbind-address = 0.0.0.0' \
  /etc/mysql/mysql.conf.d/mysqld.cnf $'[mysqld]\nbind-address = 127.0.0.1'
assert_eq "conf.d comes before mysql.conf.d: 127.0.0.1 wins" "$findings" ""
my_run "$UBU"$'\n[mysqld]\nbind-address = 0.0.0.0' /etc/mysql/mysql.conf.d/mysqld.cnf $'[mysqld]\nbind-address = 127.0.0.1'
assert_contains "set in my.cnf after !includedir: it wins" "$findings" "$BIND0"
my_run $'[mysqld]\nbind-address = 127.0.0.1' /etc/my.cnf $'[mysqld]\nbind-address = 0.0.0.0'
assert_eq "/etc/my.cnf is read first, /etc/mysql/my.cnf wins" "$findings" ""
my_run $'[mysqld]\nbind-address = 127.0.0.1' /etc/mysql/conf.d/x.cnf $'[mysqld]\nbind-address = 0.0.0.0'
assert_eq "a directory no !includedir names is not read" "$findings" ""
my_run $'!includedir /etc/mysql/conf.d\n!include /etc/mysql/extra.conf' \
  /etc/mysql/conf.d/a.cnf $'[mysqld]\nbind-address = 0.0.0.0' /etc/mysql/conf.d/Z.cnf $'[mysqld]\nbind-address = 10.0.0.5' \
  /etc/mysql/conf.d/b.cnf.bak $'[mysqld]\nlocal-infile = 1' /etc/mysql/extra.conf $'[mysqld]\nskip-grant-tables'
assert_contains "!includedir: byte order, Z.cnf before a.cnf" "$findings" "$BIND0"
assert_not_contains "... only names ending in .cnf" "$findings" "local_infile"
assert_contains "!include: one file, any name"   "$findings" "$SKIPG"
my_run $'[mysqld]\nbind-address = 127.0.0.1\nlocal-infile'
assert_contains "local-infile without a value is ON" "$findings" "$INFILE"
assert_contains "... and shown as ON"            "$body" "| local-infile | ON |"
my_run $'[mysqld]\nbind-address = 127.0.0.1\nlocal_infile = 1\nskip-local-infile'
assert_eq "skip-local-infile turns it off again" "$findings" ""
my_run $'[mysqld]\nbind-address = 127.0.0.1\nloose-local-infile = TRUE'
assert_contains "loose- prefix, TRUE → ON"       "$findings" "$INFILE"
my_run $'[mysqld]\nbind-address = 127.0.0.1\nenable-local-infile'
assert_contains "enable-local-infile → ON"       "$findings" "$INFILE"
my_run $'[mysqld]\nbind-address = 127.0.0.1\nskip-local-infile = 0'
assert_contains "skip-local-infile = 0 → ON (a double negation, as in the server)" "$findings" "$INFILE"
my_run $'[mysqld]\nskip-networking = 0\nbind-address = 0.0.0.0'
assert_contains "skip-networking = 0: the network is on → WARN" "$findings" "$BIND0"
my_run $'[mysqld]\nskip_networking\nbind-address = 0.0.0.0'
assert_eq "skip_networking: no TCP at all → nothing" "$findings" ""
my_run $'[mysqld]\nbind-address = 127.0.0.1\nskip-grant-tables = OFF'
assert_eq "skip-grant-tables = OFF → nothing"    "$findings" ""
my_run $'[mysqld]\nbind-address = 127.0.0.1\nskip-grant-tables\ndisable-skip-grant-tables'
assert_eq "disable-skip-grant-tables turns it off" "$findings" ""
my_run $'[mysqld]\nbind-address = "0.0.0.0,::"   # all of them'
assert_contains "a list with a wildcard, in quotes, with a comment → WARN" "$findings" \
  $'WARN\tMySQL listens on all interfaces (bind-address 0.0.0.0,::)'
my_run $'[mysqld]\nbind-address = 10.0.0.5,127.0.0.1'
assert_eq "a list of single addresses → nothing" "$findings" ""
my_run $'[mysqld]\n; bind-address = 127.0.0.1\nbind-address=0.0.0.0#all'
assert_contains "; starts a comment line, # ends the value" "$findings" "$BIND0"
MY_V="mariadb 10.11"
my_run $'[mysqld]\nbind-address = 127.0.0.1\n[galera]\nbind-address = 0.0.0.0'
assert_contains "MariaDB reads [galera]"         "$findings" "$BIND0"
MY_V="mysql 8.0"
my_run $'[mysqld]\nbind-address = 127.0.0.1\nmysqlx-bind-address = 127.0.0.1\n[galera]\nbind-address = 0.0.0.0'
assert_eq "MySQL does not"                       "$findings" ""
my_run $'[mysqld]\nbind-address = 127.0.0.1\n[mysqld-8.0]\nlocal-infile = ON\n[mysqld-5.7]\nskip-grant-tables'
assert_contains "[mysqld-8.0] counts on MySQL 8.0" "$findings" "$INFILE"
assert_not_contains "... [mysqld-5.7] does not"  "$findings" "skip-grant-tables"
MY_V=""
my_run $'[MySQLd]\nbind-address = 127.0.0.1\n[client]\nlocal-infile = 1\n[server]\nskip-grant-tables'
assert_not_contains "[client] is not the server's" "$findings" "local_infile"
assert_not_contains "... [MySQLd] is (any letter case)" "$findings" "bind-address"
assert_contains "... and so is [server]"         "$findings" "$SKIPG"
my_run "$UBU" /etc/mysql/conf.d/x.cnf $'bind-address = 0.0.0.0\n[mysqld]\nlocal-infile = 1' \
  /etc/mysql/mysql.conf.d/mysqld.cnf $'[mysqld]\nbind-address = 127.0.0.1'
assert_eq "an option before any [group]: the server stops reading that file" "$findings" ""
my_run $'[mysqld]\nbind-address = 0.0.0.0\n!include /etc/mysql/my.cnf'
assert_contains "a file that includes itself: the scan ends, as the server does" "$findings" "$BIND0"
SYSROOT="$(mktemp -d)"; C=""; MYSQLD=yes
put /etc/mysql/my.cnf $'[mysqld]\nbind-address = 127.0.0.1\n!includedir /etc/mysql/conf.d/'
put /etc/mysql/conf.d/ww.cnf $'[mysqld]\nbind-address = 0.0.0.0'; chmod 666 "$SYSROOT/etc/mysql/conf.d/ww.cnf"
put /etc/mysql/conf.d/locked.cnf $'[mysqld]\nport = 3307'; chmod 000 "$SYSROOT/etc/mysql/conf.d/locked.cnf"
run
assert_eq "a world-writable file is skipped, as the server does" "$findings" ""
if (( EUID )); then   # root reads everything
  assert_contains "a file this account cannot read is noted" "$(cat "$SKIPPED")" "MySQL configuration (needs sudo)"
fi
rm -rf "$SYSROOT"; MYSQLD=no

echo "-- MariaDB: local_infile is on unless the files turn it off"
MY_V="mariadb 10.11"
my_run $'[mysqld]\nbind-address = 127.0.0.1'
assert_contains "not set → WARN"                 "$findings" $'WARN\tMariaDB: local_infile is on by default — allows reading client files; local_infile=0 in [mysqld]'
assert_contains "... and the table says so"      "$body" "| local-infile | ON (default) |"
assert_not_contains "... once"                   "$findings" "$INFILE"
my_run $'[mysqld]\nbind-address = 127.0.0.1\nlocal-infile = 0'
assert_eq "turned off → nothing"                 "$findings" ""
my_run $'[mysqld]\nbind-address = 127.0.0.1\nlocal-infile = 1'
assert_eq "turned on → the usual WARN"           "$findings" "$INFILE"
assert_not_contains "MariaDB: no X Protocol rows" "$body" "mysqlx"
MY_V="mysql 8.0"
my_run $'[mysqld]\nbind-address = 127.0.0.1'
assert_not_contains "MySQL 8: local_infile off by default" "$findings" "local_infile"

echo "-- MySQL 8: the X Protocol (mysqlx, port 33060) listens on all interfaces unless told otherwise"
XNOBIND=$'WARN\tMySQL X Protocol (mysqlx): no mysqlx-bind-address — listens on all interfaces by default'
assert_eq "not set → WARN"                       "$findings" "$XNOBIND"
assert_contains "... rows with the defaults"     "$body" $'| mysqlx | ON (default) |\n| mysqlx-bind-address | * (default) |'
my_run $'[mysqld]\nbind-address = 127.0.0.1\nmysqlx_bind_address = 0.0.0.0'
assert_eq "all interfaces → WARN"                "$findings" $'WARN\tMySQL X Protocol (mysqlx) listens on all interfaces (mysqlx-bind-address 0.0.0.0)'
my_run $'[mysqld]\nbind-address = 127.0.0.1\nloose-mysqlx-bind-address = 127.0.0.1'
assert_eq "local (loose-) → nothing"             "$findings" ""
for off in skip-mysqlx 'mysqlx = 0' 'mysqlx=OFF' disable-mysqlx skip-networking; do
  my_run $'[mysqld]\nbind-address = 0.0.0.0\n'"$off"
  assert_not_contains "$off → X Protocol not listening" "$findings" "X Protocol"
done
my_run $'[mysqld]\nbind-address = 127.0.0.1\nmysqlx = FORCE_PLUS_PERMANENT'
assert_eq "FORCE_PLUS_PERMANENT is on"           "$findings" "$XNOBIND"
assert_contains "... shown as on"                "$body" "| mysqlx | ON |"
MY_V="mysql 5.7"
my_run $'[mysqld]\nbind-address = 127.0.0.1'
assert_eq "MySQL 5.7: no X Protocol by default"  "$findings" ""
MY_V=""
my_run $'[mysqld]\nbind-address = 127.0.0.1'
assert_eq "unknown server: no guess"             "$findings" ""

echo "-- collect-root.sh: SET PERSIST values from mysqld-auto.cnf (JSON) — only the checked keys leave root"
MY_AUTO="$(sed -nE "s/^MY_AUTO='(.*)'$/\1/p" "$ROOT/offline/collect-root.sh")"
auto() { printf '%s\n' "$1" | awk -v f=/var/lib/mysql/mysqld-auto.cnf "$MY_AUTO"; }
F=/var/lib/mysql/mysqld-auto.cnf
res="$(auto '{ "Version" : 1 , "mysql_server" : { "local_infile" : { "Value" : "ON" , "Metadata" : { "Timestamp" : 1700000000000000 , "User" : "admin_jan" , "Host" : "localhost" } } , "max_connections" : { "Value" : "152" , "Metadata" : { "Timestamp" : 1700000000000000 , "User" : "admin_jan" , "Host" : "localhost" } } , "mysql_server_static_options" : { "bind_address" : { "Value" : "0.0.0.0" , "Metadata" : { "Timestamp" : 1700000000000000 , "User" : "admin_jan" , "Host" : "localhost" } } } } }')"
assert_eq "format 1, one line: the checked keys" "$res" "$F"$'\tlocal_infile\tON\n'"$F"$'\tbind_address\t0.0.0.0'
assert_not_contains "... not who set them"       "$res" "admin_jan"
res="$(auto '{
  "Version": 2,
  "mysql_static_variables": {
    "mysqlx_bind_address": { "Value": "*", "Metadata": { "Timestamp": 1, "User": "root", "Host": "localhost" } },
    "port": { "Value": "3307", "Metadata": { "Timestamp": 1, "User": "root", "Host": "localhost" } }
  },
  "mysql_sensitive_variables": { "replication_password": { "Value": "FakePersistSecret1", "Metadata": {} } },
  "mysql_dynamic_variables": { "require_secure_transport": { "Value": "OFF", "Metadata": {} } }
}')"
assert_eq "format 2, spread over lines"         "$res" "$F"$'\tmysqlx_bind_address\t*\n'"$F"$'\tport\t3307\n'"$F"$'\trequire_secure_transport\tOFF'
assert_not_contains "... nothing else leaves"   "$res" "FakePersistSecret1"
D="$(mktemp -d)"
printf '[mysqld]\ndatadir = /srv/mysql/\n' > "$D/a.cnf"; printf '[mysqld]\n  datadir="/data/db"   # moved\n' > "$D/b.cnf"
printf '[client]\npassword = FakeDebianPass2\n[mysqld]\ndatadir = /nope\n' > "$D/debian.cnf"
dd="$(sed -n '/^my_datadirs()/,/^}/p' "$ROOT/offline/collect-root.sh")"
assert_eq "data directories: the default, then datadir =" \
  "$(bash -c "$dd"'; my_datadirs "$@"' _ "$D/a.cnf" "$D/b.cnf" "$D/debian.cnf" "$D/missing.cnf")" $'/var/lib/mysql\n/srv/mysql/\n/data/db'
rm -rf "$D"

echo "-- MySQL: SET PERSIST values (root data) win over the option files, for the data directory the server uses"
my_auto_run() {   # my_auto_run MY.CNF AUTO-LINES — collected mysqld_auto.txt, then the scan
  SYSROOT="$(mktemp -d)"; C="$(new_collected)"; MYSQLD=yes; put /etc/mysql/my.cnf "$1"
  printf '%b' "$2" > "$C/mysqld_auto.txt"; run; rm -rf "$SYSROOT" "$C"; C=""; }
MY_V="mysql 8.0"; LOCAL=$'[mysqld]\nbind-address = 127.0.0.1\nmysqlx-bind-address = 127.0.0.1'
AUTO='/var/lib/mysql/mysqld-auto.cnf\tlocal_infile\tON\n/var/lib/mysql/mysqld-auto.cnf\tbind_address\t0.0.0.0\n/srv/old/mysqld-auto.cnf\tskip_networking\tON\n'
my_auto_run "$LOCAL" "$AUTO"
assert_contains "persisted bind_address → WARN"  "$findings" "$BIND0"
assert_contains "persisted local_infile → WARN"  "$findings" "$INFILE"
assert_contains "the table says where from"      "$body" "| bind-address | 0.0.0.0 (SET PERSIST) |"
assert_contains "... for each value"             "$body" "| local-infile | ON (SET PERSIST) |"
assert_contains "... the file is listed last"    "$body" '**MySQL/MariaDB** (`/etc/mysql/my.cnf /var/lib/mysql/mysqld-auto.cnf`)'
assert_contains "another data directory: not used" "$body" "| skip-networking | — |"
my_auto_run "$LOCAL"$'\ndatadir = /srv/old/' "$AUTO"
assert_eq "datadir = /srv/old: its file counts" "$findings" ""
assert_contains "... skip-networking from it"   "$body" "| skip-networking | ON (SET PERSIST) |"
my_auto_run "$LOCAL"$'\npersisted_globals_load = OFF' "$AUTO"
assert_eq "persisted_globals_load = OFF: the server ignores it" "$findings" ""
my_auto_run "$LOCAL" ""
assert_eq "nothing persisted → the files"        "$findings" ""
assert_not_contains "... no note"                "$body" "SET PERSIST"
my_run "$LOCAL"
assert_contains "no root data: a note under the table" "$body" \
  $'| mysqlx-bind-address | 127.0.0.1 |\n\n_Skipped: MySQL SET PERSIST settings in mysqld-auto.cnf (needs sudo)._'
MY_V="mariadb 10.11"
my_run $'[mysqld]\nbind-address = 127.0.0.1\nlocal-infile = 0'
assert_not_contains "MariaDB has no SET PERSIST" "$body" "SET PERSIST"
MY_V=""

echo "-- collect-root.sh: trust rules for network connections in pg_hba.conf"
HBA_TRUST="$(sed -nE "s/^HBA_TRUST='(.*)'$/\1/p" "$ROOT/offline/collect-root.sh")"
assert_eq "the same rule in lib/11-databases.sh" \
  "$(sed -nE "s/^HBA_TRUST='(.*)'$/\1/p" "$ROOT/offline/lib/11-databases.sh")" "$HBA_TRUST"
hba() { printf '%b' "$1" | awk "$HBA_TRUST"; }   # hba LINES (with \n escapes) → number of trust rules
assert_eq "trust → 1"                            "$(hba 'host all all 0.0.0.0/0 trust\n')" 1
assert_eq "trust, then a comment → 1"            "$(hba 'host all all 10.0.0.0/8 trust # internal network\n')" 1
assert_eq "a comment ending in trust → 0"        "$(hba 'host all all 0.0.0.0/0 scram-sha-256 # was trust\n')" 0
assert_eq "a comment without a space → 1"        "$(hba 'host all all 0.0.0.0/0 trust#internal\n')" 1
assert_eq "# inside quotes is not a comment → 1" "$(hba "host \"db # 1\" all 0.0.0.0/0 trust\n")" 1
assert_eq "address and mask → 1"                 "$(hba 'host all all 192.168.1.0 255.255.255.0 trust\n')" 1
assert_eq "trust with an option → 1"             "$(hba 'hostssl all all ::/0 trust clientcert=verify-full\n')" 1
assert_eq "line continued with a backslash → 1"  "$(hba 'host all all 0.0.0.0/0 \\\n    trust\n')" 1
assert_eq "Windows line ends → 1"                "$(hba 'host all all 0.0.0.0/0 trust\r\n')" 1
assert_eq "local, commented out, md5 → 0"        "$(hba 'local all all trust\n# host all all 0.0.0.0/0 trust\nhost all all 0.0.0.0/0 md5\n')" 0
assert_eq "three rules → 3"                      "$(hba 'host all all 0.0.0.0/0 trust\nhost all all ::/0 trust\nhostnossl all all 10.0.0.0/8 trust\n')" 3

echo "-- Redis: the default user decides; protected-mode keeps other hosts out (Redis 7+ always, older only without bind)"
redis_run() { SYSROOT="$(mktemp -d)"; C=""; MYSQLD=no; put /etc/redis/redis.conf "$1"
              [[ -z "${2:-}" ]] || put /etc/redis/users.acl "$2"; run; rm -rf "$SYSROOT"; }
OPEN=$'CRIT\tRedis listens on all interfaces without a password'
REDIS_V=7
redis_run 'bind 0.0.0.0
protected-mode no
requirepass ""'
assert_contains "requirepass \"\" is no password → CRIT" "$findings" "$OPEN"
redis_run 'bind 0.0.0.0
protected-mode no
user default on nopass ~* &* +@all
user app on >FakeAclPass1 ~app:* +@all'
assert_contains "default user without a password: another user's password does not help → CRIT" "$findings" "$OPEN"
assert_not_contains "... the password is never shown" "$body$findings" "FakeAclPass1"
redis_run 'bind 0.0.0.0
protected-mode no
user default off
user app on >FakeAclPass2 ~* +@all'
assert_eq "default user off: nothing to report"  "$findings" ""
assert_contains "... a password is required"     "$body" "| password required | yes |"
redis_run 'bind 0.0.0.0
protected-mode no
aclfile /etc/redis/users.acl' 'user default on #e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 ~* +@all'
assert_eq "aclfile: its default user has a password → nothing" "$findings" ""
redis_run 'bind 0.0.0.0
protected-mode no
requirepass FakeRedisPass2
aclfile /etc/redis/users.acl' 'user app on >FakeAclPass3 ~* +@all'
assert_contains "aclfile without a default user: open, requirepass is ignored → CRIT" "$findings" "$OPEN"
redis_run 'bind 0.0.0.0
protected-mode no
aclfile /etc/redis/missing.acl'
assert_contains "aclfile not readable: skipped, needs sudo" "$(cat "$SKIPPED")" "Redis configuration (needs sudo)"
assert_not_contains "... and not reported as open" "$findings" "Redis"
redis_run 'bind 0.0.0.0'
assert_contains "Redis 7, protected-mode on: WARN"  "$findings" $'WARN\tRedis listens on all interfaces without a password — only protected-mode keeps other hosts out'
assert_not_contains "... not CRIT"               "$findings" "CRIT"
REDIS_V=6
redis_run 'bind 0.0.0.0'
assert_contains "Redis 6 with bind: protected-mode does not work → CRIT" "$findings" "$OPEN"
redis_run 'port 6379'
assert_contains "Redis 6 without bind: protected-mode works → WARN" "$findings" "only protected-mode keeps other hosts out"
REDIS_V=""
redis_run 'bind 0.0.0.0'
assert_contains "version unknown, with bind: CRIT, to be safe" "$findings" "$OPEN"
SYSROOT="$(mktemp -d)"; C="$(new_collected)"
put /etc/redis/redis.conf "bind 127.0.0.1"
echo '/etc/redis/redis.conf|0.0.0.0|no|?' > "$C/redis.txt"
run
assert_contains "root data, state unknown: shown as ?" "$body" "| password required | ? |"
assert_not_contains "... and nothing reported"   "$findings" "Redis"
rm -rf "$SYSROOT" "$C"; C=""

echo "-- collect-root.sh: Redis default user — 0 = usable without a password, 1 = not, ? = unknown"
RA="$(sed -nE "s/^REDIS_AUTH='(.*)'$/\1/p" "$ROOT/offline/collect-root.sh")"
assert_eq "the same program in both files"       "$RA" "$(sed -nE "s/^REDIS_AUTH='(.*)'$/\1/p" "$ROOT/offline/lib/11-databases.sh")"
assert_contains "the collector uses it"          "$(cat "$ROOT/offline/collect-root.sh")" 'awk "$REDIS_AUTH" "$f"'
K="$(mktemp -d)"
ra() { printf '%b' "$1" > "$K/redis.conf"; awk -v root="$K" "$RA" "$K/redis.conf"; }
assert_eq "nothing set → 0"                      "$(ra 'bind 127.0.0.1\n')" 0
assert_eq "requirepass → 1"                      "$(ra 'requirepass FakeRedisPass9\n')" 1
assert_eq "requirepass \"\" → 0"                 "$(ra 'requirepass ""\n')" 0
assert_eq "the last requirepass counts → 0"      "$(ra 'requirepass FakeRedisPass9\nrequirepass ""\n')" 0
assert_eq "# requirepass (a comment) → 0"        "$(ra '# requirepass FakeRedisPass9\n')" 0
assert_eq "default nopass, another user with a password → 0" "$(ra 'user default on nopass ~* +@all\nuser app on >FakeAclPass9 ~* +@all\n')" 0
assert_eq "default with a password → 1"          "$(ra 'user default on ">Fake Pass 9" ~* +@all\n')" 1
assert_eq "default off → 1"                      "$(ra 'user default off nopass\n')" 1
assert_eq "default without nopass (starts from reset) → 1" "$(ra 'user default on ~* +@all\n')" 1
assert_eq "\"user default\" wins over requirepass → 0" "$(ra 'requirepass FakeRedisPass9\nuser default on nopass ~* +@all\n')" 0
assert_eq "nopass, then resetpass → 1"           "$(ra 'user default on nopass resetpass ~* +@all\n')" 1
assert_eq "capitals: USER, ON, NOPASS → 0"       "$(ra 'USER default ON NOPASS ~* +@all\n')" 0
assert_eq "rules in quotes: \"nopass\" → 0"        "$(ra 'user default "on" "nopass" ~* +@all\n')" 0
assert_eq "Windows line ends → 0"                "$(ra 'requirepass ""\r\n')" 0
printf 'user default on >FakeAclPass8 ~* +@all\n' > "$K/users.acl"
assert_eq "aclfile: its default user counts → 1" "$(ra 'requirepass ""\naclfile /users.acl\n')" 1
printf 'user app on >FakeAclPass8 ~* +@all\n' > "$K/users.acl"
assert_eq "aclfile without default: on nopass, requirepass ignored → 0" "$(ra 'requirepass FakeRedisPass9\naclfile "/users.acl"\n')" 0
assert_eq "aclfile not readable → ?"             "$(ra 'aclfile /missing.acl\n')" "?"
rm -rf "$K"

finish
