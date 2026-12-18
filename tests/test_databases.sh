#!/usr/bin/env bash
# tests/test_databases.sh — lib/11-databases.sh: PostgreSQL, MySQL/MariaDB, Redis, MongoDB configuration
# from fake files under SYSROOT (and fake collect-root.sh data). All passwords below are fake.
set -uo pipefail
source "$ROOT/tests/lib.sh"
load_engine

MYSQLD=yes
has() { case "$1" in mysqld) [[ "$MYSQLD" == yes ]] ;; mariadbd) return 1 ;; *) command -v "$1" >/dev/null 2>&1 ;; esac; }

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
skip-grant-tables"
# debian.cnf (maintenance password) normally sits in /etc/mysql/, outside the files read; here it is in conf.d/,
# where only the explicit exclusion keeps it out
put /etc/mysql/conf.d/debian.cnf "[client]
password = FakeDebianPass1
port = 3999"   # a whitelisted key: shows whether the file was read at all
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
assert_contains "Redis: password set = yes"      "$body" "| password set | yes |"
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

finish
