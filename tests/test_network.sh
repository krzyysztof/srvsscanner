#!/usr/bin/env bash
# tests/test_network.sh — lib/05-network.sh: listening ports and firewall, from fake collect-root.sh data.
set -uo pipefail
source "$ROOT/tests/lib.sh"
load_engine
SSH_PORTS="22"

run() { reset_state; SECTION="5. Network & firewall"; section_network; close_section
        body="$(cat "$BODY")"; findings="$(cut -f1,3 "$FINDINGS")"; }

echo "-- scenario: risky ports, firewall on"
C="$(new_collected)"
cat > "$C/ss.txt" <<'EOF'
tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))
tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=2,fd=6))
tcp LISTEN 0 511 [::]:443 [::]:* users:(("nginx",pid=2,fd=7))
tcp LISTEN 0 4096 0.0.0.0:5432 0.0.0.0:* users:(("postgres",pid=3,fd=5))
tcp LISTEN 0 4096 [::]:5432 [::]:* users:(("postgres",pid=3,fd=6))
tcp LISTEN 0 4096 0.0.0.0:8080 0.0.0.0:* users:(("docker-proxy",pid=4,fd=4))
tcp LISTEN 0 511 0.0.0.0:3000 0.0.0.0:* users:(("node",pid=5,fd=20))
tcp LISTEN 0 4096 0.0.0.0:2375 0.0.0.0:* users:(("dockerd",pid=6,fd=9))
tcp LISTEN 0 511 127.0.0.1:9001 0.0.0.0:* users:(("docker-proxy",pid=7,fd=4))
tcp LISTEN 0 4096 127.0.0.1:6379 0.0.0.0:* users:(("redis-server",pid=8,fd=6))
udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* users:(("avahi-daemon",pid=9,fd=12))
udp UNCONN 0 0 0.0.0.0:68 0.0.0.0:* users:(("dhclient",pid=10,fd=6))
EOF
printf 'Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\nTo Action From\n22/tcp ALLOW IN Anywhere\n' > "$C/ufw.txt"
echo 120 > "$C/nft_lines.txt"; echo 60 > "$C/ipt_rules.txt"
run
assert_contains "database on 0.0.0.0, ufw blocks it → WARN" "$findings" $'WARN\tPostgreSQL (5432/tcp) listens on all interfaces, but ufw blocks it'
assert_eq       "same port v4+v6 reported once"      "$(grep -c 'PostgreSQL (5432' <<<"$findings")" 1
assert_contains "Docker API over TCP → CRIT"         "$findings" $'CRIT\tDocker API over TCP (0.0.0.0:2375)'
assert_contains "public container port → WARN"      "$findings" $'WARN\tContainer port 8080/tcp is public'
assert_contains "unexpected port, ufw blocks it → INFO" "$findings" $'INFO\tPort 3000/tcp (node) listens on all interfaces, but ufw blocks it'
assert_contains "public UDP → INFO"                  "$findings" $'INFO\tPort 5353/udp (avahi-daemon)'
assert_not_contains "DHCP client (68/udp) ignored"   "$findings" "68/udp"
assert_not_contains "SSH/80/443 are expected"        "$findings" "Port 22/tcp"
assert_not_contains "443 on [::] expected"           "$findings" "Port 443/tcp"
assert_not_contains "localhost-only port is fine"    "$findings" "9001"
assert_not_contains "localhost Redis is fine"        "$findings" "Redis"
assert_contains "ufw active → OK"                    "$findings" $'OK\tufw firewall active'
assert_not_contains "deny incoming → no warning"     "$findings" "allows incoming"
assert_contains "process names from collector"       "$body" "| tcp | 0.0.0.0 | 5432 | postgres | all interfaces |"
assert_contains "localhost scope label"              "$body" "| tcp | 127.0.0.1 | 9001 | docker-proxy | localhost |"
assert_contains "ufw rules shown"                    "$body" "22/tcp ALLOW IN Anywhere"
assert_contains "nftables count shown"               "$body" "| nftables (lines) | 120 |"
assert_not_contains "no 'without sudo' note"         "$body" "Without sudo"
rm -rf "$C"

echo "-- scenario: SSH on a custom port, ufw allows incoming"
C="$(new_collected)"
printf 'tcp LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n' > "$C/ss.txt"
printf 'Status: active\nDefault: allow (incoming), allow (outgoing)\n' > "$C/ufw.txt"
SSH_PORTS="2222"; run; SSH_PORTS="22"
assert_not_contains "custom SSH port is expected"    "$findings" "2222"
assert_contains "ufw default allow → WARN"           "$findings" $'WARN\tufw allows incoming by default'
rm -rf "$C"

echo "-- Docker API ports from the daemon's configuration"
F="$(mktemp -d)"
cat > "$F/daemon.json" <<'EOF'
{
  "hosts": [
    "unix:///var/run/docker.sock",
    "tcp://0.0.0.0:4243"
  ],
  "metrics-addr": "127.0.0.1:9323",
  "log-driver": "syslog",
  "log-opts": { "syslog-address": "tcp://192.0.2.10:514" }
}
EOF
printf '[Service]\nExecStart=\nExecStart=/usr/bin/dockerd -H fd:// -H tcp://127.0.0.1:2380 --log-opt gelf-address=tcp://192.0.2.11:12201\n# ExecStart=/usr/bin/dockerd -H tcp://0.0.0.0:9999\n' > "$F/override.conf"
printf 'DOCKER_OPTS="--host=tcp://0.0.0.0:2381 --dns 192.0.2.53"\n' > "$F/docker.default"
assert_eq "hosts over several lines, -H, --host="    "$(docker_api_ports "$F/daemon.json" "$F/override.conf" "$F/docker.default")" "2380 2381 4243"
assert_eq "log drivers over TCP are not the API"     "$(docker_tcp_hosts "$F/daemon.json" "$F/override.conf" | command grep -cE ':(514|12201)$')" "0"
eval "real_$(declare -f docker_api_ports)"
docker_api_ports() { real_docker_api_ports "$F/daemon.json" "$F/override.conf"; }   # scenarios below use these files

echo "-- scenario: public and private addresses, Docker's other ports"
C="$(new_collected)"
cat > "$C/ss.txt" <<'EOF'
tcp LISTEN 0 4096 203.0.113.5:5432 0.0.0.0:* users:(("postgres",pid=3,fd=5))
tcp LISTEN 0 4096 10.0.0.5:3306 0.0.0.0:* users:(("mysqld",pid=4,fd=5))
tcp LISTEN 0 4096 100.101.102.103:8080 0.0.0.0:* users:(("node",pid=5,fd=5))
tcp LISTEN 0 4096 [2a01:4f8::5]:9200 [::]:* users:(("java",pid=6,fd=5))
tcp LISTEN 0 4096 [fd7a:115c::5]:9300 [::]:* users:(("java",pid=6,fd=6))
tcp LISTEN 0 4096 203.0.113.5:3000 0.0.0.0:* users:(("node",pid=7,fd=5))
udp UNCONN 0 0 203.0.113.5:1194 0.0.0.0:* users:(("openvpn",pid=8,fd=5))
tcp LISTEN 0 4096 127.0.0.1:9323 0.0.0.0:* users:(("dockerd",pid=9,fd=10))
udp UNCONN 0 0 239.255.255.250:3702 0.0.0.0:* users:(("python3",pid=10,fd=5))
udp UNCONN 0 0 [ff02::c]%enp0s3:3702 [::]:* users:(("python3",pid=10,fd=6))
tcp LISTEN 0 4096 *:2377 *:* users:(("dockerd",pid=9,fd=11))
tcp LISTEN 0 4096 0.0.0.0:4243 0.0.0.0:* users:(("dockerd",pid=9,fd=12))
tcp LISTEN 0 4096 [::ffff:127.0.0.1]:8983 *:* users:(("java",pid=11,fd=5))
tcp LISTEN 0 4096 [::ffff:10.0.0.6]:8984 *:* users:(("java",pid=11,fd=6))
tcp LISTEN 0 4096 [::ffff:203.0.113.6]:8985 *:* users:(("java",pid=11,fd=7))
EOF
printf 'Status: active\nDefault: deny (incoming), allow (outgoing)\n' > "$C/ufw.txt"
run
assert_contains "database on a public IP, ufw blocks it → WARN" "$findings" $'WARN\tPostgreSQL (5432/tcp) listens on a public address, but ufw blocks it'
assert_contains "public IPv6, ufw blocks it → WARN"  "$findings" $'WARN\tElasticsearch (9200/tcp) listens on a public address, but ufw blocks it'
assert_contains "other port on a public IP, blocked → INFO" "$findings" $'INFO\tPort 3000/tcp (node) listens on a public address, but ufw blocks it'
assert_contains "UDP on a public IP → INFO"          "$findings" $'INFO\tPort 1194/udp (openvpn) on a public address'
assert_not_contains "private network is fine"        "$findings" "3306"
assert_not_contains "Tailscale range is fine"        "$findings" "8080"
assert_not_contains "IPv6 unique local is fine"      "$findings" "9300"
assert_not_contains "multicast groups are fine"      "$findings" "3702"
assert_contains "scope: multicast group"             "$body" '| udp | \[ff02::c\]%enp0s3 | 3702 | python3 | multicast group |'   # [ ] escaped: shown as [ff02::c]
assert_contains "scope: public address"              "$body" "| tcp | 203.0.113.5 | 5432 | postgres | public address |"
assert_contains "scope: private network"             "$body" "| tcp | 10.0.0.5 | 3306 | mysqld | private network |"
assert_not_contains "dockerd metrics: no CRIT"       "$findings" "9323"
assert_contains "Swarm port: like any open port"     "$findings" $'INFO\tPort 2377/tcp (dockerd) listens on all interfaces, but ufw blocks it'
assert_not_contains "Swarm port is not the API"      "$findings" "Docker API over TCP (*:2377)"
assert_contains "configured API port → CRIT"         "$findings" $'CRIT\tDocker API over TCP (0.0.0.0:4243)'
assert_not_contains "::ffff:127.0.0.1 is localhost"  "$findings" "8983"
assert_contains "scope: ::ffff:127.0.0.1"            "$body" '| tcp | \[::ffff:127.0.0.1\] | 8983 | java | localhost |'
assert_not_contains "::ffff:10.x is private"         "$findings" "8984"
assert_contains "::ffff: public address → like any"  "$findings" $'INFO\tPort 8985/tcp (java) listens on a public address, but ufw blocks it'
rm -rf "$C"

echo "-- scenario: databases behind ufw (rules as ufw status verbose prints them)"
C="$(new_collected)"
cat > "$C/ss.txt" <<'EOF'
tcp LISTEN 0 4096 0.0.0.0:5432 0.0.0.0:* users:(("postgres",pid=3,fd=5))
tcp LISTEN 0 4096 0.0.0.0:3306 0.0.0.0:* users:(("mysqld",pid=4,fd=5))
tcp LISTEN 0 4096 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=5,fd=6))
tcp LISTEN 0 4096 0.0.0.0:27017 0.0.0.0:* users:(("mongod",pid=6,fd=6))
tcp LISTEN 0 4096 0.0.0.0:5984 0.0.0.0:* users:(("beam.smp",pid=7,fd=6))
tcp LISTEN 0 4096 0.0.0.0:9200 0.0.0.0:* users:(("java",pid=8,fd=6))
tcp LISTEN 0 4096 0.0.0.0:11211 0.0.0.0:* users:(("docker-proxy",pid=9,fd=4))
tcp LISTEN 0 4096 203.0.113.5:8086 0.0.0.0:* users:(("influxd",pid=10,fd=4))
tcp LISTEN 0 4096 *:33060 *:* users:(("mysqld",pid=11,fd=30))
tcp LISTEN 0 511 0.0.0.0:3000 0.0.0.0:* users:(("node",pid=12,fd=20))
tcp LISTEN 0 511 0.0.0.0:8443 0.0.0.0:* users:(("caddy",pid=13,fd=7))
tcp LISTEN 0 511 [::]:8081 [::]:* users:(("node",pid=14,fd=21))
tcp LISTEN 0 511 203.0.113.5:9443 0.0.0.0:* users:(("node",pid=15,fd=22))
tcp LISTEN 0 511 0.0.0.0:8090 0.0.0.0:* users:(("docker-proxy",pid=16,fd=4))
EOF
cat > "$C/ufw.txt" <<'EOF'
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp (OpenSSH)           ALLOW IN    Anywhere
3306/tcp                   ALLOW IN    10.0.0.0/8
3306/tcp                   ALLOW IN    192.168.1.20               # backup
6379 on eth1               ALLOW IN    Anywhere
27000:27100/tcp            ALLOW IN    Anywhere
80,5984/tcp (CouchDB)      LIMIT IN    Anywhere
9000:9300/udp              ALLOW IN    Anywhere
5432/tcp                   DENY IN     Anywhere
8086/tcp                   ALLOW OUT   Anywhere
22/tcp (OpenSSH (v6))      ALLOW IN    Anywhere (v6)
3306/tcp (v6)              ALLOW IN    fd00::/8
3306/tcp (v6)              ALLOW IN    10.0.0.0/8
8443/tcp                   ALLOW IN    203.0.113.0/24             # office
8081/tcp                   ALLOW IN    Anywhere
8081/tcp (v6)              ALLOW IN    Anywhere (v6)
EOF
run
assert_contains "no ALLOW for it → WARN, bind locally" "$findings" $'WARN\tPostgreSQL (5432/tcp) listens on all interfaces, but ufw blocks it — better 127.0.0.1 only'
assert_contains "ALLOW from some sources → WARN with them" "$findings" $'WARN\tMySQL/MariaDB (3306/tcp) listens on all interfaces, ufw lets in only 10.0.0.0/8, 192.168.1.20, fd00::/8'
assert_contains "ALLOW on one interface → WARN"      "$findings" $'WARN\tRedis (6379/tcp) listens on all interfaces, ufw lets in only Anywhere on eth1'
assert_contains "a range from anywhere → CRIT"       "$findings" $'CRIT\tMongoDB (27017/tcp) listens on all interfaces'
assert_contains "a list, LIMIT, app name → CRIT"     "$findings" $'CRIT\tCouchDB (5984/tcp) listens on all interfaces'
assert_contains "a UDP rule does not open TCP"       "$findings" $'WARN\tElasticsearch (9200/tcp) listens on all interfaces, but ufw blocks it'
assert_contains "Docker publishes around ufw → CRIT" "$findings" $'CRIT\tMemcached (11211/tcp) listens on all interfaces'
assert_contains "outgoing rules do not count"        "$findings" $'WARN\tInfluxDB (8086/tcp) listens on a public address, but ufw blocks it'
assert_contains "MySQL X Protocol is a database port" "$findings" $'WARN\tMySQL X Protocol (33060/tcp) listens on all interfaces, but ufw blocks it'
assert_contains "other port, ufw blocks it → INFO"   "$findings" $'INFO\tPort 3000/tcp (node) listens on all interfaces, but ufw blocks it'
assert_contains "other port, open to some → INFO"    "$findings" $'INFO\tPort 8443/tcp (caddy) listens on all interfaces, ufw lets in only 203.0.113.0/24'
assert_contains "other port, open to all → WARN"     "$findings" $'WARN\tPort 8081/tcp (node) listens on all interfaces'
assert_not_contains "... with no ufw note"           "$findings" "8081/tcp (node) listens on all interfaces,"
assert_contains "public address, blocked → INFO"     "$findings" $'INFO\tPort 9443/tcp (node) listens on a public address, but ufw blocks it'
assert_contains "container port: Docker bypasses ufw" "$findings" $'WARN\tContainer port 8090/tcp is public'
sed -i 's/^Default: deny (incoming)/Default: allow (incoming)/' "$C/ufw.txt"; run
assert_contains "ufw lets everything in → CRIT"      "$findings" $'CRIT\tPostgreSQL (5432/tcp) listens on all interfaces'
assert_contains "... and WARN for other ports"       "$findings" $'WARN\tPort 3000/tcp (node) listens on all interfaces'
assert_not_contains "... no INFO for them"           "$findings" $'INFO\tPort 3000'
printf 'Status: active\nDefault: deny (incoming)\n\nTo Action From\nOpenSSH ALLOW Anywhere\n' > "$C/ufw.txt"; run
assert_contains "a rule it cannot read → CRIT"       "$findings" $'CRIT\tPostgreSQL (5432/tcp) listens on all interfaces'
printf 'Status: inactive\n' > "$C/ufw.txt"; run
assert_contains "ufw off → CRIT"                     "$findings" $'CRIT\tPostgreSQL (5432/tcp) listens on all interfaces'
assert_contains "ufw off → other ports WARN"         "$findings" $'WARN\tPort 3000/tcp (node) listens on all interfaces'
assert_not_contains "... no INFO for them"           "$findings" $'INFO\tPort 3000'
rm -rf "$C"

echo "-- scenario: no firewall"
C="$(new_collected)"
: > "$C/ss.txt"; printf 'Status: inactive\n' > "$C/ufw.txt"; echo 0 > "$C/nft_lines.txt"
run
assert_contains "no firewall → WARN"                 "$findings" $'WARN\tNo firewall on the server (ufw, nftables, iptables)'
assert_contains "... a provider firewall is out of sight" "$findings" "a provider firewall (Hetzner, AWS…) is out of sight of the scan"
rm -rf "$C"

echo "-- scenario: Docker host without a firewall (many Docker rules, none on incoming traffic)"
C="$(new_collected)"
: > "$C/ss.txt"; printf 'Status: inactive\n' > "$C/ufw.txt"; echo 150 > "$C/nft_lines.txt"; echo 40 > "$C/ipt_rules.txt"; echo 0 > "$C/input_filter.txt"
run
assert_contains "Docker's rules are not a firewall"  "$findings" $'WARN\tNo firewall on the server'
assert_contains "count of incoming rules shown"      "$body" "| Rules blocking incoming traffic | 0 |"
rm -rf "$C"

echo "-- scenario: firewall without ufw (nftables, firewalld)"
C="$(new_collected)"
: > "$C/ss.txt"; printf 'Status: inactive\n' > "$C/ufw.txt"; echo 2 > "$C/input_filter.txt"
run
assert_contains "incoming rules → INFO"              "$findings" $'INFO\tufw inactive, incoming traffic is filtered by nftables/iptables rules'
assert_not_contains "... and no warning"             "$findings" "No firewall"
rm -rf "$C"

echo "-- collect-root.sh: counting rules that block incoming traffic (real nft/iptables output)"
INPUT_NFT="$(sed -nE "s/^INPUT_NFT='(.*)'$/\1/p" "$ROOT/offline/collect-root.sh")"
INPUT_IPT="$(sed -nE "s/^INPUT_IPT='(.*)'$/\1/p" "$ROOT/offline/collect-root.sh")"
assert_eq "Docker only (forward/nat) → 0" "$(awk "$INPUT_NFT" <<'EOF'
table ip filter {
	chain DOCKER-USER {
		counter packets 0 bytes 0 return
	}

	chain INPUT {
		type filter hook input priority filter; policy accept;
		ip protocol tcp tcp dport 22 counter packets 0 bytes 0 jump f2b-sshd
	}

	chain FORWARD {
		type filter hook forward priority filter; policy accept;
		oifname "docker0" counter packets 0 bytes 0 jump DOCKER
		iifname "docker0" oifname "docker0" counter packets 0 bytes 0 drop
	}
}
table ip nat {
	chain POSTROUTING {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr 172.17.0.0/16 oifname != "docker0" counter packets 0 bytes 0 masquerade
	}
}
EOF
)" 0
assert_eq "ban lists (fail2ban, CrowdSec) → 0" "$(awk "$INPUT_NFT" <<'EOF'
table inet f2b-table {
	set addr-set-sshd {
		type ipv4_addr
		elements = { 192.0.2.8 }
	}

	chain f2b-chain {
		type filter hook input priority filter - 1; policy accept;
		tcp dport 22 ip saddr @addr-set-sshd reject
	}
}
table ip crowdsec {
	chain crowdsec-chain {
		type filter hook input priority filter; policy accept;
		ip saddr @crowdsec-blacklists drop
	}
}
EOF
)" 0
assert_eq "policy drop → counted" "$(awk "$INPUT_NFT" <<'EOF'
table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		ct state established,related accept
		tcp dport { 22, 80, 443 } accept
	}
}
EOF
)" 1
assert_eq "policy accept + reject at the end (firewalld)" "$(awk "$INPUT_NFT" <<'EOF'
table inet firewalld {
	chain filter_INPUT {
		type filter hook input priority filter + 10; policy accept;
		ct state invalid drop
		tcp dport 22 accept
		reject with icmpx admin-prohibited
	}
}
EOF
)" 2
assert_eq "iptables (legacy): fail2ban jump only → 0" "$(printf '%s\n' '-P INPUT ACCEPT' '-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd' | awk "$INPUT_IPT")" 0
assert_eq "iptables (legacy): policy DROP → counted" "$(printf '%s\n' '-P INPUT DROP' '-A INPUT -s 192.0.2.7/32 -j DROP' | awk "$INPUT_IPT")" 1

echo "-- report: addresses in findings are shortened in the summary too"
reset_state; SECTION="5. Network & firewall"; finding CRIT f_docker_tcp "203.0.113.5:2375"
OUTPUT="$TMPD/report.md"; build_report 1 2> "$TMPD/terminal.txt"; OUTPUT=""
assert_contains "summary: IP shortened"              "$(cat "$TMPD/report.md")" "Docker API over TCP (203.0.113.x:2375)"
assert_not_contains "summary: full IP gone"          "$(cat "$TMPD/report.md")" "203.0.113.5"
assert_not_contains "terminal: full IP gone"         "$(cat "$TMPD/terminal.txt")" "203.0.113.5"
rm -rf "$F"

echo "-- scenario: a local account names its process with | and terminal control characters"
C="$(new_collected)"
printf 'tcp LISTEN 0 4096 0.0.0.0:4444 0.0.0.0:* users:(("x|y\e[7m\xc2\x9b",pid=1,fd=3))\n' > "$C/ss.txt"
printf 'Status: inactive\n' > "$C/ufw.txt"
run
assert_contains "| in the name: port still reported" "$findings" $'WARN\tPort 4444/tcp (x?y'
assert_contains "| in the name: columns intact"      "$body" "| 4444 | x?y"
assert_contains "| in the name: scope intact"        "$body" "| all interfaces |"
out "split by a control character: 203.0.$(printf '\001')113.9 pass$(printf '\001')word=hunter22"
OUTPUT="$TMPD/report.md"; build_report 1 2> "$TMPD/terminal.txt"; OUTPUT=""
rep="$(cat "$TMPD/report.md")"; term="$(cat "$TMPD/terminal.txt")"
assert_not_contains "report: no escape character"    "$rep" $'\e'
assert_not_contains "report: no C1 character"        "$rep" $'\xc2\x9b'
assert_not_contains "terminal: no escape character"  "$term" $'\e'
assert_contains "terminal: finding still shown"      "$term" "Port 4444/tcp (x?y[7m) listens on all interfaces"
assert_contains "split IP still shortened"           "$rep" "203.0.113.x"
assert_not_contains "split secret still masked"      "$rep" "hunter22"
rm -rf "$C"

echo "-- scenario: no root data"
C=""
run
assert_contains "partial-report note"                "$body" "Without sudo, other accounts' processes are not visible."
assert_not_contains "no nftables row without root"   "$body" "nftables (lines)"
assert_not_contains "no claim about rules it cannot see" "$findings" "No firewall"
assert_eq "no root data: ufw rules unknown, open ports stay WARN" "$(ufw_access 3000)" ""
grep -qs '^ENABLED=yes' /etc/ufw/ufw.conf \
  || assert_contains "... it says so"                "$body" "_Skipped: nftables/iptables rules (needs sudo)._"

finish
