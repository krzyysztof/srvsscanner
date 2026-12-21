"""Section 5 (network & firewall): its own checks, and the same findings and body as the Bash version on the same
collect-root.sh data (the scenarios of tests/test_network.sh)."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Dict, Optional, Union

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.context import Context  # noqa: E402
from lib import section  # noqa: E402
from lib.report import Report  # noqa: E402
from lib.texts import Texts  # noqa: E402
from tests.bashref import LANG_DIR, bash, bash_network  # noqa: E402

_net = section("05-network")
addr_scope, detect_ssh_ports, docker_api_ports, parse_ss = (_net.addr_scope, _net.detect_ssh_ports,
                                                            _net.docker_api_ports, _net.parse_ss)
parse_ufw, section_network, ufw_access = _net.parse_ufw, _net.section_network, _net.ufw_access

UFW_DB = """Status: active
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
"""

SS_DB = """tcp LISTEN 0 4096 0.0.0.0:5432 0.0.0.0:* users:(("postgres",pid=3,fd=5))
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
"""

SS_FIRST = """tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))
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
"""

SS_SCOPES = """tcp LISTEN 0 4096 203.0.113.5:5432 0.0.0.0:* users:(("postgres",pid=3,fd=5))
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
"""

Files = Dict[str, Union[str, bytes]]

# name → (collect-root.sh files, SSH ports, Docker API ports)
SCENARIOS: Dict[str, tuple] = {
    "risky ports, firewall on": ({
        "ss.txt": SS_FIRST, "nft_lines.txt": "120\n", "ipt_rules.txt": "60\n",
        "ufw.txt": "Status: active\nLogging: on (low)\n"
                   "Default: deny (incoming), allow (outgoing), disabled (routed)\n\n"
                   "To Action From\n22/tcp ALLOW IN Anywhere\n"}, "22", ""),
    "SSH on 2222, ufw allows incoming": ({
        "ss.txt": 'tcp LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n',
        "ufw.txt": "Status: active\nDefault: allow (incoming), allow (outgoing)\n"}, "2222", ""),
    "public and private addresses, Docker's ports": ({
        "ss.txt": SS_SCOPES, "ufw.txt": "Status: active\nDefault: deny (incoming), allow (outgoing)\n"},
        "22", "2380 4243"),
    "databases and other ports behind ufw": ({"ss.txt": SS_DB, "ufw.txt": UFW_DB}, "22", ""),
    "ufw allows incoming by default": ({
        "ss.txt": SS_DB, "ufw.txt": UFW_DB.replace("Default: deny (incoming)", "Default: allow (incoming)")}, "22", ""),
    "a rule without ports": ({
        "ss.txt": SS_DB,
        "ufw.txt": "Status: active\nDefault: deny (incoming)\n\nTo Action From\nOpenSSH ALLOW Anywhere\n"}, "22", ""),
    "ufw off": ({"ss.txt": SS_DB, "ufw.txt": "Status: inactive\n"}, "22", ""),
    "no firewall": ({"ss.txt": "", "ufw.txt": "Status: inactive\n", "nft_lines.txt": "0\n"}, "22", ""),
    "Docker host, no incoming rules": ({
        "ss.txt": "", "ufw.txt": "Status: inactive\n", "nft_lines.txt": "150\n", "ipt_rules.txt": "40\n",
        "input_filter.txt": "0\n"}, "22", ""),
    "firewall without ufw": ({"ss.txt": "", "ufw.txt": "Status: inactive\n", "input_filter.txt": "2\n"}, "22", ""),
    "a process named with | and control characters": ({
        "ss.txt": b'tcp LISTEN 0 4096 0.0.0.0:4444 0.0.0.0:* users:(("x|y\x1b[7m\xc2\x9b",pid=1,fd=3))\n',
        "ufw.txt": "Status: inactive\n"}, "22", ""),
}


def collected_dir(files: Files) -> Path:
    d = Path(tempfile.mkdtemp())
    (d / "complete").write_text("ok\n")
    for name, content in files.items():
        (d / name).write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
    return d


def py_network(collected: Optional[Path], ssh: str = "22", api: str = "", lang: str = "en"):
    """Python's section 5 → (findings as Bash's FINDINGS file, body), as bytes."""
    r = Report(Texts(LANG_DIR, lang))
    ctx = Context(collected=collected, ssh_ports=ssh.split(), docker_api_ports=api.split())
    section_network(r, ctx)
    r.close_section()
    findings = "".join(f"{f.level}\t{f.section}\t{f.text}\n" for f in r.findings)
    body = "".join(line + "\n" for line in r.body)
    return findings.encode("utf-8", "surrogateescape"), body.encode("utf-8", "surrogateescape")


class SameAsBash(unittest.TestCase):
    def test_scenarios(self):
        for name, (files, ssh, api) in SCENARIOS.items():
            for lang in ("en", "pl"):
                with self.subTest(scenario=name, lang=lang):
                    d = collected_dir(files)
                    try:
                        self.assertEqual(py_network(d, ssh, api, lang), bash_network(d, ssh, api, lang))
                    finally:
                        shutil.rmtree(d)


def findings_of(files: Files, ssh: str = "22", api: str = "") -> str:
    d = collected_dir(files)
    try:
        return py_network(d, ssh, api)[0].decode("utf-8")
    finally:
        shutil.rmtree(d)


class NetworkChecks(unittest.TestCase):
    def test_ports_behind_ufw(self):
        f = findings_of({"ss.txt": SS_DB, "ufw.txt": UFW_DB})
        for line in [
            "WARN\t5. Network & firewall\tPostgreSQL (5432/tcp) listens on all interfaces, but ufw blocks it",
            "WARN\t5. Network & firewall\tMySQL/MariaDB (3306/tcp) listens on all interfaces, ufw lets in only "
            "10.0.0.0/8, 192.168.1.20, fd00::/8",
            "CRIT\t5. Network & firewall\tMongoDB (27017/tcp) listens on all interfaces",
            "CRIT\t5. Network & firewall\tMemcached (11211/tcp) listens on all interfaces",
            "INFO\t5. Network & firewall\tPort 3000/tcp (node) listens on all interfaces, but ufw blocks it",
            "INFO\t5. Network & firewall\tPort 8443/tcp (caddy) listens on all interfaces, ufw lets in only "
            "203.0.113.0/24",
            "WARN\t5. Network & firewall\tPort 8081/tcp (node) listens on all interfaces\n",
            "WARN\t5. Network & firewall\tContainer port 8090/tcp is public",
        ]:
            self.assertIn(line, f)

    def test_ufw_rules(self):
        ufw = parse_ufw(UFW_DB)
        self.assertEqual(ufw_access(ufw, 5432), ("blocked", ""))
        self.assertEqual(ufw_access(ufw, 6379), ("from", "Anywhere on eth1"))
        self.assertEqual(ufw_access(ufw, 27050), ("any", ""))
        self.assertEqual(ufw_access(ufw, 9200), ("blocked", ""))   # a UDP rule does not open TCP
        self.assertEqual(ufw_access(ufw, 8086), ("blocked", ""))   # outgoing rules do not count
        self.assertEqual(ufw_access(parse_ufw("Status: inactive\n"), 22), ("", ""))
        self.assertEqual(ufw_access(None, 22), ("", ""))           # no root data: not known

    def test_scopes(self):
        for addr, scope in [("0.0.0.0", "all"), ("*", "all"), ("[::]", "all"), ("127.0.0.53%lo", "local"),
                            ("[::ffff:127.0.0.1]", "local"), ("10.1.2.3", "private"), ("100.64.0.1", "private"),
                            ("100.128.0.1", "public"), ("[fe80::1]%eth0", "private"), ("239.1.2.3", "multicast"),
                            ("[2a01:4f8::5]", "public"), ("172.32.0.1", "public")]:
            self.assertEqual(addr_scope(addr), scope, addr)

    def test_ss_lines_once_and_sorted(self):
        ls = parse_ss(SS_FIRST + SS_FIRST)
        self.assertEqual(len(ls), 12)
        self.assertEqual([x.port for x in ls[:3]], ["22", "68", "80"])

    def test_docker_api_ports_as_bash(self):
        d = Path(tempfile.mkdtemp())
        try:
            (d / "daemon.json").write_text(
                '{\n  "hosts": [\n    "unix:///var/run/docker.sock",\n    "tcp://0.0.0.0:4243"\n  ],\n'
                '  "log-opts": { "syslog-address": "tcp://192.0.2.10:514" }\n}\n')
            (d / "override.conf").write_text(
                "[Service]\nExecStart=\n"
                "ExecStart=/usr/bin/dockerd -H fd:// -H tcp://127.0.0.1:2380"
                " --log-opt gelf-address=tcp://192.0.2.11:12201\n"
                "# ExecStart=/usr/bin/dockerd -H tcp://0.0.0.0:9999\n")
            (d / "docker.default").write_text('DOCKER_OPTS="--host=tcp://0.0.0.0:2381 --dns 192.0.2.53"\n')
            files = [d / "daemon.json", d / "override.conf", d / "docker.default"]
            names = [str(f) for f in files]
            self.assertEqual(docker_api_ports(Context(), names), ["2380", "2381", "4243"])
            self.assertEqual(docker_api_ports(Context(), names), bash('docker_api_ports "$@"', *names).decode().split())
        finally:
            shutil.rmtree(d)

    def test_ssh_ports_as_bash(self):
        for sshd in ("port 22\nport 2222\naddressfamily any\n", "port 2200\n", "addressfamily any\n"):
            with self.subTest(sshd=sshd):
                d = collected_dir({"sshd.txt": sshd})
                try:
                    ref = bash('C="$1"; detect_ssh_ports; printf "%s" "$SSH_PORTS"', str(d)).decode()
                    ctx = Context(collected=d)
                    detect_ssh_ports(ctx)
                    self.assertEqual(" ".join(ctx.ssh_ports), ref)
                finally:
                    shutil.rmtree(d)

    def test_ssh_ports_from_sshd_config(self):
        root = Path(tempfile.mkdtemp())
        try:
            (root / "etc/ssh/sshd_config.d").mkdir(parents=True)
            (root / "etc/ssh/sshd_config").write_text("# Port 2000\nInclude /etc/ssh/sshd_config.d/*.conf\n")
            (root / "etc/ssh/sshd_config.d/10-port.conf").write_text("  port 2200 # moved\nPort 2300\n")
            ctx = Context(sysroot=str(root))
            detect_ssh_ports(ctx)
            has_sshd = os.access(ctx.which("sshd") or "/usr/sbin/sshd", os.X_OK)
            self.assertEqual(ctx.ssh_ports, ["2200"] if has_sshd else ["22"])   # no sshd: as it was
        finally:
            shutil.rmtree(root)

    def test_no_root_data(self):
        f, body = py_network(None)
        self.assertNotIn(b"No firewall", f)
        self.assertIn(b"Without sudo, other accounts' processes are not visible.", body)


if __name__ == "__main__":
    unittest.main()
