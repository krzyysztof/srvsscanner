"""collect-root.sh, the part that stays in Bash: run as root, it saves what the scan needs and nothing else. Its own
functions and awk programs on test files: the files sudo reads and its rules without a password, PostgreSQL settings,
MySQL SET PERSIST values and data directories, pg_hba trust rules, the Redis default user, firewall rules that filter
incoming traffic, shares that do not answer, key types (links and pipes never followed), sshd Match blocks. Where the
scan reads the same files itself (without root), the collector and lib/ must agree: compared on the same input."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib import section  # noqa: E402
from lib.context import Context, Result  # noqa: E402
from tests.bashref import GNU  # noqa: E402

COLLECTOR = Path(__file__).resolve().parents[1] / "collect-root.sh"
TEXT = COLLECTOR.read_text(encoding="utf-8")
db = section("11-databases")


def var(name: str) -> str:
    """NAME='…' in the collector (as sed -nE "s/^NAME='(.*)'$/\\1/p")."""
    return re.search(rf"^{name}='(.*)'$", TEXT, re.M).group(1)


def func(name: str) -> str:
    """The function NAME in the collector, from "name()" to the first "}" line (as sed -n '/^name()/,/^}/p')."""
    lines = TEXT.split("\n")
    start = next(i for i, x in enumerate(lines) if x.startswith(name + "()"))
    end = next(i for i in range(start, len(lines)) if lines[i].startswith("}"))
    return "\n".join(lines[start:end + 1])


def sh(script: str, *args: str, stdin: str = "", env: Optional[Dict[str, str]] = None, timeout: float = 30) -> str:
    """bash -c SCRIPT _ ARGS…, as on a server: C.UTF-8, GNU coreutils (here: next to uutils), the system's awk."""
    e = dict(os.environ, LC_ALL="C.UTF-8", **(env or {}))
    e["PATH"] = ":".join([*([GNU] if GNU else []), e.get("PATH", "/usr/bin:/bin")])
    p = subprocess.run(["bash", "-c", script, "_", *args], input=stdin.encode(), capture_output=True, env=e,
                       timeout=timeout, check=False)
    return p.stdout.decode("utf-8", "surrogateescape")


def awk(program: str, text: str, *opts: str) -> str:
    return sh('awk "$@"', *opts, program, stdin=text).rstrip("\n")


class Tmp(unittest.TestCase):
    def setUp(self):
        self.k = Path(tempfile.mkdtemp())

    def tearDown(self):
        subprocess.run(["chmod", "-R", "u+rwx", str(self.k)], check=False)
        shutil.rmtree(self.k, ignore_errors=True)

    def put(self, rel: str, text: str, raw: bool = False) -> Path:
        f = self.k / rel.lstrip("/")
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(text.encode() if raw else (text + "\n").encode())
        return f


class Collector(unittest.TestCase):
    def test_executable(self):
        """The README says sudo ./collect-root.sh."""
        self.assertTrue(os.access(COLLECTOR, os.X_OK))


class Sudo(Tmp):
    def test_files_and_rules(self):
        k = self.k
        sf = func("sudo_files")
        self.put("sudoers", f"""Defaults env_reset
Defaults authenticate
Defaults !lecture
Defaults\t!authenticate
# deploy ALL=(ALL) NOPASSWD: ALL
ci ALL=(ALL) ALL # NOPASSWD: later
User_Alias NOPASSWD_USERS = bob
%sudo   ALL=(ALL:ALL)\tNOPASSWD:ALL   # all admins
@includedir {k}/sudoers.d
#include extra""")
        self.put("sudoers.d/10-uid", "#1000 ALL=(ALL) NOPASSWD: ALL\ndeploy ALL=(#0) NOPASSWD: ALL")   # user IDs
        self.put("sudoers.d/20-cont", "bob ALL = (root) \\\r\n    NOPASSWD: /usr/bin/apt\r\n", raw=True)   # 2 lines
        self.put("sudoers.d/10-uid.bak", "old ALL=(ALL) NOPASSWD: ALL")   # sudo skips names with "."
        self.put("sudoers.d/20-cont~", "tmp ALL=(ALL) NOPASSWD: ALL")     # … and names ending in "~"
        self.put("extra", "Defaults:deploy  ! authenticate")
        self.put("unused.d/x", "nobody ALL=(ALL) NOPASSWD: ALL")          # a directory no sudoers line names
        files = sh(f'{sf}; sudo_files "$1"', f"{k}/sudoers").split("\n")[:-1]
        self.assertEqual(files, [f"{k}/sudoers", f"{k}/sudoers.d/10-uid", f"{k}/sudoers.d/20-cont", f"{k}/extra"],
                         "the files sudo reads, in its order")
        self.assertEqual(sh('awk "$@"', var("SUDO_NOPW"), *files).split("\n")[:-1], [
            "Defaults !authenticate", "%sudo ALL=(ALL:ALL) NOPASSWD:ALL", "#1000 ALL=(ALL) NOPASSWD: ALL",
            "deploy ALL=(#0) NOPASSWD: ALL", "bob ALL = (root) NOPASSWD: /usr/bin/apt",
            "Defaults:deploy ! authenticate"], "rules without a password, without comments")
        self.put("plain", "root ALL=(ALL:ALL) ALL")
        self.assertEqual(sh(f'{sf}; sudo_files "$1"', f"{k}/plain"), f"{k}/plain\n", "no @includedir: not read")
        self.assertEqual(sh(f'{sf}; sudo_files "$1"', f"{k}/none"), "", "no sudoers at all: nothing")
        self.assertIn('awk "$SUDO_NOPW" "${sf[@]}"', TEXT, "the collector uses them")


class Postgres(Tmp):
    P = "/etc/postgresql/16/main"

    def run_loop(self) -> str:
        """The collector's loop over postgresql.conf files, under the test directory (pg_conf.txt)."""
        loop = re.search(r"^for f in /etc/postgresql/\*/\*/postgresql\.conf.*?^done", TEXT, re.M | re.S).group(0)
        loop = loop.replace("/etc/postgresql/", f"{self.k}/etc/postgresql/")
        return sh(f"PG_CONF='{var('PG_CONF')}'\n{func('pg_read')}\n{func('pg_conf')}\n{loop}")

    def test_collected_line(self):
        self.put(f"{self.P}/postgresql.conf", "listen_addresses = '*'")
        f = f"{self.k}{self.P}/postgresql.conf"
        self.assertIn(f"{f}\tlisten_addresses\t{f}\t*", self.run_loop(), "one line: file, key, where from, value")

    def test_same_as_the_scan(self):
        """What root saves is what the scan reads itself without root (lib/11-databases.py): includes, the data
        directory's postgresql.auto.conf, quotes, comments, a file it cannot read."""
        k = self.k   # the scan's own paths: under k, given in full (the collector's loop runs on real paths)
        self.put(f"{self.P}/postgresql.conf", "include_dir 'conf.d'\nlisten_addresses = 'localhost' # x\n"
                 f"include 'extra.conf'\nPort=5433\nssl on\npassword_encryption = 'it''s'\n"
                 f"data_directory = '{k}/var/lib/postgresql/16/main/'")
        self.put(f"{self.P}/conf.d/b.conf", "listen_addresses '*'")
        self.put(f"{self.P}/conf.d/a.conf", "ssl = off\nlog_connections = \"on\"")
        self.put(f"{self.P}/conf.d/.hidden.conf", "port = 1")
        self.put(f"{self.P}/extra.conf", "port = 6000\n\tlisten_addresses = '10.0.0.1,\\'x\\''")
        self.put("/var/lib/postgresql/16/main/postgresql.auto.conf",
                 "listen_addresses = '0.0.0.0'\nprimary_conninfo = 'password=NotForTheReport'")
        self.put("/etc/postgresql/15/main/postgresql.conf", f"data_directory = '{k}/srv/pg'\nport 5432")
        self.put("/srv/pg/postgresql.auto.conf", "ssl = on")
        (self.k / "srv/pg").chmod(0o600)   # no way in: "?"
        got = self.run_loop()
        self.assertNotIn("NotForTheReport", got)
        want = ""
        for v in ("15", "16"):
            f = f"{self.k}/etc/postgresql/{v}/main/postgresql.conf"
            want += "".join(f"{f}\t{x}\n" for x in db.pg_conf("", f).split("\n") if x)
        self.assertIn("?\t", want)
        self.assertEqual(got, want)


class Mysql(Tmp):
    F = "/var/lib/mysql/mysqld-auto.cnf"

    def auto(self, text: str) -> str:
        return awk(var("MY_AUTO"), text + "\n", "-v", f"f={self.F}")

    def test_set_persist(self):
        F = self.F
        meta = '"Metadata" : { "Timestamp" : 1700000000000000 , "User" : "admin_jan" , "Host" : "localhost" }'
        res = self.auto('{ "Version" : 1 , "mysql_server" : { "local_infile" : { "Value" : "ON" , ' + meta + ' } , '
                        '"max_connections" : { "Value" : "152" , ' + meta + ' } , "mysql_server_static_options" : { '
                        '"bind_address" : { "Value" : "0.0.0.0" , ' + meta + ' } } } }')
        self.assertEqual(res, f"{F}\tlocal_infile\tON\n{F}\tbind_address\t0.0.0.0", "format 1, one line")
        res = self.auto("""{
  "Version": 2,
  "mysql_static_variables": {
    "mysqlx_bind_address": { "Value": "*", "Metadata": { "Timestamp": 1, "User": "root", "Host": "localhost" } },
    "port": { "Value": "3307", "Metadata": { "Timestamp": 1, "User": "root", "Host": "localhost" } }
  },
  "mysql_sensitive_variables": { "replication_password": { "Value": "FakePersistSecret1", "Metadata": {} } },
  "mysql_dynamic_variables": { "require_secure_transport": { "Value": "OFF", "Metadata": {} } }
}""")
        self.assertEqual(res, f"{F}\tmysqlx_bind_address\t*\n{F}\tport\t3307\n{F}\trequire_secure_transport\tOFF",
                         "format 2, spread over lines; nothing else leaves")

    def test_datadirs(self):
        a = self.put("a.cnf", "[mysqld]\ndatadir = /srv/mysql/")
        b = self.put("b.cnf", '[mysqld]\n  datadir="/data/db"   # moved')
        d = self.put("debian.cnf", "[client]\npassword = FakeDebianPass2\n[mysqld]\ndatadir = /nope")
        self.assertEqual(sh(func("my_datadirs") + '; my_datadirs "$@"', str(a), str(b), str(d), f"{self.k}/missing"),
                         "/var/lib/mysql\n/srv/mysql/\n/data/db\n", "the default, then datadir =")


HBA = [("trust → 1", "host all all 0.0.0.0/0 trust\n", 1),
       ("trust, then a comment → 1", "host all all 10.0.0.0/8 trust # internal network\n", 1),
       ("a comment ending in trust → 0", "host all all 0.0.0.0/0 scram-sha-256 # was trust\n", 0),
       ("a comment without a space → 1", "host all all 0.0.0.0/0 trust#internal\n", 1),
       ("# inside quotes is not a comment → 1", 'host "db # 1" all 0.0.0.0/0 trust\n', 1),
       ("address and mask → 1", "host all all 192.168.1.0 255.255.255.0 trust\n", 1),
       ("trust with an option → 1", "hostssl all all ::/0 trust clientcert=verify-full\n", 1),
       ("line continued with a backslash → 1", "host all all 0.0.0.0/0 \\\n    trust\n", 1),
       ("Windows line ends → 1", "host all all 0.0.0.0/0 trust\r\n", 1),
       ("local, commented out, md5 → 0",
        "local all all trust\n# host all all 0.0.0.0/0 trust\nhost all all 0.0.0.0/0 md5\n", 0),
       ("three rules → 3",
        "host all all 0.0.0.0/0 trust\nhost all all ::/0 trust\nhostnossl all all 10.0.0.0/8 trust\n", 3)]

REDIS = [("nothing set → 0", "bind 127.0.0.1\n", "0"),
         ("requirepass → 1", "requirepass FakeRedisPass9\n", "1"),
         ('requirepass "" → 0', 'requirepass ""\n', "0"),
         ("the last requirepass counts → 0", 'requirepass FakeRedisPass9\nrequirepass ""\n', "0"),
         ("# requirepass (a comment) → 0", "# requirepass FakeRedisPass9\n", "0"),
         ("default nopass, another user with a password → 0",
          "user default on nopass ~* +@all\nuser app on >FakeAclPass9 ~* +@all\n", "0"),
         ("default with a password → 1", 'user default on ">Fake Pass 9" ~* +@all\n', "1"),
         ("default off → 1", "user default off nopass\n", "1"),
         ("default without nopass (starts from reset) → 1", "user default on ~* +@all\n", "1"),
         ('"user default" wins over requirepass → 0',
          "requirepass FakeRedisPass9\nuser default on nopass ~* +@all\n", "0"),
         ("nopass, then resetpass → 1", "user default on nopass resetpass ~* +@all\n", "1"),
         ("capitals: USER, ON, NOPASS → 0", "USER default ON NOPASS ~* +@all\n", "0"),
         ('rules in quotes: "nopass" → 0', 'user default "on" "nopass" ~* +@all\n', "0"),
         ("Windows line ends → 0", 'requirepass ""\r\n', "0")]


class Databases(Tmp):
    def test_hba_trust(self):
        prog = var("HBA_TRUST")
        self.assertIn('awk "$HBA_TRUST" "$f"', TEXT, "the collector uses it")
        for name, text, want in HBA:
            with self.subTest(name):
                self.assertEqual(awk(prog, text), str(want))
                self.assertEqual(db.hba_trust(text), want, "the scan reads it the same way")

    def test_redis_auth(self):
        prog = var("REDIS_AUTH")
        self.assertIn('awk "$REDIS_AUTH" "$f"', TEXT, "the collector uses it")

        def ra(text: str) -> str:
            f = self.put("redis.conf", text, raw=True)
            got = sh('awk -v root="$1" "$2" "$3"', str(self.k), prog, str(f)).rstrip("\n")
            self.assertEqual(db.redis_auth(text, str(self.k)), got, "the scan reads it the same way")
            return got
        for name, text, want in REDIS:
            with self.subTest(name):
                self.assertEqual(ra(text), want)
        self.put("users.acl", "user default on >FakeAclPass8 ~* +@all")
        self.assertEqual(ra('requirepass ""\naclfile /users.acl\n'), "1", "aclfile: its default user counts")
        self.put("users.acl", "user app on >FakeAclPass8 ~* +@all")
        self.assertEqual(ra('requirepass FakeRedisPass9\naclfile "/users.acl"\n'), "0",
                         "aclfile without default: on nopass, requirepass ignored")
        self.assertEqual(ra("aclfile /missing.acl\n"), "?", "aclfile not readable")


NFT = [   # name, nft list ruleset, rules counted
    ('Docker only (forward/nat) → 0',
     'table ip filter {\n'
     '\tchain DOCKER-USER {\n'
     '\t\tcounter packets 0 bytes 0 return\n'
     '\t}\n'
     '\n'
     '\tchain INPUT {\n'
     '\t\ttype filter hook input priority filter; policy accept;\n'
     '\t\tip protocol tcp tcp dport 22 counter packets 0 bytes 0 jump f2b-sshd\n'
     '\t}\n'
     '\n'
     '\tchain FORWARD {\n'
     '\t\ttype filter hook forward priority filter; policy accept;\n'
     '\t\toifname "docker0" counter packets 0 bytes 0 jump DOCKER\n'
     '\t\tiifname "docker0" oifname "docker0" counter packets 0 bytes 0 drop\n'
     '\t}\n'
     '}\n'
     'table ip nat {\n'
     '\tchain POSTROUTING {\n'
     '\t\ttype nat hook postrouting priority srcnat; policy accept;\n'
     '\t\tip saddr 172.17.0.0/16 oifname != "docker0" counter packets 0 bytes 0 masquerade\n'
     '\t}\n'
     '}\n',
     0),
    ('ban lists (fail2ban, CrowdSec) → 0',
     'table inet f2b-table {\n'
     '\tset addr-set-sshd {\n'
     '\t\ttype ipv4_addr\n'
     '\t\telements = { 192.0.2.8 }\n'
     '\t}\n'
     '\n'
     '\tchain f2b-chain {\n'
     '\t\ttype filter hook input priority filter - 1; policy accept;\n'
     '\t\ttcp dport 22 ip saddr @addr-set-sshd reject\n'
     '\t}\n'
     '}\n'
     'table ip crowdsec {\n'
     '\tchain crowdsec-chain {\n'
     '\t\ttype filter hook input priority filter; policy accept;\n'
     '\t\tip saddr @crowdsec-blacklists drop\n'
     '\t}\n'
     '}\n',
     0),
    ('policy drop → counted',
     'table inet filter {\n'
     '\tchain input {\n'
     '\t\ttype filter hook input priority filter; policy drop;\n'
     '\t\tct state established,related accept\n'
     '\t\ttcp dport { 22, 80, 443 } accept\n'
     '\t}\n'
     '}\n',
     1),
    ('policy accept + reject at the end (firewalld)',
     'table inet firewalld {\n'
     '\tchain filter_INPUT {\n'
     '\t\ttype filter hook input priority filter + 10; policy accept;\n'
     '\t\tct state invalid drop\n'
     '\t\ttcp dport 22 accept\n'
     '\t\treject with icmpx admin-prohibited\n'
     '\t}\n'
     '}\n',
     2),
]


class Firewall(unittest.TestCase):
    """Rules that filter incoming traffic, in real nft and iptables output."""

    def test_nft(self):
        for name, text, want in NFT:
            with self.subTest(name):
                self.assertEqual(awk(var("INPUT_NFT"), text), str(want))

    def test_iptables(self):
        ipt = var("INPUT_IPT")
        self.assertEqual(awk(ipt, "-P INPUT ACCEPT\n-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd\n"), "0",
                         "fail2ban jump only")
        self.assertEqual(awk(ipt, "-P INPUT DROP\n-A INPUT -s 192.0.2.7/32 -j DROP\n"), "1", "policy DROP")


@unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen is not installed")
class Keys(Tmp):
    def logging_keygen(self) -> None:
        (self.k / "bin").mkdir()
        f = self.k / "bin/ssh-keygen"
        f.write_text(f'#!/bin/sh\necho "$*" >> "{self.k}/calls"\nexec "{shutil.which("ssh-keygen")}" "$@"\n')
        f.chmod(0o755)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", str(self.k / "key")],
                       check=True, stdin=subprocess.DEVNULL)

    def key_types(self, lines: str, script: str) -> str:
        return sh(script, str(self.k / "nfs"), stdin=lines, env={"PATH": f"{self.k}/bin:{os.environ['PATH']}"})

    def calls(self) -> str:
        f = self.k / "calls"
        return f.read_text() if f.exists() else ""

    def test_dead_share(self):
        """A home on a share that did not answer is never touched."""
        self.logging_keygen()
        for home in ("alice", "nfs/bob"):
            (self.k / home / ".ssh").mkdir(parents=True)
            shutil.copy(self.k / "key.pub", self.k / home / ".ssh/authorized_keys")
        res = self.key_types(f"alice {self.k}/alice\nbob {self.k}/nfs/bob\n",
                             f'{func("on_dead")}\n{func("key_types")}\ndead_shares=("$1"); key_types')
        self.assertIn("alice|ED25519|256", res)
        self.assertNotIn("bob", res + self.calls())

    def test_links(self):
        """authorized_keys may be a link: root follows it to normal files only."""
        self.logging_keygen()
        for home in ("alice", "bob", "carol", "dave"):
            (self.k / home / ".ssh").mkdir(parents=True)
        shutil.copy(self.k / "key.pub", self.k / "alice/.ssh/authorized_keys")
        (self.k / "bob/.ssh/authorized_keys").symlink_to(self.k / "alice/.ssh/authorized_keys")
        (self.k / "carol/.ssh/authorized_keys").symlink_to("/proc/version")   # a kernel file: never read
        os.mkfifo(self.k / "dave/.ssh/authorized_keys")                        # a pipe: never opened (it would block)
        res = self.key_types("".join(f"{h} {self.k}/{h}\n" for h in ("alice", "bob", "carol", "dave")),
                             f'{func("on_dead")}\n{func("key_types")}\nkey_types')
        calls = self.calls()
        self.assertIn("alice|ED25519|256", res)
        self.assertIn("bob|ED25519|256", res, "a link to a normal file: read")
        self.assertNotIn("/proc/", calls + res)
        self.assertNotIn("carol", calls)
        self.assertNotIn("dave", calls)
        self.assertIn("timeout -k 3 10 ssh-keygen", func("key_types"), "ssh-keygen has a time limit")


class Shares(unittest.TestCase):
    def test_on_dead(self):
        self.assertEqual(sh(func("on_dead") + '\ndead_shares=(/home/jan); for p in /home/jan/.ssh "/home in" /home '
                            '/srv; do on_dead $p && echo y || echo n; done'), "y\ny\nn\nn\n",
                         "on it / inside / elsewhere")

    def test_same_shares_as_the_scan(self):
        """The shares the collector asks are those the scan asks (Context.ask_shares)."""
        rule = next(x.strip() for x in TEXT.split("\n") if '[[ "$fs" == *:*' in x)
        mounts = [("srv:/export", "nfs"), ("srv:/x", "nfs4"), ("//srv/s", "cifs"), ("//srv/s", "smb3"),
                  ("//srv/s", "smbfs"), ("//srv/s", "nfs"), ("/dev/sda1", "ext4"), ("afs", "afs"),
                  ("x", "auristorfs"), ("tmpfs", "tmpfs"), ("sshfs#u@h:", "fuse.sshfs"), ("/dev/x", "cifs")]
        got = sh(f'while read -r fs typ; do {rule.replace("|| continue", "&& echo y || echo n")}; done',
                 stdin="".join(f"{fs} {typ}\n" for fs, typ in mounts)).split("\n")[:-1]
        asked: List[int] = []

        class Probe(Context):
            def read_sys(self, path: str) -> str:
                return "".join(f"{fs} /mnt/{i} {typ} rw 0 0\n" for i, (fs, typ) in enumerate(mounts))

            def run(self, cmd, timeout=None, **kw) -> Result:
                asked.append(int(cmd[-1].rsplit("/", 1)[1]))
                return Result(0, "")
        Probe(collected=None, sysroot="", now=0, host="h").ask_shares()
        self.assertEqual(["y" if i in asked else "n" for i in range(len(mounts))], got)


class SshMatch(Tmp):
    def smrun(self) -> str:
        script = func("ssh_match") + '\nssh_dir="$1" ssh_all=" "; ssh_match "$1/sshd_config" "" "|$1/sshd_config|"'
        return sh(script, str(self.k))

    def test_blocks(self):
        self.put("sshd_config", """Include sshd_config.d/*.conf
PasswordAuthentication no
PermitRootLogin no
Match User deploy   # the deploy account
\tPasswordAuthentication yes
\tForceCommand /usr/local/bin/hook --token=NOT-FOR-THE-REPORT
Match Address 192.0.2.0/24
  PermitRootLogin=yes
Match User inc
  Include extra.conf
  PermitEmptyPasswords yes
Match all
  PasswordAuthentication no
Match User late
  PasswordAuthentication yes
  ChallengeResponseAuthentication yes""")
        self.put("sshd_config.d/10-ops.conf", "Match Group ops\r\n  KbdInteractiveAuthentication YES\r\n", raw=True)
        self.put("sshd_config.d/20-global.conf", "PasswordAuthentication yes")   # after a Match in another file
        os.mkfifo(self.k / "sshd_config.d/30-pipe.conf")                          # never opened (it would block)
        self.put("extra.conf", "AuthenticationMethods publickey,password\n# PermitRootLogin yes\n"
                 "Match Host *.example.org\n  PermitRootLogin prohibit-password")
        self.assertEqual(self.smrun(), "".join(f"{a}\t{b}\n" for a, b in (
            ("Group ops", "kbdinteractiveauthentication yes"), ("User deploy", "passwordauthentication yes"),
            ("Address 192.0.2.0/24", "permitrootlogin yes"), ("User inc", "authenticationmethods publickey,password"),
            ("User inc Host *.example.org", "permitrootlogin prohibit-password"),
            ("User inc", "permitemptypasswords yes"), ("User late", "kbdinteractiveauthentication yes"))),
            "condition and login settings, in the order sshd reads them; nothing else leaves root")
        self.assertIn('> "$OUT/sshd_match.txt"', TEXT, "the collector saves them")

    def test_include_loop(self):
        self.put("sshd_config", f"Include {self.k}/a.conf")
        self.put("a.conf", f"Match User a\n  PasswordAuthentication yes\nInclude {self.k}/b.conf")
        self.put("b.conf", f"Include {self.k}/a.conf")
        self.assertEqual(self.smrun(), "User a\tpasswordauthentication yes\n", "it ends; each file read once")


if __name__ == "__main__":
    unittest.main()
