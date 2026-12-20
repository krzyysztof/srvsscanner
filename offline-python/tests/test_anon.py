"""The secret filter and the anonymization: the Bash version's rules word for word, and the same results — on its own
test cases and on thousands of generated lines. All "secrets" below are fake values made up for the test."""
from __future__ import annotations

import random
import re
import shutil
import string
import sys
import tempfile
import unittest
from pathlib import Path
from typing import List

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scanner import anon  # noqa: E402
from scanner.context import Context  # noqa: E402
from scanner.sed import Sed, ere  # noqa: E402
from tests.bashref import REPO, bash, fake_bin  # noqa: E402

CORE = (REPO / "offline" / "lib" / "core.sh").read_text(encoding="utf-8")


def first_diffs(got: List[str], want: List[str], inputs: List[str], n: int = 5) -> str:
    out = [f"{len(got)} vs {len(want)} lines"]
    for i, (g, w) in enumerate(zip(got, want)):
        if g != w:
            out.append(f"in:  {inputs[i]!r}\npy:  {g!r}\nsh:  {w!r}" if i < len(inputs) else f"py: {g!r}\nsh: {w!r}")
            if len(out) > n:
                break
    return "\n".join(out)


class RulesTest(unittest.TestCase):
    def test_rules_are_bashs(self):
        redact, email, home = re.findall(r"<<'SED'\)?\n(.*?)\nSED\n", CORE, re.S)
        self.assertEqual(anon.REDACT_SED, redact)
        self.assertEqual(anon.EMAIL_SED, email)
        self.assertEqual(anon.HOME_SED, home)
        self.assertEqual(anon.MD_MASKS_SED, re.search(r"md_masks\(\) \{ sed -E '([^']*)'; \}", CORE).group(1))
        self.assertEqual(anon.GENERIC_NAMES, "".join(re.findall(r"GENERIC_NAMES\+?='([^']*)'", CORE)))
        self.assertEqual(anon.HOME_GENERIC_SED + "\n", bash(
            r"""printf 's#(^|[^A-Za-z0-9._~-])/home/(%s)([^A-Za-z0-9._@$-]|$)#\\1/QQHOMEQQ/\\2\\3#gI\n' "$GENERIC_NAMES"
            """).decode())

    def test_name_lists_are_bashs(self):
        def cases(func: str) -> set:
            body = re.search(func + r"\(\) \{.*?\n\}", CORE, re.S).group(0)
            names = set()
            for line in re.findall(r"^\s+([^ ]+)\) return 0 ;;", body, re.M):
                names |= set(line.split("|"))
            return names
        self.assertEqual(cases("shared_suffix"), set(anon._SHARED_SUFFIXES))
        self.assertEqual(cases("public_name"), set(anon._PUBLIC) | {"*" + s for s in anon._RESERVED})

    def test_every_rule_compiles_and_runs(self):
        for script in (anon.REDACT_SED, anon.EMAIL_SED, anon.HOME_SED, anon.HOME_GENERIC_SED, anon.MD_MASKS_SED):
            Sed(script).run("x\n")


# --- the secret filter ---------------------------------------------------------------------------------------------

def rnd_word(r: random.Random, lo: int = 1, hi: int = 20, chars: str = string.ascii_letters + string.digits) -> str:
    return "".join(r.choice(chars) for _ in range(r.randint(lo, hi)))


KEYWORDS = """pass password passwd pwd passphrase secret token key apikey auth credentials credential cookie salt dsn
sig signature DB_PASSWORD API_KEY SECRET_KEY_BASE x-api-key PassWord my.secret.key db_pass1 AUTH_TOKEN_2 keyring
passwordless_login session_key NOPASSWD: NOPASSWD:ALL @@SEP@@""".split()
COMMANDS = """mysql mysqldump mariadb mariadb-dump sshpass mongosh mongo mongodump ncftp zip unzip 7z 7za rar unrar
openssl ldapsearch ldappasswd sqlcmd bcp sendemail docker podman helm nerdctl aws smbclient htpasswd echo printf sudo
chpasswd passwd curl lftp redis-cli add_header proxy_set_header fastcgi_param uwsgi_param SetEnv Header RequestHeader
login configure set registry always add append merge influx""".split()
OPTIONS = """-p -pX -p= -P -rP -k -K -w -xw -W -a -s -S -U -u -b -nb -c -n -e -xp --stdin --password --password=
--db-password --user --user= --username --username= -password -token --api-key --token= --no-password-prompt -h
-yS --password-stdin enc -aes-256-cbc -D -x -N -L 2> 2>/dev/null""".split()
SECRETS = ["FakePass1", "Fake pass", "'Fake'tail", "'a -pb c'", "\"Fake two\"", "FakeTok99", "admin:FakePass",
           "user%FakePass10", "***", "$VAR", "'unclosed", "\"unclosed", "a:b:c"]
URLS = ["https://", "http://", "redis://", "ftp://", "s3://", "git+ssh://", "user:FakePw@", ":FakePw@",
        "ghp_" + "A" * 20 + "@", "example.com/x", "hooks.slack.com/services/T0FAKE/B0FAKE/FAKE",
        "discord.com/api/webhooks/1/FAKE_x-1", "discordapp.com/api/webhooks/2/y",
        "webhook.office.com/webhookb2/abc@d/e", "h.example/hooks/" + "a1" * 9, "hc-ping.com/", "nosnch.in/",
        "cronitor.link/p/", "cronitor.link/", "heartbeat.uptimerobot.com/", "ntfy.sh/", "/ping/", "/api/push/",
        "/api/v1/heartbeat/", "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b", "1A2B3C4D-1111-2222-3333-444455556666",
        "?sv=1&sig=FakeSig", "bot123456789:" + "F" * 32]
TOKENS = ["ghp_" + "B" * 18, "gho_" + "c" * 16, "github_pat_" + "D_" * 9, "glpat-" + "e-" * 9, "xoxb-" + "1a-" * 4,
          "xoxp-12", "sk-ant-api03-" + "F" * 16, "sk-" + "g" * 16, "sk_live_" + "H" * 16, "rk_test_" + "i" * 16,
          "whsec_" + "J" * 16, "AKIA" + "K" * 16, "AKIA" + "L" * 17, "AIza" + "m" * 30,
          "eyJhbGciOi.eyJzdWIiOi.FAKESIGNAT", "eyJ" + "n" * 8 + ".eyJ" + "o" * 8 + ".p" * 5,
          "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.FAKESIGNATURE1", "base64:" + "Q" * 16 + "==",
          "base64:ab\\/cd" + "R" * 14, "Bearer", "Basic", "Token", "Authorization", "Proxy-Authorization",
          "authorization", "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----",
          "-----BEGIN RSA PRIVATE KEY-----\\nFAKE\\n-----END RSA PRIVATE KEY-----"]
SEPS = [" ", " ", " ", "  ", "\t", "=", ":", ": ", "= ", " = ", "\"", "'", ";", ",", "|", " | ", "&", "<", ">", "/",
        "\\", "(", ")", "[", "]", "{", "}", "-", "_", ".", "%", "@", "*", "$", "#", ""]
MD = ["\\[", "\\]", "\\\\", "\\<", "\\`", "\\|", "[JWT ***]", "[PRIVATE KEY REMOVED]", "\\/"]
UNI = ["ż", "ą", "Ł", "ı", "ſ", "\u212a", "İ", "²", "½", "e\u0301", "\u2003", "\u00a0", "\u3000", "Ⓐ", "→", "—"]


def fuzz_line(r: random.Random) -> str:
    parts = []
    for _ in range(r.randint(2, 14)):
        x = r.random()
        if x < 0.16:
            parts.append(r.choice(KEYWORDS))
        elif x < 0.32:
            parts.append(r.choice(COMMANDS))
        elif x < 0.44:
            parts.append(r.choice(OPTIONS))
        elif x < 0.52:
            parts.append(r.choice(SECRETS))
        elif x < 0.60:
            parts.append(r.choice(URLS))
        elif x < 0.66:
            parts.append(r.choice(TOKENS))
        elif x < 0.72:
            parts.append(r.choice(MD))
        elif x < 0.76:
            parts.append(r.choice(UNI))
        else:
            parts.append(rnd_word(r, 1, 12, string.ascii_letters + string.digits + "._-"))
        parts.append(r.choice(SEPS))
    return "".join(parts)


COMMAND_LINES = """mysql{o} -p{v}{t} ‖ mysqldump -u root -p{v} db{t} ‖ mariadb-dump{o} -p{s}{v} ‖
sshpass -p{s}{v} ssh x{t} ‖ mongosh{o} -p{s}{v}{t} ‖ mongodump -p={v} ‖ ncftpput -u a -p {v} h ‖
zip -r{P}{s}{v} /b/a.zip{t} ‖ unzip -P {v} a.zip ‖ 7z a -p{v} a.7z ‖ rar a -p{v} x{t} ‖
openssl enc -aes-256-cbc{o} -{k} {v} -in a ‖ ldapsearch -x -D cn=a -{w}{s}{v} -b dc=x ‖
ldappasswd -{a} {v} u ‖ sqlcmd -S x -P{s}{v}{t} ‖ bcp t out f -P {v} ‖ sendemail -f a -xp {v}{t} ‖
docker login -u ci -p{s}{v} reg{t} ‖ podman registry login -p {v} ‖ helm repo login -p {v}{t} ‖
aws configure set aws_secret_access_key {v}{t} ‖ aws configure set region {v} ‖
smbclient //nas/b {v} -U backup{t} ‖ smbclient -N -m SMB3 //nas/x {v}{t} ‖ x -U user%{v}{t} ‖
x --user=user%{v} ‖ x --username backup%{v} ‖ htpasswd -b{o} /etc/f admin {v}{t} ‖
htpasswd -nb admin {v} 2>/dev/null ‖ htpasswd -c -b f u {v} ‖ htpasswd -B f u {v} ‖
echo {v} | sudo -S apt{t} ‖ printf -n {v} | chpasswd ‖ echo '{v}' | passwd --stdin u ‖
echo {v} | docker login --password-stdin{t} ‖ echo -e {v}{t}|curl{o} -u {v} https://x{t} ‖
curl --user={v} -u {v} x ‖ curl -su{v} x ‖ lftp -u {v} ftp://x{t} ‖
redis-cli -h 127.0.0.1 -a{s}{v} ping{t} ‖ add_header X-Api-Key {q}{v}{q}; ‖
proxy_set_header Authorization {q}{v}{q}; ‖ fastcgi_param DB_PASSWORD {v}; ‖
uwsgi_param session_id {v} ‖ Header always set X-Auth-Token {q}{v}{q} ‖ RequestHeader set Cookie {v} ‖
SetEnv APP_SECRET {v} ‖ Header add X-Session {v} ‖ Authorization: Token {v} ‖
Proxy-Authorization={q}Basic {v}{q} ‖ curl -H {q}Authorization: Bearer {v}{q}{t} ‖ {n}={q}{v}{q}{t} ‖
export {n}={q}{v}{q} ‖ "{n}": "{v}" ‖ {n} = {v}{t} ‖ --{n} {v} ‖ --{n}={v}{t} ‖ -{n} {v} ‖ ({n}: {v}) ‖
curl -fsS https://hc.example/ping/{v}{t} ‖ wget -q https://up.example/api/push/{v}?status=up ‖
https://kuma.example/api/v1/heartbeat/{v} ‖ https://git.example/hooks/{v} ‖
https://x.example/{v}/hooks/abc""".replace("\n", " ").split(" ‖ ")
VALUES = ["FakePass1", "Fake pass", "'Fake'tail", "'a -pb c'", "\"Fake two\"", "FakeTok-99", "admin:FakePass", "***",
          "$VAR", "'unclosed", "a\\b", "x|y", "x;y", "x&y", "<x>", "-dash", "*star", "a\\/b", "p@ss:w0rd", "ż ł"]


def command_line(r: random.Random) -> str:
    def opt() -> str:
        return "".join(" " + r.choice(OPTIONS) for _ in range(r.randint(0, 2)))
    line = r.choice(COMMAND_LINES)
    fill = {"o": opt(), "v": r.choice(VALUES + [rnd_word(r, 1, 16, string.printable[:94])]), "s": r.choice(["", " "]),
            "t": r.choice(["", "", " ", " | x", "; y", " && z", " 2>/dev/null", " >f", "|w", " #c", "\\"]),
            "q": r.choice(["", "\"", "'"]), "P": r.choice(["P", "eP", ""]), "k": r.choice("kKx"), "w": r.choice("wWx"),
            "a": r.choice("asx"), "n": r.choice(KEYWORDS)}
    for k, v in fill.items():
        line = line.replace("{" + k + "}", v)
    return r.choice(["", "", "*/5 * * * * ", "  ", "| ", "x; ", "sudo "]) + line


PEM = ["-----BEGIN PRIVATE KEY-----", "  -----BEGIN RSA PRIVATE KEY-----  ", "-----END PRIVATE KEY-----",
       "-----END RSA PRIVATE KEY-----", "MIIBVwIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA+/=",
       "Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,0011", "", "  ", "| table | row |", "next line",
       "- /srv/.env -----BEGIN PRIVATE KEY----- x",
       "{\"pem\": \"-----BEGIN PRIVATE KEY-----\\nFAKE\\n-----END PRIVATE KEY-----\\n\"}",
       "-----BEGIN PRIVATE KEY----- x"]


class RedactTest(unittest.TestCase):
    def check(self, lines: List[str]) -> None:
        text = "".join(x + "\n" for x in lines)
        want = bash("redact_secrets | md_masks", stdin=text.encode()).decode().split("\n")
        got = anon.md_masks(anon.redact_secrets(text)).split("\n")
        if got != want:
            self.fail(first_diffs(got, want, lines))

    def test_bash_test_cases(self):
        cases = re.findall(r"""^assert_eq "[^"]*"\s+"\$\(r '([^']*)'\)" """, (REPO / "tests/test_core.sh").read_text(),
                           re.M)
        unchanged = re.search(r"for line in (.*?); do", (REPO / "tests/test_core.sh").read_text(), re.S).group(1)
        cases += re.findall(r"'([^']*)'", unchanged)
        self.assertGreater(len(cases), 60)
        self.check(cases)

    def test_generated_lines(self):
        r = random.Random(2026)
        self.check([fuzz_line(r) for _ in range(6000)])

    def test_command_lines(self):
        r = random.Random(99)
        self.check([command_line(r) for _ in range(5000)])

    def test_private_keys(self):
        r = random.Random(5)
        self.check([r.choice(PEM) for _ in range(3000)])


class StripCtlTest(unittest.TestCase):
    def test_random_bytes_as_bash(self):
        r = random.Random(11)
        pool = [bytes([b]) for b in range(256)] + ["ż".encode(), "€".encode(), "😀".encode(), b"\xc2\x85", b"\xc2\x9b",
                                                   b"\xe2\x82", b"\xf0\x9f", b"\xed\xa0\x80", b"\xc0\xaf",
                                                   b"\xf4\x90\x80\x80"]
        data = b"\n".join(b"".join(r.choice(pool) for _ in range(r.randint(0, 30))).replace(b"\n", b"")
                          for _ in range(3000)) + b"\n"
        # glibc's iconv -c lets through 5- and 6-byte forms and code points past U+10FFFF; Python removes them too
        want = bash("strip_ctl", stdin=data).decode("utf-8", "ignore")
        got = anon.strip_ctl(data.decode("utf-8", "surrogateescape"))
        self.assertEqual(got.split("\n"), want.split("\n"))


# --- domains, names, the anonymization script -------------------------------------------------------------------------

OWN = ["shop.acme-corp.pl", "*.klient.com.pl", "www.example.org", "mail.firma-x.io.", "a.b", "web.ex", "..com",
       "Sklep.Duckdns.ORG", "x_y.pl", "acme-corp.pl"]
SEEN = ["https://api.klient-sklep.pl/x", "http://user:pw@cdn.media-firma.eu:8080/a",
        "https://download.docker.com/linux", "https://github.com/someowner/app", "git@github.com:x/y",
        "jan.kowalski@acme-mail.pl", "jo@acme-mail.pl", "root@acme-mail.pl", "user@1000.service",
        "postgresql@16-main.service", "MAILTO=anna@poczta.wp.pl", "rsync -a /srv backup.acme-old.pl:/data",
        "registry.firma-xyz.pl/shop/worker:2.1", "s3://acme-backups/db/", "gs://ab/x", "S3A://LongBucket/x",
        "https://acme.github.io/p", "x.example/y", "1.2.3.4/x", "a.b.c.x/", "deploy@10.0.0.x", "a.b@x.co",
        "https://shop.example/home/index", "config.php/", "sub.vendor.co.uk/a", "ftp://files.k.pl",
        "(host.example.net:/x", "=api.svc.local/", "'db.internal.lan:~"]
NAMES = ["jkowalski", "ola", "anna.nowak", "www-data", "ubuntu", "ab", "jo", "admin", "x", "deploy", "Ola"]
HOME = ["/home/jkowalski/x", "/home/jo/x", "/home/ubuntu/x", "/home/Ubuntu", "/home/a", "/home/al /home/jo",
        "~/home/x", "x/home/abcd", "/home/anna.nowak", "/home/$USER", "/home/user@x"]
HOSTS = ["webserver01", "WEBSERVER01", "web01-db", "webserver01_worker", "webserver01s", "dbhost"]


def anon_line(r: random.Random) -> str:
    pool = [OWN, SEEN, NAMES, HOME, HOSTS, [rnd_word(r, 1, 10)], UNI,
            ["backup-jkowalski.tar.gz", "ola:ola", "x-ola",
                                                                      "jkowalski_old", "app:app"]]
    parts = []
    for _ in range(r.randint(1, 8)):
        parts += [r.choice(r.choice(pool)), r.choice(SEPS)]
    return "".join(parts)


PASSWD = """root:x:0:0::/root:/bin/bash
www-data:x:33:33::/var/www:/usr/sbin/nologin
ubuntu:x:1000:1000::/home/ubuntu:/bin/bash
jkowalski:x:1001:1001:Jan Kowalski:/home/jkowalski:/bin/bash
ola:x:1002:1002::/home/ola:/bin/bash
nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin
svc:x:60001:60001::/:/bin/false
big:x:70000:70000::/:/bin/false
odd:x:abc:1::/:/bin/false
short:x
spaced:x: 1500 :1::/:/bin/false
octal:x:01750:1::/:/bin/false
"""
FAKE_GETENT = """[ "$1" = passwd ] || exit 2
if [ -n "$2" ]; then grep "^$2:" "$(dirname "$0")/passwd"; else cat "$(dirname "$0")/passwd"; fi
"""
FAKE_HOSTNAME = 'case "$1" in -f) echo webserver01.hosting-firma.pl ;; *) echo webserver01 ;; esac\n'
PREPARE = r'''HOST="$1"; C="$2"; shift 2; printf '%s\n' "$@" > "$DOMAINS"; cat > "$TMPD/report.txt"
prepare_anonymization "$TMPD/report.txt"; cat "$TMPD/anon.sed"; printf '\036'
sed -E -f "$TMPD/anon.sed" < "$TMPD/report.txt"; printf '\036'; harvest_domains "$TMPD/report.txt"'''


class AnonBase(unittest.TestCase):
    """Fake getent (accounts) and hostname, and a collect-root.sh directory with crontab owners."""

    def setUp(self):
        self.fake = fake_bin({"getent": FAKE_GETENT, "hostname": FAKE_HOSTNAME})
        (self.fake / "passwd").write_text(PASSWD)
        self.c = Path(tempfile.mkdtemp())
        (self.c / "complete").write_text("ok\n")
        (self.c / "cron").mkdir()
        for name in ("anna.nowak", "www-data", "ola", "big", ".hidden"):
            (self.c / "cron" / name).write_text("")
        (self.c / "cron" / "subdir").mkdir()

    def tearDown(self):
        shutil.rmtree(self.fake)
        shutil.rmtree(self.c)

    def bash_prepare(self, host: str, own: List[str], text: str, collected: bool = True) -> List[str]:
        out = bash(PREPARE, host, str(self.c) if collected else "", *own, stdin=text.encode(), path=[str(self.fake)])
        return out.decode().split("\x1e")

    def python(self, host: str, own: List[str], collected: bool = True) -> anon.Anonymization:
        ctx = Context(collected=self.c if collected else None, extra_path=[str(self.fake)], domains=list(own))
        return anon.anonymization(ctx, host)


class AnonTest(AnonBase):
    def test_accounts(self):
        ctx = Context(collected=self.c, extra_path=[str(self.fake)])
        self.assertEqual(sorted(set(anon.personal_accounts(ctx))),
                         ["anna.nowak", "big", "jkowalski", "octal", "odd", "ola", "spaced", "ubuntu"])

    def test_scripts_and_results_as_bash(self):
        r = random.Random(7)
        text = "".join(anon_line(r) + "\n" for _ in range(3000))
        for host, own, collected in (("webserver01", OWN, True), ("ubuntu", [], False), ("WEB01-db", OWN[:3], True),
                                     ("abc", [], True)):
            with self.subTest(host=host):
                script, result, harvested = self.bash_prepare(host, own, text, collected)
                a = self.python(host, own, collected)
                self.assertEqual(anon.harvest_domains(text), harvested.split("\n")[:-1])
                self.assertEqual(a.script(text), script)
                got = a.sed(text).run(text)
                if got != result:
                    self.fail(first_diffs(got.split("\n"), result.split("\n"), text.split("\n")))

    def test_bash_test_cases(self):
        core = (REPO / "tests/test_core.sh").read_text()
        cases = re.findall(r"""\$\(an '([^']*)'\)" +'([^']*)'""", core)
        self.assertGreater(len(cases), 20)
        text = "".join(c + "\n" for c, _ in cases)
        report = ("*/5 * * * * curl -fsS https://api.klient-sklep.pl/cron/run\n"
                  "| app | registry.firma-xyz.pl/shop/worker:2.1 |\n"
                  "rsync -a /srv backup.acme-old.pl:/data\nMAILTO=jan.kowalski@acme-mail.pl\n"
                  "deb https://download.docker.com/linux/ubuntu\nhttps://github.com/someowner/app.git\n"
                  "- postgresql@16-main.service\n")
        a = anon.Anonymization("testhost", ["www.example.org"], ["ubuntu", "jkowalski", "ola", "anna.nowak"])
        got = a.sed(report).run(text).split("\n")[:-1]
        for (case, want), g in zip(cases, got):
            if case.startswith("ubuntu-advantage"):
                continue   # run in Bash with HOST=ubuntu
            self.assertEqual(g, want, case)


BUILD = r'''LANG_CODE="$1"; load_lang; HOST="$2"; C="$3"; D="$4"; shift 4; printf '%s\n' "$@" > "$DOMAINS"
cp "$D/findings.tsv" "$FINDINGS"; cp "$D/body.md" "$BODY"; cp "$D/skipped.txt" "$SKIPPED"
SCANNER_NAME=srvsscanner.py; VERSION=test; FORMAT=md; OUTPUT="$TMPD/out.md"
build_report 7 2> "$TMPD/term" || exit 1; cat "$OUTPUT"; printf '\036'; cat "$TMPD/term"'''
DATE = re.compile(r"^(\| [^|]+ \| )[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2} [^|]* \|$", re.M)


class BuildTest(AnonBase):
    """The whole report: control characters, IPs, secrets, domains and names — as build_report puts them together."""

    def test_report_as_bash(self):
        from scanner.report import Finding, Report
        from scanner.texts import Texts
        from tests.bashref import LANG_DIR
        r = random.Random(3)
        ctl = ["\x1b[7m", "\x07", "\r", "\x9b", "\udcc2\udc9b", "\udcff", "1.2.3\x01.4", "pass\x7fword=x"]
        def line() -> str:
            x = r.random()
            s = fuzz_line(r) if x < 0.35 else command_line(r) if x < 0.55 else anon_line(r)
            if r.random() < 0.3:
                s += r.choice(ctl) + r.choice(["203.0.113.45", "2a01:4f8:c17:1234::1", "10.1.2.3:443", "x"])
            return s
        levels = ["CRIT", "WARN", "INFO", "OK"]
        findings = [Finding(r.choice(levels), r.choice(["5. Network", "12. Projects", "13. Cron"]),
                            line().replace("\t", " ")) for _ in range(150)]
        body = [line() for _ in range(1500)] + ["## 14. Hardening", "", "last line of the body"]
        skipped = [f"7. Docker — {line()}" for _ in range(10)]
        d = Path(tempfile.mkdtemp())
        try:
            enc = lambda s: s.encode("utf-8", "surrogateescape")   # noqa: E731
            (d / "findings.tsv").write_bytes(b"".join(enc(f"{f.level}\t{f.section}\t{f.text}\n") for f in findings))
            (d / "body.md").write_bytes(b"".join(enc(x + "\n") for x in body))
            (d / "skipped.txt").write_bytes(b"".join(enc(x + "\n") for x in skipped))
            for lang in ("en", "pl"):
                with self.subTest(lang=lang):
                    out = bash(BUILD, lang, "webserver01", str(self.c), str(d), *OWN, path=[str(self.fake)])
                    report_sh, term_sh = out.decode("utf-8", "surrogateescape").split("\x1e")
                    t = Texts(LANG_DIR, lang)
                    rep = Report(t)
                    rep.findings, rep.body, rep.skipped_list = list(findings), list(body), list(skipped)
                    text, summary = rep.build("webserver01", "srvsscanner.py test", True, 7, t("report_notice"),
                                              anon=self.python("webserver01", OWN))
                    if DATE.sub(r"\1DATE |", text) != DATE.sub(r"\1DATE |", report_sh):
                        self.fail(first_diffs(DATE.sub(r"\1DATE |", text).split("\n"),
                                              DATE.sub(r"\1DATE |", report_sh).split("\n"), []))
                    self.assertEqual(summary, [x for x in term_sh.split("\n") if x.startswith("  [")])
                    self.assertNotIn("klient-sklep", text)
                    self.assertIn("last line of the body", text)
        finally:
            shutil.rmtree(d)


class SplitTest(unittest.TestCase):
    def test_domains_as_bash(self):
        ds = ["www.Example.org", "shop.example.com.pl", "www.acme.duckdns.org", "a..b", ".a.b", "a.b.", "a", "",
              "a.b..", "..x", "a.b.c.", "x.ab.cd", "raw.githubusercontent.com", "poczta.wp.pl", "e.example",
              "acme.github.io", "api.acme-corp.pl", "A.B.C.D.example.", "github.com.", "x.y.wp.pl", "localhost",
              "x.localhost"]
        out = bash('for d in "$@"; do registrable_domain "$d" || echo -; '
                   'public_domain "$d" && echo public || echo own; done', *ds).decode().split("\n")[:-1]
        py = []
        for d in ds:
            sd = anon.split_domain(d)
            py += [f"{sd[0]} {sd[1]}" if sd else "-", "public" if anon.public_domain(d) else "own"]
        self.assertEqual(py, out)


class SedTest(unittest.TestCase):
    def test_inner_word_boundaries_take_a_character(self):
        """A \\b inside a rule is followed by something it must take: it never looks past the match."""
        for script in (anon.REDACT_SED, anon.EMAIL_SED, anon.HOME_SED, anon.HOME_GENERIC_SED, anon.MD_MASKS_SED):
            for line in script.split("\n"):
                regex = line[2:].split(line[1:2])[0] if line.startswith("s") else ""
                for m in re.finditer(r"\\b", regex):
                    if 0 < m.start() < len(regex) - 2:
                        self.assertTrue(regex[m.end():].startswith(("[^|;&]*[[:space:]]", "[0-9]{6,}")), line)

    def test_posix_longest_match(self):
        s = Sed(r"""s/\b(mysql)([^|;&]*[[:space:]])-p('[^']*'|"[^"]*"|[^[:space:]]+)/\1\2-p***/g""")
        self.assertEqual(s.run("mysql -p'abc'def\nmysql -p'a -pb c'\nmysql -p'a b'c\n"),
                         "mysql -p***\nmysql -p***\nmysql -p***c\n")

    def test_case_and_spaces_as_glibc(self):
        rx = re.compile(ere("^s[[:space:]]i$", icase=True))
        self.assertTrue(all(rx.match(x) for x in ("S I", "ſ\u2003ı", "s\ti")))
        self.assertFalse(any(rx.match(x) for x in ("s\u00a0i", "s İ", "s\ni")))
        self.assertFalse(re.match(ere("^[^a-z]$", icase=True), "ſ"))
        self.assertTrue(re.match(ere("^[^a-z]$", icase=True), "\u212a"))

    def test_no_match_crosses_a_line(self):
        self.assertEqual(Sed("s/a[^b]c/X/g\ns/d[[:space:]]e/Y/g").run("a\nc d\ne\nazc\n"), "a\nc d\ne\nX\n")

    def test_quick_check_changes_nothing(self):
        """Each rule run only on the lines with a text it needs = the rule run on every line."""
        r = random.Random(17)
        text = "".join(x + "\n" for x in [fuzz_line(r) for _ in range(1500)] + [command_line(r) for _ in range(1500)]
                       + [anon_line(r) for _ in range(1500)])
        script = anon.Anonymization("webserver01", OWN, NAMES).script(text)
        for s in (anon.REDACT_SED, script, anon.MD_MASKS_SED):
            for step in Sed(s).steps:
                for sub in ([step] if not isinstance(step, tuple) else step[1]):
                    quick = sub.run(text)
                    sub.quick = None
                    self.assertEqual(quick, sub.run(text), sub.cmd)

    def test_loop(self):
        self.assertEqual(Sed("s/x/y/\n:a\ns/(^|,)z/\\1q/\nt a").run("z,z,z\nxx\n"), "q,q,q\nyx\n")


if __name__ == "__main__":
    unittest.main()
