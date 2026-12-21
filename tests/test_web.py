"""Section 10 (web servers and TLS certificates): the same findings, body, domains to shorten and web roots as the
Bash version — the scenarios of tests/test_web.sh and generated ones: nginx -T as the collector reduces it, Apache
configuration files, real certificates made by openssl (any dates around the scan's time), and a fake openssl with
odd output."""
from __future__ import annotations

import random
import subprocess
import sys
import time
import unittest
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib import section  # noqa: E402
from tests.sectionref import FAKED as BASE, NOW, Scenario, Scenarios, write  # noqa: E402

web = section("10-web")
FAKED = BASE + ("nginx", "apache2", "httpd", "df")
PATCH = r'''s#\[\[ -d "\$r" \]\]#[[ -d "$SYSROOT$r" ]]#g'''   # web roots under SYSROOT
ALSO = ("web_apache", "web_nginx")


def new(ss: Scenarios, nginx: bool = False, apache: str = "") -> Scenario:
    s = ss.new()
    s.root({})
    s.has("nginx", nginx).has("apache2", apache == "apache2").has("httpd", apache == "httpd")
    s.command(["nginx", "-v"], "nginx version: nginx/1.24.0\n")
    s.command(["apache2", "-v"], "Server version: Apache/2.4.58 (Ubuntu)\nServer built: x\n")
    s.command(["httpd", "-v"], "Server version: Apache/2.4.62\n")
    return s


def stamp(t: float) -> str:
    return time.strftime("%Y%m%d%H%M%SZ", time.gmtime(t))


def mkcert(path: Path, subj: str = "/CN=a.example.com", san: Optional[str] = None, begin: float = -10,
           days: float = 90, key: str = "ec") -> None:
    """A self-signed certificate, valid from BEGIN days around the scan's time, for DAYS days."""
    path.parent.mkdir(parents=True, exist_ok=True)
    alg = {"ec": ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"], "ed25519": ["-newkey", "ed25519"],
           "rsa": ["-newkey", "rsa:1024"]}[key]
    start = NOW + begin * 86400
    cmd = ["openssl", "req", "-x509", *alg, "-nodes", "-keyout", "/dev/null", "-subj", subj,
           "-not_before", stamp(start), "-not_after", stamp(start + days * 86400), "-out", str(path)]
    if san:
        cmd[3:3] = ["-addext", "subjectAltName=" + san]
    subprocess.run(cmd, check=True, capture_output=True, stdin=subprocess.DEVNULL)


def nginx_data(s: Scenario, *lines: str, certs=()) -> None:
    """Root data: the reduced nginx -T, and CERTS ((path, maker) …) copied by the collector."""
    files = {"nginx.txt": "".join(x + "\n" for x in lines)}
    s.collected(files)
    if certs:
        (s.d / "collected" / "certs").mkdir()
        index = ""
        for i, (path, make) in enumerate(certs, 1):
            make(s.d / "collected" / "certs" / f"{i}.pem")
            index += f"{i}|{path}\n"
        write(s.d / "collected" / "certs" / "index.txt", index)


# --- generated scenarios -------------------------------------------------------------------------------------------

CERT_PATHS = ["/etc/ssl/a.pem", "/etc/letsencrypt/live/a.example.com/fullchain.pem",
              "/etc/letsencrypt/live/a.example.com/cert.pem", "/srv/nfs/app.pem", "/etc/ssl/q b.pem", "/etc/ssl/1",
              "/etc/ssl/\udce9.pem", "/etc/ssl/x|y.pem"]
ROOTS = ["/var/www/html", "/srv/nfs/app", "/var/www", "/var/www/q b", "/missing", "", "/var/www/\udce9"]
APACHE = ["ServerName www.example.com", "ServerAlias a.example.org b  c.example.net", "ServerName localhost",
          "Listen 443", "<VirtualHost *:443>", "</VirtualHost>", 'DocumentRoot "{root}"', "DocumentRoot {root}",
          "  DocumentRoot\t{root}  ", "ServerTokens Prod", "ServerTokens OS", "servertokens prod",
          "ServerTokens\tMinimal",
          "ServerTokens Pr\u017fd", "ServerTokens\u3000Prod", "ServerTokens Prod OS", "ServerSignature Off",
          "ServerSignature On", "TraceEnable Off", "TraceEnable on", "SSLEngine on", "SSLEngine off",
          "SSLProtocol all -SSLv3 +TLSv1", "SSLProtocol -all +TLSv1.2", "sslprotocol TLSv1.1", "SSLProtocol +TLSv1.3",
          "SSLCertificateFile {cert}", 'SSLCertificateFile "{cert}"  ', "Options Indexes FollowSymLinks",
          "Options -Indexes", "Options All", "Options +All", "Options None # Indexes", "Options\u3000Indexes",
          'Header always set Strict-Transport-Security "max-age=1"', "Header set X-Frame-Options DENY",
          "Header append X-Content-Type-Options nosniff", "Header set Content-Security-Policy \"frame-ancestors 'x'\"",
          "# ServerTokens Prod", "  # comment", "", "\t", "\r", "ServerName \udce9.example.com",
          "ServerName ```.example.com", "ServerName a.b|c", "Include x.conf"]
NGINX = ["server_name example.com www.example.com;", "server_name _;", "listen 443 ssl;", "listen 80;",
         "listen [::]:443;",
         "  root {root};", "root {root};", "ssl_protocols TLSv1 TLSv1.2;", "ssl_protocols TLSv1.2 TLSv1.3;",
         "ssl_protocols SSLv3;", "server_tokens off;", "server_tokens on;", "ssl_certificate {cert};",
         "add_header Strict-Transport-Security max-age=1;", "add_header X-Frame-Options DENY;",
         "add_header Content-Security-Policy \"frame-ancestors 'self'\";", "add_header x-content-type-options nosniff;",
         "client_max_body_size 10m;", "return 301 https://$host;", "\tlisten\t443;", "listen 8443 ssl", "root ;",
         "server_name \udce9.example.com;", "foo bar;", "", "\vlisten 443;", "server_tokens\u3000off;"]
NGINX_FILES = ["/etc/nginx/nginx.conf:", "/etc/nginx/sites-enabled/app:", "/etc/nginx/sites-enabled/a b:", "x"]


def fill(r: random.Random, lines, n: int) -> str:
    out = []
    for _ in range(n):
        out.append(r.choice(lines).replace("{root}", r.choice(ROOTS)).replace("{cert}", r.choice(CERT_PATHS)))
    return "\n".join(out) + r.choice(["\n", "\n", ""])


def random_servers(r: random.Random, s: Scenario) -> None:
    nginx = r.random() < 0.6
    apache = r.choice(["", "", "apache2", "httpd"])
    s.has("nginx", nginx).has("apache2", apache == "apache2").has("httpd", apache == "httpd")
    s.command(["nginx", "-v"], r.choice(["nginx version: nginx/1.24.0\n", "", "a\nb", "x`y\n"]))
    if apache:
        conf = "/etc/apache2" if apache == "apache2" else "/etc/httpd"
        names = (["apache2.conf", "ports.conf", "conf-enabled/security.conf", "sites-enabled/000-default.conf",
                  "sites-enabled/app", "sites-enabled/.hidden", "mods-enabled/ssl.conf", "conf-enabled/x.load"]
                 if apache == "apache2" else ["conf/httpd.conf", "conf.d/ssl.conf", "conf.d/z.conf"])
        files = {f"{conf}/{n}": fill(r, APACHE, r.randint(0, 12)) for n in r.sample(names, r.randint(0, len(names)))}
        s.root(files)
        for n in ("info.load", "status.load"):
            if r.random() < 0.2:
                s.root({f"{conf}/mods-enabled/{n}": "LoadModule x\n"})
        if files and r.random() < 0.1:
            (s.d / "root" / next(iter(files)).lstrip("/")).chmod(0)
        for path in CERT_PATHS:
            if r.random() < 0.3:
                make_cert(r, s.d / "root" / path.lstrip("/"))
    for root in ROOTS:
        if root and r.random() < 0.5:
            (s.d / "root" / root.lstrip("/")).mkdir(parents=True, exist_ok=True)
    if nginx and r.random() < 0.85:
        dump = []
        for _ in range(r.randint(0, 4)):
            if r.random() < 0.8:
                dump.append("# configuration file " + r.choice(NGINX_FILES))
            dump.append(fill(r, NGINX, r.randint(0, 6)).rstrip("\n"))
        certs = [(p, lambda f, r=r: make_cert(r, f)) for p in r.sample(CERT_PATHS, r.randint(0, 3))]
        nginx_data(s, *dump, certs=certs if r.random() < 0.7 else ())
        if r.random() < 0.1:
            write(s.d / "collected" / "nginx.txt", "")
    if r.random() < 0.2:
        mounts = [f"nas:/x {m} nfs rw 0 0" for m in r.sample(["/srv/nfs", "/var/www/up", f"{s.d}/root/srv/nfs"],
                                                             r.randint(1, 2))]
        s.root({"/proc/self/mounts": "\n".join(mounts) + "\n"})
        for m in mounts:
            s.command(["df", "-hPT", "--", m.split()[1]], "", rc=124)
        write(s.d / "ask_shares", "")


SUBJECTS = ["/CN=a.example.com", "/O=Example/CN=b.example.org", "/O=Example", "/CN=*.example.com", "/CN=localhost"]
SANS = [None, None, "DNS:a.example.com,DNS:*.example.com", "IP:192.0.2.1,DNS:x.example.com", "email:a@example.com"]
CERTS = {}


def make_cert(r: random.Random, path: Path) -> None:
    """A real certificate (one of a few, so that some paths hold the same one), or a file that is not one."""
    x = r.random()
    path.parent.mkdir(parents=True, exist_ok=True)
    if x < 0.1:
        write(path, "not a certificate\n")
        return
    if x < 0.15:
        path.mkdir(exist_ok=True)
        return
    spec = (r.choice(SUBJECTS), r.choice(SANS), r.choice([-400, -90, -60, -40, -30, -10, -1]),
            r.choice([3, 45, 64, 90, 365]), r.choice(["ec", "ec", "ed25519", "rsa"]))
    if spec not in CERTS:
        CERTS[spec] = len(CERTS)
        mkcert(Path(CERT_DIR.name) / f"{CERTS[spec]}.pem", *spec)
    path.write_bytes((Path(CERT_DIR.name) / f"{CERTS[spec]}.pem").read_bytes())


CERT_DIR = None   # set while the tests run


# --- a fake openssl: odd output ----------------------------------------------------------------------------------

def date_text(days: float) -> str:
    return time.strftime("%b %e %H:%M:%S %Y GMT", time.gmtime(NOW + days * 86400))


def fake_cert(r: random.Random, s: Scenario, f: str) -> None:
    def x509(*args: str, out: str) -> None:
        s.command(["openssl", "x509", "-in", f, "-noout", *args], out)
    x509("-fingerprint", "-sha256", out=r.choice(["sha256 Fingerprint=AA:BB\n", "sha256 Fingerprint=CC:DD\n", "",
                                                  "sha256 Fingerprint=EE\n"]))
    x509("-subject", "-nameopt", "multiline", out=r.choice([
        "subject=\n    commonName                = a.example.com\n", "subject=\n    organizationName = Example\n", "",
        "    commonName = \udce9.example.com\n", "commonName = one\n  commonName= two\n  commonName =  three\n",
        "\u3000commonName = wide.example.com\n", "    commonName                = -n\n",
        "    commonName = a|b ``` [x](y)\n"]))
    x509("-ext", "subjectAltName", out=r.choice([
        "X509v3 Subject Alternative Name: \n    DNS:a.example.com, DNS:b.example.com\n", "",
        "X509v3 Subject Alternative Name: \n    IP Address:192.0.2.1, DNS:x.example.com\n", "only one line\n",
        "X509v3 Subject Alternative Name: critical\n    DNS:a.example.com,DNS:c\n    second\n",
        "h\n\tDNS:\udce9.example.com\n", "h\n    , DNS:lead.example.com\n"]))
    x509("-issuer", "-nameopt", "multiline", out=r.choice([
        "issuer=\n    countryName = US\n    organizationName          = Let's Encrypt\n"
        "    commonName                = E5\n",
        "", "issuer=\n    commonName = self\n"]))
    d = r.choice([-400, -90, -40, -10, 0])
    life = r.choice([3, 45, 64, 90, 365, 0.5])
    x509("-startdate", out=r.choice([f"notBefore={date_text(d)}\n", "", "notBefore=garbage\n", "noequals\n"]))
    x509("-enddate", out=r.choice([f"notAfter={date_text(d + life)}\n", "", "notAfter=garbage\n",
                                   f"notAfter={date_text(r.choice([-1, 0, 1, 5, 13, 14, 15, 29, 30, 31, 200]))}\n",
                                   "a=b=c\n"]))
    x509("-text", out=r.choice([
        "        Public Key Algorithm: id-ecPublicKey\n                Public-Key: (256 bit)\n", "",
        "Public Key Algorithm: rsaEncryption\nPublic-Key: (1024 bit)\nPublic Key Algorithm: Public-Key: (x)\n",
        "    Public-Key: ((nested))\n"]))


def random_fake_certs(r: random.Random, s: Scenario) -> None:
    s.has("nginx", True).has("apache2", False).has("httpd", False)
    s.command(["nginx", "-v"], "nginx version: nginx/1.24.0\n")
    used = r.sample(CERT_PATHS, r.randint(0, 3))
    lines = ["# configuration file /etc/nginx/sites-enabled/app:", r.choice(["listen 443 ssl;", "listen 80;"])]
    lines += [f"ssl_certificate {p};" for p in used]
    if r.random() < 0.8:
        files = {"nginx.txt": "".join(x + "\n" for x in lines)}
        if r.random() < 0.1:
            files["nginx.txt"] = ""
        s.collected(files)
        (s.d / "collected" / "certs").mkdir()
        index = ""
        for i, p in enumerate(r.sample(CERT_PATHS, r.randint(0, 4)) + used[:1], 1):
            pem = s.d / "collected" / "certs" / f"{i}.pem"
            if r.random() < 0.9:
                write(pem, "x\n")
            fake_cert(r, s, str(pem))
            index += f"{i}|{p}\n"
        write(s.d / "collected" / "certs" / "index.txt", index)
    else:
        s.has("nginx", False).has("apache2", True)
        s.root({"/etc/apache2/sites-enabled/app.conf": "SSLEngine on\n" + "".join(f"SSLCertificateFile {p}\n"
                                                                                   for p in used)})
        for p in used:
            if r.random() < 0.9:
                write(s.d / "root" / p.lstrip("/"), "x\n")
            fake_cert(r, s, str(s.d / "root" / p.lstrip("/")))


class SameAsBash(unittest.TestCase):
    def compare(self, ss: Scenarios) -> None:
        for lang in ("en", "pl"):
            for i, (s, ref) in enumerate(zip(ss.all, ss.bash("section_web", lang, patch=PATCH, also=ALSO))):
                with self.subTest(lang=lang, scenario=i):
                    self.assertEqual(s.python(web.section_web, lang), ref)

    def test_real_certificates(self):
        global CERT_DIR
        ss = Scenarios(FAKED)
        CERT_DIR = __import__("tempfile").TemporaryDirectory()
        try:
            s = new(ss, nginx=True)                                       # the scenarios of test_web.sh
            nginx_data(s, "# configuration file /etc/nginx/sites-enabled/app:", "listen 443 ssl;", "listen 443 ssl;",
                       "ssl_protocols TLSv1 TLSv1.2;", "server_name app.example.com www.example.com;")
            s = new(ss, nginx=True)
            nginx_data(s, "# configuration file /etc/nginx/sites-enabled/app:", "listen 443 ssl;",
                       *(f"ssl_certificate /etc/ssl/{cn}.pem;" for cn in ("expired", "crit", "warn", "ok")),
                       certs=[(f"/etc/ssl/{cn}.pem", lambda f, cn=cn, d=d: mkcert(f, f"/CN={cn}.example.com", None,
                                                                                    -100, d))
                              for cn, d in (("expired", 95), ("crit", 105), ("warn", 120), ("ok", 490))])
            L = "/etc/letsencrypt/live/a.example.com"
            same = lambda f: mkcert(f, "/CN=a.example.com", None, -100, 110)   # noqa: E731
            s = new(ss, nginx=True)
            nginx_data(s, "# configuration file /etc/nginx/sites-enabled/a:", f"ssl_certificate {L}/fullchain.pem;",
                       certs=[(f"{L}/cert.pem", same)])
            (s.d / "collected/certs/2.pem").write_bytes((s.d / "collected/certs/1.pem").read_bytes())
            write(s.d / "collected/certs/index.txt", f"1|{L}/cert.pem\n2|{L}/fullchain.pem\n")
            for dump in ("# configuration file /etc/nginx/nginx.conf:\nserver_tokens off;", ""):
                s = new(ss, nginx=True)
                nginx_data(s, *([dump] if dump else []), certs=[
                    ("/etc/letsencrypt/live/old.example.com/cert.pem", lambda f: mkcert(f, "/CN=old.example.com",
                                                                                       None, -100, 95)),
                    ("/etc/letsencrypt/live/fine.example.com/cert.pem", lambda f: mkcert(f, "/CN=fine.example.com",
                                                                                        None, -100, 490))])
                if not dump:
                    write(s.d / "collected/nginx.txt", "")
            for begin in (-25, -35, -40):
                s = new(ss, nginx=True)
                nginx_data(s, "ssl_certificate /etc/ssl/short.pem;", certs=[
                    ("/etc/ssl/short.pem", lambda f, b=begin: mkcert(f, "/CN=short.example.com", None, b, 45))])
            s = new(ss, nginx=True)
            nginx_data(s, "ssl_certificate /etc/ssl/junk.pem;", certs=[("/etc/ssl/junk.pem",
                                                                        lambda f: write(f, "not a certificate\n"))])
            s = new(ss, nginx=True)
            nginx_data(s, f"ssl_certificate {L}/fullchain.pem;", "ssl_certificate /etc/ssl/noname.pem;", certs=[
                (f"{L}/fullchain.pem", lambda f: mkcert(f, "/O=Example", "IP:192.0.2.1,DNS:app.example.com,"
                                                        "DNS:*.example.com", -40, 45)),
                ("/etc/ssl/noname.pem", lambda f: mkcert(f, "/O=Example", None, -40, 45))])
            s = new(ss, apache="apache2")
            s.root({"/etc/apache2/sites-enabled/app.conf": "<VirtualHost *:443>\n    SSLEngine on\n"
                                                           "    SSLCertificateFile /etc/ssl/certs/app.pem\n"
                                                           "</VirtualHost>\n"})
            mkcert(s.d / "root/etc/ssl/certs/app.pem", "/CN=sysroot.example.com", None, -1, 400)
            s = new(ss, nginx=True)
            nginx_data(s, "root /srv/nfs/app;", "root /var/www;")
            s.root({"/proc/self/mounts": "a:/x /srv/nfs nfs rw 0 0\nb:/y /var/www/up nfs rw 0 0\n"})
            s.command(["df", "-hPT", "--", "/srv/nfs"], "", rc=124).command(["df", "-hPT", "--", "/var/www/up"], "",
                                                                            rc=124)
            write(s.d / "ask_shares", "")
            s = new(ss, apache="apache2")                                 # a certificate on a share
            s.root({"/etc/apache2/sites-enabled/app.conf": "SSLCertificateFile /srv/nfs/app.pem\n"
                                                           "SSLCertificateFile /etc/ssl/ok.pem\n"})
            mkcert(s.d / "root/srv/nfs/app.pem", "/CN=nfs.example.com", None, -1, 400)
            mkcert(s.d / "root/etc/ssl/ok.pem", "/CN=ok.example.com", None, -1, 400)
            s.root({"/proc/self/mounts": f"a:/x {s.d}/root/srv/nfs nfs rw 0 0\n"})
            s.command(["df", "-hPT", "--", f"{s.d}/root/srv/nfs"], "", rc=124)
            write(s.d / "ask_shares", "")
            r = random.Random(10)
            for _ in range(150):
                random_servers(r, new(ss))
            self.compare(ss)
        finally:
            ss.close()
            CERT_DIR.cleanup()

    def test_odd_openssl_output(self):
        ss = Scenarios(FAKED + ("openssl",))
        try:
            r = random.Random(11)
            for _ in range(200):
                random_fake_certs(r, new(ss))
            self.compare(ss)
        finally:
            ss.close()


if __name__ == "__main__":
    unittest.main()
