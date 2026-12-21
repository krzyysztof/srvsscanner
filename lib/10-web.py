"""Section 10: nginx, Apache, TLS certificates — ported from offline/lib/10-web.sh (v0.2.2)."""
from __future__ import annotations

import os
import re
from typing import Dict, List

from .context import Context
from .helpers import join_list, lines_of, tdiv
from .report import Report
from .sed import ere
from .shell import (awk_fields, awk_number, c_order, cmdsub, cut_field, echo, glob, grep, read_lines, read_sep,
                    read_ws, words)

CERT_WARN_DAYS = 30   # certificate: WARN / CRIT below this many days left — for shorter-lived
CERT_CRIT_DAYS = 14   # certificates below a third / a sixth of their lifetime

APACHE_FILES = ["/apache2.conf", "/conf/httpd.conf", "/ports.conf", "/conf-enabled/*.conf", "/sites-enabled/*",
                "/mods-enabled/*.conf", "/conf.d/*.conf"]
NGINX_SHOWN = ("server_name", "listen", "root", "ssl_protocols", "server_tokens", "ssl_certificate", "add_header",
               "client_max_body_size", "return")


def _rx(p: str, icase: bool = False) -> "re.Pattern[str]":
    """A pattern of GNU grep or sed (ERE, glibc's classes) as a Python regex."""
    return re.compile(ere(p, icase))


_AP_SHOWN = _rx(r": (ServerName|ServerAlias|Listen|<VirtualHost|DocumentRoot|ServerTokens|ServerSignature|TraceEnable"
                r"|SSLEngine|SSLProtocol|SSLCertificateFile|Options)[[:space:]>]"
                r"|: Header[[:space:]]+(always[[:space:]]+)?"
                r"(set|append)[[:space:]]+(Strict-Transport-Security|X-Frame-Options|X-Content-Type-Options"
                r"|Content-Security-Policy|Referrer-Policy)", True)
_AP_TOKENS = _rx(r": ServerTokens[[:space:]]+[A-Za-z]+", True)
_AP_SIGNATURE = _rx(r": ServerSignature[[:space:]]+[A-Za-z]+", True)
_AP_TRACE = _rx(r": TraceEnable[[:space:]]+Off", True)
_AP_INDEXES = _rx(r": Options[^#]*[[:space:]+](Indexes|All([[:space:]]|$))", True)
_AP_PROTOCOL = _rx(r": SSLProtocol", True)
_AP_OLD_TLS = _rx(r"[[:space:]+](SSLv3|TLSv1|TLSv1\.1)([[:space:]]|$)")
_AP_SSL_ON = _rx(r": SSLEngine[[:space:]]+on", True)
_AP_HSTS = _rx(r": Header.*Strict-Transport-Security", True)
_AP_XFO = _rx(r": Header.*(X-Frame-Options|frame-ancestors)", True)
_AP_XCTO = _rx(r": Header.*X-Content-Type-Options", True)
_AP_ROOT = _rx(r"^[^:]*: DocumentRoot[[:space:]]+(.*)$", True)
_AP_CERT = _rx(r"^[^:]*: SSLCertificateFile[[:space:]]+(.*[^[:space:]])[[:space:]]*$", True)
_AP_NAMES = _rx(r"^[^:]*: Server(Name|Alias)[[:space:]]+(.*)$", True)
_DOT = _rx(r"\.")

_NG_TOKENS = _rx(r"^[[:space:]]*server_tokens[[:space:]]+off")
_NG_PROTOCOLS = _rx(r"^[[:space:]]*ssl_protocols")
_NG_OLD_TLS = _rx(r"SSLv|TLSv1([^.]|$)|TLSv1\.1")
_NG_SSL = _rx(r"^[[:space:]]*listen[[:space:]].*(443|ssl)")
_NG_HSTS = _rx(r"^[[:space:]]*add_header[[:space:]]+Strict-Transport-Security", True)
_NG_XFO = _rx(r"^[[:space:]]*add_header[[:space:]]+"
              r"(X-Frame-Options|Content-Security-Policy[[:space:]].*frame-ancestors)", True)
_NG_XCTO = _rx(r"^[[:space:]]*add_header[[:space:]]+X-Content-Type-Options", True)
_NG_ROOT = _rx(r"^[[:space:]]*root[[:space:]]+([^;]+);.*")
_NG_CERT = _rx(r"^[[:space:]]*ssl_certificate[[:space:]]+([^;]+);.*")
_NG_NAMES = _rx(r"^[[:space:]]*server_name[[:space:]]+([^;]+);.*")
# awk's [[:space:]] (mawk: bytes, ASCII only)
_AWK_SPACE = "[ \t\n\v\f\r]"
_AWK_LEAD = re.compile(_AWK_SPACE + "+")
_NG_FILE = re.compile("# configuration file ")
_NG_DIRECTIVE = re.compile(f"{_AWK_SPACE}*({'|'.join(NGINX_SHOWN)}){_AWK_SPACE}")

_CN = _rx(r"^[[:space:]]*commonName[[:space:]]*= ")
_ISSUER = _rx(r"^[[:space:]]*(organizationName|commonName)[[:space:]]*= ")
_LEAD_BLANKS = _rx(r"^[[:space:]]+")
_KEY_ALGO = _rx(r"^[[:space:]]*Public Key Algorithm: ")
_KEY_BITS = _rx(r"^[[:space:]]*Public-Key: \((.*)\)")


def grep_q(text: str, rx: "re.Pattern[str]") -> bool:
    """grep -q: some line matches — also one with an encoding error, and a NUL ends a line (a binary file)."""
    return any(rx.search(line) for line in lines_of(text.replace("\0", "\n")))


def sed_p(text: str, rx: "re.Pattern[str]", repl: str) -> List[str]:
    """sed -nE 's/RX/REPL/p' (REPL: \\1 … only): the lines RX matches, its first match replaced."""
    return [rx.sub(lambda m: m.expand(repl), line, count=1) for line in lines_of(text) if rx.search(line)]


def bash_lower(s: str) -> str:
    """${s,,}: each character lowered on its own (towlower: one character for one)."""
    return "".join(c.lower() if len(c.lower()) == 1 else ("i" if c == "\u0130" else c) for c in s)


def awk_eq(field: str, value: str) -> bool:
    """awk '$2 == p' with p from -v: as numbers when both look like numbers, else as text."""
    a, b = awk_number(field), awk_number(value)
    return a == b if a is not None and b is not None else field == value


def _sort_u(lines: List[str]) -> List[str]:
    return sorted(set(lines), key=c_order)


# --- Apache -------------------------------------------------------------------------------------------------------

def web_apache(r: Report, ctx: Context, s: "WebState") -> int:
    """Apache: selected directives and checks — never the full configuration. 1: not installed; 2: installed, its
    configuration not read."""
    t = r.t
    if ctx.has("apache2"):
        binary, conf = "apache2", "/etc/apache2"
    elif ctx.has("httpd"):
        binary, conf = "httpd", "/etc/httpd"
    else:
        return 1
    r.out("")
    r.out(f"Apache: `{cmdsub(ctx.run([binary, '-v']).out.split(chr(10), 1)[0])}`")
    files = []
    for pattern in APACHE_FILES:
        for f in glob(ctx.sysroot, conf + pattern):
            p = ctx.sysroot + f
            if os.access(p, os.R_OK) and os.path.isfile(p):
                files.append(f)
    if not files:
        r.skipped("sk_cfg_access", "Apache")
        return 2
    cfg = ""
    for f in files:   # awk -v f=… '{ sub(/^[[:space:]]+/, "") } !/^(#|$)/ { print f ": " $0 }'
        try:
            text = (ctx.sys(f)).read_bytes().decode("utf-8", "surrogateescape")
        except OSError:
            continue
        for line in lines_of(text):
            line = _AWK_LEAD.sub("", line, count=1) if _AWK_LEAD.match(line) else line
            if line and not line.startswith("#"):
                cfg += f"{f}: {line}\n"
    r.h3(t("h3_directives", "Apache"))
    r.block(grep(cfg, _AP_SHOWN))
    for rx, key, good, default in ((_AP_TOKENS, "f_ap_tokens", "prod", "Full"),
                                   (_AP_SIGNATURE, "f_ap_signature", "off", "On")):
        found = [m.group(0) for line in grep(cfg, re.compile(".*")) for m in rx.finditer(line)]   # grep -o
        v = cmdsub(awk_fields(found[-1])[-1]) if found and awk_fields(found[-1]) else ""
        if bash_lower(v) != good:
            r.finding("INFO", key, v or default)
    if not grep_q(cfg, _AP_TRACE):
        r.finding("INFO", "f_ap_trace")
    if grep_q(cfg, _AP_INDEXES):   # Options All = every option except MultiViews, so Indexes too
        r.finding("WARN", "f_ap_indexes")
    if grep_q("".join(x + "\n" for x in grep(cfg, _AP_PROTOCOL)), _AP_OLD_TLS):
        r.finding("WARN", "f_old_tls", "Apache")
    if os.path.exists(ctx.sysroot + conf + "/mods-enabled/info.load"):
        r.finding("WARN", "f_ap_info")
    if os.path.exists(ctx.sysroot + conf + "/mods-enabled/status.load"):
        r.finding("INFO", "f_ap_status")
    if grep_q(cfg, _AP_SSL_ON):
        if not grep_q(cfg, _AP_HSTS):
            r.finding("WARN", "f_no_hsts", "Apache")
        if not grep_q(cfg, _AP_XFO):
            r.finding("WARN", "f_no_xfo", "Apache")
        if not grep_q(cfg, _AP_XCTO):
            r.finding("WARN", "f_no_xcto", "Apache")
    for root in read_lines("".join(x + "\n" for x in _sort_u(sed_p(cfg, _AP_ROOT, r"\1")))):
        root = read_ws(root, 1)[0].replace('"', "")
        s.add_root(r, ctx, root)
    s.certs += "".join(("Apache|" + x).replace('"', "") + "\n" for x in sed_p(cfg, _AP_CERT, r"\1"))
    names = "".join(x + "\n" for x in sed_p(cfg, _AP_NAMES, r"\2")).replace(" ", "\n")
    s.domains += "".join(x + "\n" for x in grep(names, _DOT))
    return 0


# --- nginx --------------------------------------------------------------------------------------------------------

def nginx_shown(cfg: str) -> List[str]:
    """The directives shown, under the file they come from (the awk program in 10-web.sh)."""
    out = []
    f = last = ""
    for line in lines_of(cfg):
        if _NG_FILE.match(line):
            fl = awk_fields(line)
            f = fl[3] if len(fl) > 3 else ""
            f = f[:-1] if f.endswith(":") else f
            continue
        if _NG_DIRECTIVE.match(line):
            if f != last:
                out.append("# " + f)
                last = f
            out.append("  " + line[re.match(_AWK_SPACE + "*", line).end():])   # type: ignore[union-attr]
    return out


def web_nginx(r: Report, ctx: Context, s: "WebState") -> int:
    """nginx: selected directives from nginx -T — never the full dump (it may contain tokens)."""
    t = r.t
    if not ctx.has("nginx"):
        return 1
    r.out(f"nginx: `{cmdsub(ctx.run(['nginx', '-v'], merge_stderr=True).out.split(chr(10), 1)[0])}`")
    if not r.needs_root(ctx.has_root, "nr_nginx"):
        return 2
    cfg = (ctx.read("nginx.txt") if ctx.cf("nginx.txt") else None) or ""   # already reduced by the collector
    if not cfg:
        r.finding("WARN", "f_nginx_t_fail")
        return 2
    r.h3(t("h3_directives", "nginx"))
    r.block(nginx_shown(cfg))
    # One directive per line, as nginx reads it (collect-root.sh, NGX_DIRS): without comments, quotes or other ones.
    if not grep_q(cfg, _NG_TOKENS):
        r.finding("INFO", "f_nginx_tokens")
    if grep_q("".join(x + "\n" for x in grep(cfg, _NG_PROTOCOLS)), _NG_OLD_TLS):
        r.finding("WARN", "f_old_tls", "nginx")
    if grep_q(cfg, _NG_SSL):
        if not grep_q(cfg, _NG_HSTS):
            r.finding("WARN", "f_no_hsts", "nginx")
        if not grep_q(cfg, _NG_XFO):
            r.finding("WARN", "f_no_xfo", "nginx")
        if not grep_q(cfg, _NG_XCTO):
            r.finding("WARN", "f_no_xcto", "nginx")
        r.out(f"_{t('note_headers')}_")
    for root in read_lines("".join(x + "\n" for x in _sort_u(sed_p(cfg, _NG_ROOT, r"\1")))):
        s.add_root(r, ctx, read_ws(root, 1)[0])
    s.certs += "".join("nginx|" + x + "\n" for x in sed_p(cfg, _NG_CERT, r"\1"))
    names = "".join(x + "\n" for x in sed_p(cfg, _NG_NAMES, r"\1")).replace(" ", "\n")
    s.domains += "".join(x + "\n" for x in grep(names, _DOT))
    return 0


class WebState:
    """What the web servers' parts leave for the certificates: SERVER|path lines ($TMPD/certs.txt), and the domains
    found (appended to ctx.domains at the end, as Bash appends to $DOMAINS)."""

    def __init__(self) -> None:
        self.certs = ""
        self.domains = ""

    @staticmethod
    def add_root(r: Report, ctx: Context, root: str) -> None:
        if not ctx.share_skip(r, root, inside=True) and os.path.isdir(ctx.sysroot + root):
            ctx.webroots.append(root)


# --- certificates ---------------------------------------------------------------------------------------------------

def openssl(ctx: Context, f: str, *args: str) -> str:
    return ctx.run(["openssl", "x509", "-in", f, "-noout", *args]).out


def cert_fields(ctx: Context, f: str) -> Dict[str, str]:
    """CN, SAN, issuer, dates and key of the certificate in F, as the openssl | sed pipes in 10-web.sh read them."""
    cn = cmdsub("".join(x + "\n" for x in sed_p(openssl(ctx, f, "-subject", "-nameopt", "multiline"), _CN, "")))
    san_lines = lines_of(openssl(ctx, f, "-ext", "subjectAltName"))[1:]   # tail -n +2
    san = " ".join(_LEAD_BLANKS.sub("", x.replace("DNS:", ""), count=1) for x in san_lines)
    iss = " ".join(sed_p(openssl(ctx, f, "-issuer", "-nameopt", "multiline"), _ISSUER, ""))
    beg = cmdsub("".join(cut_field(x, "=", 2) + "\n" for x in lines_of(openssl(ctx, f, "-startdate"))))
    end = cmdsub("".join(cut_field(x, "=", 2) + "\n" for x in lines_of(openssl(ctx, f, "-enddate"))))
    key = []
    for line in lines_of(openssl(ctx, f, "-text")):   # two s///p commands, one after the other
        if _KEY_ALGO.search(line):
            line = _KEY_ALGO.sub("", line, count=1)
            key.append(line)
        m = _KEY_BITS.search(line)
        if m:
            line = line[:m.start()] + m.group(1) + line[m.end():]
            key.append(line)
    return {"cn": cn, "san": cmdsub(san), "iss": cmdsub(iss), "beg": beg, "end": end, "key": cmdsub(" ".join(key))}


def section_web(r: Report, ctx: Context) -> None:
    t = r.t
    r.h2(t("s_web"))
    s = WebState()
    found, known = False, True
    for part in (web_nginx, web_apache):
        rc = part(r, ctx, s)
        found = found or rc != 1
        known = known and rc != 2
    ctx.domains += lines_of(s.domains)
    if not found:
        r.out(t("no_webserver"))

    # list: pem-to-read|path-to-show (the collector copies certificates from root-only places)
    certlist = ""
    if ctx.cf("certs/index.txt"):
        for line in read_lines(ctx.read("certs/index.txt") or ""):
            i, f = read_sep(line, "|", 2)
            certlist += echo(f"{ctx.collected}/certs/{i}.pem|{f}")
    else:
        paths = _sort_u([line.split("|", 1)[1] if "|" in line else line for line in lines_of(s.certs)])
        for line in read_lines("".join(p + "\n" for p in paths)):
            f = read_ws(line, 1)[0]
            certlist += echo(f"{ctx.sysroot}{f}|{f}")
    if not certlist:
        return
    r.h3(t("h3_certs"))
    r.header(t("h_file"), "CN / SAN", t("h_issuer"), t("h_valid_until"), t("h_days"), t("h_key"), t("h_used_by"))
    # One row per certificate: the same one under several paths (nginx's fullchain.pem starts with certbot's cert.pem)
    # is merged by its fingerprint. One that neither nginx nor Apache uses gets at most a WARN: certbot renews, and
    # keeps, every certificate it has. When an installed web server's configuration was not read, it counts as used.
    # Thresholds follow the lifetime: WARN under a third of it, CRIT under a sixth — at most CERT_WARN_DAYS /
    # CERT_CRIT_DAYS (10-web.sh says why).
    shown: Dict[str, str] = {}
    pem: Dict[str, str] = {}
    by: Dict[str, str] = {}
    keys: List[str] = []
    n = 0
    for line in read_lines(certlist):
        f, show = read_sep(line, "|", 2)
        u = cmdsub("".join(fl[0] + "\n" for fl in (x.split("|") for x in lines_of(s.certs))
                           if awk_eq(fl[1] if len(fl) > 1 else "", show)))
        k = ""
        if ctx.dead_share(f) is None and os.access(f, os.R_OK):
            k = cmdsub(openssl(ctx, f, "-fingerprint", "-sha256"))
        if not k:
            n += 1
            k = str(n)   # unreadable, or not a certificate: a row of its own
        if k not in shown:
            keys.append(k)
            pem[k] = f
            shown[k] = show
        elif u:
            shown[k] = f"{show}, {shown[k]}"   # a path a web server uses goes first
        else:
            shown[k] += ", " + show
        by[k] = cmdsub("".join(w + "\n" for w in _sort_u(words(by.get(k, "")) + words(u) or [""])))
    for k in keys:
        f = pem[k]
        u = join_list(words(by[k]) or [""])
        if not known and not u:
            u = "?"
        if ctx.dead_share(f) is not None:
            r.row(shown[k], t("share_no_answer"), "", "", "", "", u)
            continue
        if not os.access(f, os.R_OK):
            r.row(shown[k], t("no_access"), "", "", "", "", u)
            continue
        c = cert_fields(ctx, f)
        cn, san, end = c["cn"], c["san"], c["end"]
        d = ctx.days_until(end) if end else None   # not a certificate: no dates (date -d "" is today)
        days = "" if d is None else str(d)
        dom = echo(cn) + "".join(x.lstrip(" ") + "\n" for x in lines_of((san + "\n").replace(",", "\n")))
        ctx.domains += lines_of(dom)   # quoted in Bash: *.example.com is a name, not a glob
        r.row(shown[k], (cn or ("—" if san else "")) + (" / " + san if san else ""), c["iss"], end, days or "?",
              c["key"], u)
        # Named in findings by its CN, else (Let's Encrypt's tlsserver and shortlived certificates have none) by the
        # first DNS name in SAN, else by its file.
        name = cn or next((x for x in (san.split(", ") if san else []) if ":" not in x), "")
        name = name or shown[k].split(", ", 1)[0]
        if d is None:
            continue
        warn, crit = CERT_WARN_DAYS, CERT_CRIT_DAYS
        b = ctx.epoch(c["beg"]) if c["beg"] else None
        e = ctx.epoch(end) if b is not None else None
        if b is not None and e is not None:
            life = tdiv(e - b + 43200, 86400)   # whole days: Let's Encrypt's "90 days" are 90 days minus 1 second
            warn = min(warn, tdiv(life, 3))
            crit = min(crit, tdiv(life, 6))
            crit = crit if crit > 0 else 1   # days is 0 from a day before the end until a day after it
        if u:   # used, or unknown
            if d < 0:
                r.finding("CRIT", "f_cert_expired", name, end)
            elif d < crit:
                r.finding("CRIT", "f_cert_soon", name, days)
            elif d < warn:
                r.finding("WARN", "f_cert_soon", name, days)
            else:
                r.finding("OK", "f_cert_ok", name, days)
        elif d < 0:
            r.finding("WARN", "f_cert_unused_expired", name, end)
        elif d < warn:
            r.finding("WARN", "f_cert_unused_soon", name, days)
        else:
            r.finding("OK", "f_cert_ok", name, days)
