"""Section 11: databases on the host (PostgreSQL, MySQL/MariaDB, Redis, MongoDB) — ported from
offline/lib/11-databases.sh (v0.2.2). The configuration files may hold passwords: only the settings the report shows
leave the readers below (for pg_hba.conf only a number, for Redis only whether a password is needed)."""
from __future__ import annotations

import os
import re
from typing import Dict, List, Optional, Tuple

from .context import Context
from .helpers import lines_of, yn
from .report import Report
from .sed import ere
from .shell import arith, awk_fields, awk_v, cmdsub, glob, grep, grep_c, read_lines, read_sep, sed_p

PG_KEYS = ["listen_addresses", "port", "ssl", "password_encryption", "log_connections"]
MY_KEYS = ("bind-address skip-networking local-infile skip-grant-tables require-secure-transport port mysqlx "
           "mysqlx-bind-address datadir persisted-globals-load").split(" ")
MY_BOOL = {"skip-networking", "local-infile", "skip-grant-tables", "require-secure-transport", "mysqlx",
           "persisted-globals-load"}
MY_SHOWN = ["bind-address", "skip-networking", "local-infile", "skip-grant-tables", "require-secure-transport", "port"]
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def awk_lower(s: str) -> str:
    """mawk's tolower: ASCII letters only."""
    return s.translate(_ASCII_LOWER)


def bash_lower(s: str) -> str:
    """${s,,}: each character lowered on its own (towlower: one character for one)."""
    return "".join(c.lower() if len(c.lower()) == 1 else ("i" if c == "\u0130" else c) for c in s)


def dir_part(f: str) -> str:
    """${f%/*}"""
    i = f.rfind("/")
    return f[:i] if i >= 0 else f


def tab_read(line: str, n: int) -> List[str]:
    """IFS=$'\\t' read -r V1 … VN: a tab is a blank there — tabs around the fields trimmed, several count as one."""
    rest = line.strip("\t")
    out = []
    for _ in range(n - 1):
        parts = re.split("\t+", rest, maxsplit=1)
        out.append(parts[0])
        rest = parts[1] if len(parts) > 1 else ""
    out.append(rest)
    return out


def read_text(path: str, limit: Optional[int] = None) -> Optional[str]:
    try:
        with open(path, "rb") as f:
            data = f.read() if limit is None else f.read(limit)
    except OSError:
        return None
    return data.decode("utf-8", "surrogateescape")


# --- small readers ---------------------------------------------------------------------------------------------

_CONF_TRIM = re.compile(ere(r"[[:space:]]+$"))
_QUOTES = re.compile("^['\"]|['\"]$")


def conf_val(path: str, key: str) -> str:
    """The last value of "key = value" / "key value" (key in any case), without a comment, quotes or blanks around."""
    text = read_text(path)
    if text is None:
        return ""
    rx = re.compile(ere(r"^[[:space:]]*" + key + r"[[:space:]]*(=|[[:space:]])[[:space:]]*([^#]*).*", True))
    out = sed_p(text, rx, lambda m: m.group(2))
    last = cmdsub(lines_of(out)[-1] + "\n") if out else ""
    return _QUOTES.sub("", _CONF_TRIM.sub("", last, count=1))


def any_addr(s: str) -> bool:
    """The list of addresses (commas and/or blanks, quotes allowed) has one for all interfaces: 0.0.0.0, :: or *."""
    s = s.replace('"', "").replace("'", "").split("\n", 1)[0]
    return any(a in ("0.0.0.0", "::", "*") for a in re.split("[, \t]", s))


_PG_TRUE = re.compile("on|1|t|tr|tru|true|y|ye|yes")


def pg_on(v: str) -> bool:
    """PostgreSQL boolean: on/true/yes/1 or a prefix."""
    return _PG_TRUE.fullmatch(bash_lower(v)) is not None


# --- PostgreSQL ------------------------------------------------------------------------------------------------

_PG_NAME = re.compile(rb"[A-Za-z_][A-Za-z0-9_.]*")
_PG_EQ = re.compile(rb"[ \t]*=?[ \t]*")
_PG_PLAIN = re.compile(rb"[^ \t#]*")


def pg_settings(text: str) -> List[Tuple[str, str]]:
    """awk "$PG_CONF" (mawk: bytes): (name, value) per setting — names in any case, "=" optional, "#" outside quotes
    starts a comment, '' or \\' is a quote inside quotes; a quote that does not end: no setting."""
    out = []
    for line in lines_of(text):
        s = line.encode("utf-8", "surrogateescape")
        if s.endswith(b"\r"):
            s = s[:-1]
        s = s.lstrip(b" \t")
        m = _PG_NAME.match(s)
        if not m:
            continue
        name = s[:m.end()].lower()
        s = s[m.end():]
        s = s[_PG_EQ.match(s).end():]
        if s[:1] == b"'":
            v = b""
            n = len(s)
            i = 1
            while i < n:
                c = s[i:i + 1]
                if c == b"\\" and i < n - 1:
                    i += 1
                    c = s[i:i + 1]
                elif c == b"'":
                    if s[i + 1:i + 2] != b"'":
                        break
                    i += 1
                v += c
                i += 1
            if i >= n:
                continue
        else:
            v = _PG_PLAIN.match(s).group(0)
        out.append((name.decode(), v.replace(b"\t", b" ").decode("utf-8", "surrogateescape")))
    return out


class PgReader:
    """pg_read: "name<TAB>file<TAB>value" per setting, in the order the server reads them (include, include_if_exists,
    include_dir where they stand); "?<TAB>file" = a file that cannot be read. At most 300 files and 10 levels."""

    def __init__(self, root: str) -> None:
        self.root = root
        self.n = 0
        self.out: List[str] = []

    def read(self, f: str, d: int = 0) -> None:
        r = self.root
        self.n += 1
        if not (self.n <= 300 and d <= 10):
            return
        if not os.path.isfile(r + f):
            parent = r + dir_part(f)
            if os.path.isdir(parent) and not os.access(parent, os.X_OK):
                self.out.append(f"?\t{f}")
            return
        if not os.access(r + f, os.R_OK):
            self.out.append(f"?\t{f}")
            return
        text = read_text(r + f, 1048576)
        for n, v in pg_settings(text or ""):
            p = v[:-1] if v.endswith("/") else v
            if not p.startswith("/"):
                p = dir_part(f) + "/" + p
            if n in ("include", "include_if_exists"):
                self.read(p, d + 1)
            elif n == "include_dir":
                if os.path.isdir(r + p) and not (os.access(r + p, os.R_OK) and os.access(r + p, os.X_OK)):
                    self.out.append(f"?\t{p}")
                    continue
                for g in glob(r, p + "/*.conf"):
                    if os.path.isfile(r + g):
                        self.read(g, d + 1)
            else:
                self.out.append(f"{n}\t{f}\t{v}")


def pg_conf(root: str, conf: str) -> str:
    """The settings the report shows, as the server ends up with them: "key<TAB>file<TAB>value" (both empty: not
    set), after the "?" lines of the files that could not be read. postgresql.auto.conf (in the data directory) last."""
    v = conf[len("/etc/postgresql/"):] if conf.startswith("/etc/postgresql/") else conf
    reader = PgReader(root)
    reader.read(conf)
    all_ = cmdsub("\n".join(reader.out))
    dd = ""
    for line in all_.split("\n"):
        f = line.split("\t")
        if f[0] == "data_directory":
            dd = f[2] if len(f) > 2 else ""
    if not dd:
        dd = "/var/lib/postgresql/" + (v[:-len("/postgresql.conf")] if v.endswith("/postgresql.conf") else v)
    if not dd.startswith("/"):
        dd = dir_part(conf) + "/" + dd
    reader = PgReader(root)
    reader.read((dd[:-1] if dd.endswith("/") else dd) + "/postgresql.auto.conf")
    out: List[str] = []
    values: Dict[str, str] = {}
    files: Dict[str, str] = {}
    for line in (all_ + "\n" + "".join(x + "\n" for x in reader.out)).split("\n")[:-1]:
        f = line.split("\t") if line else []
        f1 = f[0] if f else ""
        if f1 == "?":
            out.append(line)
            continue
        values[f1] = f[2] if len(f) > 2 else ""
        files[f1] = f[1] if len(f) > 1 else ""
    out += [f"{k}\t{files.get(k, '')}\t{values.get(k, '')}" for k in PG_KEYS]
    return cmdsub("".join(x + "\n" for x in out))


def hba_trust(text: str) -> int:
    """awk "$HBA_TRUST": the "host…" rules whose method is trust — the last field (from the 5th on) without "=".
    A backslash at the end of a line joins the next one; "#" outside quotes starts a comment."""
    n = 0
    r = ""
    for line in lines_of(text):
        if line.endswith("\r"):
            line = line[:-1]
        if line.endswith("\\"):
            r += line[:-1]
            continue
        line = r + line
        r = ""
        q = False
        for i, c in enumerate(line):
            if c == '"':
                q = not q
            elif c == "#" and not q:
                line = line[:i]
                break
        f = awk_fields(line)
        m = ""
        for x in reversed(f[4:]):
            if "=" not in x:
                m = x
                break
        if f and f[0].startswith("host") and m == "trust":
            n += 1
    return n


# --- Redis -----------------------------------------------------------------------------------------------------

_REDIS_QUOTE = re.compile("^[\"']|[\"']$")


def _redis_open(s: str) -> bool:
    """opn(): the rules of a "user default …" line (from reset: off, no password) → on and nopass."""
    on = np = False
    for a in awk_fields(s)[2:]:
        t = _REDIS_QUOTE.sub("", awk_lower(a))
        if t == "on":
            on = True
        elif t == "off":
            on = False
        elif t == "reset":
            on = np = False
        elif t == "nopass":
            np = True
        elif t == "resetpass" or t[:1] in (">", "#"):
            np = False
    return on and np


def redis_auth(text: str, root: str) -> str:
    """awk "$REDIS_AUTH": "0" = the default user needs no password, "1" = it does (or it is off), "?" = the ACL file
    cannot be read."""
    rp = ""
    ud = ""
    af = ""
    for line in lines_of(text):
        if line.endswith("\r"):
            line = line[:-1]
        f = awk_fields(line)
        k = awk_lower(f[0]) if f else ""
        f2 = f[1] if len(f) > 1 else ""
        if k == "requirepass":
            rp = "" if f2 in ('""', "''") else f2
        if k == "user" and f2 == "default":
            ud = line
        if k == "aclfile":
            af = f2.replace('"', "").replace("'", "")
    if af:
        o = True
        acl = read_text(awk_v(root) + af)
        if acl is None:
            return "?"
        for line in lines_of(acl):
            w = awk_fields(line)
            if w and awk_lower(w[0]) == "user" and len(w) > 1 and w[1] == "default":
                o = _redis_open(line)
    elif ud:
        o = _redis_open(ud)
    else:
        o = rp == ""
    return "0" if o else "1"


_REDIS_V = re.compile(ere(r".* v=([0-9]+)\..*"))
_REDIS_BIND = re.compile(ere(r"^[[:space:]]*bind[[:space:]]"))
_REDIS_BIND_PREFIX = re.compile(ere(r"^[[:space:]]*bind[[:space:]]+"))
_ALL_V6 = re.compile(ere(r"(^|[[:space:]])::([[:space:]]|$)"))


def redis_major(ctx: Context) -> str:
    out = sed_p(ctx.run(["redis-server", "--version"], timeout=5).out, _REDIS_V, lambda m: m.group(1))
    return cmdsub(out.split("\n", 1)[0])


# --- MySQL / MariaDB -------------------------------------------------------------------------------------------

_MY_INCLUDE = re.compile(ere(r"^[[:space:]]*![[:space:]]*include(dir)?[[:space:]]+(.*[^[:space:]])"))


class MyCat:
    """my_cat: the option files as the server reads them, each between "\\fB<path>" and "\\fE" ("\\fU<path>": not
    readable), a !include / !includedir line replaced by what it names (up to 10 levels; world-writable files and
    debian.cnf skipped). At most 300 files for the whole section (MY_N)."""

    def __init__(self, root: str) -> None:
        self.root = root
        self.n = 0
        self.out: List[str] = []

    def cat(self, f: str, d: int = 0) -> None:
        self.n += 1
        if self.n > 300:
            return
        if not (os.path.isfile(f) and f.rsplit("/", 1)[-1] != "debian.cnf"):
            return
        try:
            mode = "%o" % (os.stat(f).st_mode & 0o7777)
        except OSError:
            mode = ""
        if mode[-1:] in ("2", "3", "6", "7"):
            return
        p = f[len(self.root):] if f.startswith(self.root) else f
        while "//" in p:
            p = p.replace("//", "/")
        if not os.access(f, os.R_OK):
            self.out.append("\fU" + p)
            return
        self.out.append("\fB" + p)
        text = read_text(f) or ""
        lines = text.replace("\0", "").split("\n")
        if lines[-1] == "":
            lines.pop()
        for line in lines:
            m = _MY_INCLUDE.search(line) if d < 10 else None
            if m:
                p = m.group(2)
                if not p.startswith("/"):
                    p = "/" + p
                if m.group(1):
                    for g in glob(self.root, p + "/*.cnf"):
                        self.cat(self.root + g, d + 1)
                else:
                    self.cat(self.root + p, d + 1)
            else:
                self.out.append(line)
        self.out.append("\fE")


_MY_V1 = re.compile(ere(r".* Ver ([0-9]+\.[0-9]+)\.[0-9]+-MariaDB.*"))
_MY_V2 = re.compile(ere(r".* Ver ([0-9]+\.[0-9]+)\..*"))


def my_ver(ctx: Context) -> str:
    """"mysql 8.0" / "mariadb 10.11" from mariadbd --version, else mysqld --version; empty when unknown."""
    r = ctx.run(["mariadbd", "--version"], timeout=5)
    text = r.out
    if not r.ok:
        text += ctx.run(["mysqld", "--version"], timeout=5).out
    for line in lines_of(text):
        line, n1 = _MY_V1.subn(lambda m: "mariadb " + m.group(1), line, count=1)
        if n1:
            return cmdsub(line)
        line, n2 = _MY_V2.subn(lambda m: "mysql " + m.group(1), line, count=1)
        if n2:
            return cmdsub(line)
    return ""


_MY_GROUP_VER = re.compile(r"-[0-9]+\.[0-9]+$")
_MY_PREFIX = re.compile(r"^(skip|disable|enable|maximum|loose)-")
_MY_ON = re.compile(r"1|on|true|force|force_plus_permanent")
_AWK_SPACE = " \t\n\v\f\r"


def my_opts(lines: List[str], ver: str) -> List[str]:
    """awk "$MY_OPTS" (mawk) on my_cat's lines: "F/U<TAB>path" per file read / not readable, then "key<TAB>value" for
    the keys shown — only from the server's [groups], as the server reads them."""
    vv = awk_fields(awk_v(ver))
    v1 = vv[0] if vv else ""
    v2 = vv[1] if len(vv) > 1 else ""

    def srv(g: str) -> bool:
        n, x = g, ""
        m = _MY_GROUP_VER.search(g)
        if m:
            n, x = g[:m.start()], g[m.start() + 1:]
        if x != "" and v2 != "" and x != v2:
            return False
        if n == "mysqld" or (x == "" and n == "server"):
            return True
        if v1 == "mysql":
            return False
        return n in ("mariadb", "mariadbd") or (x == "" and n in ("client-server", "galera"))

    def nocomment(s: str) -> str:
        q = ""
        e = False
        for i, c in enumerate(s):
            if c in "\"'" and not e:
                if q == "":
                    q = c
                elif q == c:
                    q = ""
            if q == "" and c == "#":
                return s[:i]
            e = q != "" and c == "\\" and not e
        return s

    out: List[str] = []
    opts: Dict[str, str] = {}
    stack: List[str] = []
    g = ""
    d = 0
    bad = 0
    for line in lines:
        if line.startswith("\fB"):
            stack.append(g)
            d += 1
            g = "\n"
            if not bad:
                out.append("F\t" + line[2:])
            continue
        if line == "\fE":
            g = stack.pop() if stack else ""
            d -= 1
            if d < bad:
                bad = 0
            continue
        if line.startswith("\fU"):
            if not bad:
                out.append("U\t" + line[2:])
            continue
        if bad:
            continue
        line = line.lstrip(_AWK_SPACE)
        if line == "" or line[0] in "#;!":
            continue
        if line.startswith("["):
            i = line.find("]")
            if i < 0:
                bad = d
                continue
            g = awk_lower(line[1:i].rstrip(_AWK_SPACE))
            continue
        if g == "\n":
            bad = d
            continue
        if not srv(g):
            continue
        s = nocomment(line)
        i = s.find("=")
        hv = i >= 0
        k, v = (s[:i], s[i + 1:]) if hv else (s, "")
        k = k.rstrip(_AWK_SPACE)
        v = v.strip(_AWK_SPACE)
        c = v[:1]
        if len(v.encode("utf-8", "surrogateescape")) > 1 and c in ('"', "'") and v.endswith(c):
            b = v.encode("utf-8", "surrogateescape")
            v = b[1:-1].decode("utf-8", "surrogateescape")
        k = awk_lower(k).replace("_", "-")
        p = ""
        while k not in MY_KEYS:
            m = _MY_PREFIX.match(k)
            if not m:
                break
            p = k[:m.end() - 1]
            k = k[m.end():]
        if k not in MY_KEYS or p == "maximum":
            continue
        if k in MY_BOOL:
            if p in ("skip", "disable"):
                v = "ON" if hv and v == "0" else "OFF"
            elif p == "enable":
                v = "OFF" if hv and v == "0" else "ON"
            elif not hv:
                v = "ON"
            else:
                v = "ON" if _MY_ON.fullmatch(awk_lower(v)) else "OFF"
        elif not hv or (p != "" and p != "loose"):
            continue
        opts[k] = v
    return out + [f"{k}\t{opts[k]}" for k in MY_KEYS if k in opts]


_MY_VER8 = re.compile(r"mysql ([0-9]+)\.")
_PERSIST_ON = re.compile("1|on|true")


def section_mysql(r: Report, ctx: Context) -> bool:
    t = r.t
    myv = my_ver(ctx)
    m = _MY_VER8.match(myv)
    n = arith(m.group(1)) if m else None
    x = n is not None and n >= 8   # X Protocol: on by default from MySQL 8
    cat = MyCat(ctx.sysroot)
    for f in ("/etc/my.cnf", "/etc/mysql/my.cnf"):
        cat.cat(ctx.sysroot + f)
    myo: Dict[str, str] = {}
    myp: Dict[str, bool] = {}
    mr: List[str] = []
    mu = False
    for line in my_opts(cat.out, myv):
        k, v = tab_read(line, 2)
        if k == "F":
            mr.append(v)
        elif k == "U":
            mu = True
        elif k:
            myo[k] = v
    # SET PERSIST (MySQL 8): mysqld-auto.cnf in the data directory, read after every option file
    if ctx.cf("mysqld_auto.txt") and myo.get("persisted-globals-load", "") != "OFF":
        v = myo.get("datadir") or "/var/lib/mysql"
        v = (v[:-1] if v.endswith("/") else v) + "/mysqld-auto.cnf"
        for line in read_lines(ctx.read("mysqld_auto.txt")):
            f, k, pf = tab_read(line, 3)
            if f != v:
                continue
            k = k.replace("_", "-")
            if not k:
                continue
            myp[k] = True
            if k in ("skip-networking", "local-infile", "require-secure-transport"):
                pf = "ON" if _PERSIST_ON.fullmatch(bash_lower(pf)) else "OFF"
            myo[k] = pf
        if myp:
            mr.append(v)
    if not (mr or mu):
        return False
    v = " ".join(mr)
    r.out("", "**MySQL/MariaDB**" + (f" (`{v}`)" if v else ""), "")
    if mr:
        r.header(t("h_setting"), t("h_value"))
        for k in MY_SHOWN:
            v = myo.get(k, "")
            if not v and k == "local-infile" and myv.startswith("mariadb"):
                v = t("default_val", "ON")
            if myp.get(k):
                v = t("from_persist", v)
            r.row(k, v)
        if x:
            r.row("mysqlx", myo.get("mysqlx") or t("default_val", "ON"))
            v = myo.get("mysqlx-bind-address") or t("default_val", "*")
            if myp.get("mysqlx-bind-address"):
                v = t("from_persist", v)
            r.row("mysqlx-bind-address", v)
        v = myo.get("bind-address", "")
        if myo.get("skip-networking", "") != "ON":   # skip-networking: no TCP at all, X Protocol neither
            if not v:
                r.finding("WARN", "f_my_nobind")
            elif any_addr(v):
                r.finding("WARN", "f_my_bind", v)
            v = myo.get("mysqlx-bind-address", "")
            if not x or myo.get("mysqlx", "") == "OFF":
                pass
            elif not v:
                r.finding("WARN", "f_my_x_nobind")
            elif any_addr(v):
                r.finding("WARN", "f_my_x_bind", v)
        if myo.get("local-infile", "") == "ON":
            r.finding("WARN", "f_my_infile")
        if not myo.get("local-infile", "") and myv.startswith("mariadb"):   # MariaDB: ON by default
            r.finding("WARN", "f_my_infile_maria")
        if myo.get("skip-grant-tables", "") == "ON":
            r.finding("CRIT", "f_my_skipgrant")
    if mu or (ctx.collected is None and x):
        if mr:
            r.out("")   # notes under the table, not in it
        if mu:
            r.skipped("sk_cfg_sudo", "MySQL")
        if ctx.collected is None and x:
            r.skipped("needs_sudo", t("nr_my_persist"))
    return True


# --- the section -----------------------------------------------------------------------------------------------

def _awk_tab_field(text: str, key: str, n: int) -> str:
    """awk -F'\\t' '$1 == KEY { print $N }' <<<TEXT, as $(…) gives it."""
    out = []
    for line in text.split("\n"):
        f = line.split("\t") if line else []
        if (f[0] if f else "") == key:
            out.append(f[n - 1] if n <= len(f) else "")
    return cmdsub("".join(x + "\n" for x in out))


def section_postgres(r: Report, ctx: Context) -> bool:
    t = r.t
    found = False
    for show in glob(ctx.sysroot, "/etc/postgresql/*/*/postgresql.conf"):
        pgc = ctx.sysroot + show
        if not os.path.exists(pgc):
            continue
        found = True
        r.out("", f"**PostgreSQL** `{show}`", "")
        if ctx.cf("pg_conf.txt"):
            c = awk_v(show)
            out = []
            for line in lines_of(ctx.read("pg_conf.txt") or ""):
                if line.split("\t", 1)[0] == c:
                    out.append(line.split("\t", 1)[1] if "\t" in line else line)
            pg = cmdsub("".join(x + "\n" for x in out))
        elif os.access(pgc, os.R_OK):
            pg = cmdsub(pg_conf(ctx.sysroot, show))
        else:
            pg = ""
        if pg:   # key, the file the value comes from, value; "?" = a file not read
            r.header(t("h_setting"), t("h_value"), t("h_file"))
            rows = [tab_read(line, 3) for line in pg.split("\n")]
            for k, src, v in rows:
                if k != "?":
                    r.row(k, v, src)
            if "\n?\t" in pg or pg.startswith("?\t"):
                r.out("")   # notes under the table, not in it
            for k, src, v in rows:
                if k == "?":
                    r.skipped("needs_sudo", src)
            ssl = _awk_tab_field(pg, "ssl", 3)
            if any_addr(_awk_tab_field(pg, "listen_addresses", 3)) and not pg_on(ssl):
                r.finding("WARN", "f_pg_nossl", show)
            if bash_lower(_awk_tab_field(pg, "password_encryption", 3)) == "md5":
                r.finding("INFO", "f_pg_md5")
        else:
            r.skipped("sk_cfg_sudo", "PostgreSQL")
        hba = (show[:-len("/postgresql.conf")] if show.endswith("/postgresql.conf") else show) + "/pg_hba.conf"
        if ctx.cf("pg_hba.txt"):
            f = awk_v(hba)
            out = []
            for line in lines_of(ctx.read("pg_hba.txt") or ""):
                p = line.split("|") if line else []
                if (p[0] if p else "") == f:
                    out.append(p[1] if len(p) > 1 else "")
            bad = cmdsub("".join(x + "\n" for x in out))
        elif os.access(ctx.sysroot + hba, os.R_OK):   # only a number leaves the file (options may hold passwords)
            bad = str(hba_trust(read_text(ctx.sysroot + hba) or ""))
        else:
            bad = ""
        n = arith(bad) if re.fullmatch("[0-9]+", bad) else 0   # [[ $bad -gt 0 ]]: Bash takes an expression (§8)
        if n is not None and n > 0:
            r.finding("CRIT", "f_pg_trust", hba, bad)
    return found


def section_redis(r: Report, ctx: Context) -> bool:
    t = r.t
    found = False
    for show in ("/etc/redis/redis.conf", "/etc/redis.conf"):
        f = ctx.sysroot + show
        if not os.path.exists(f):
            continue
        found = True
        r.out("", f"**Redis** `{show}`", "")
        rx = re.compile(ere("^" + show + r"\|"))
        collected = (ctx.read("redis.txt") or "") if ctx.cf("redis.txt") else ""
        if collected and grep_c(collected, lambda line: rx.search(line) is not None):
            first = grep(collected, rx)
            _, bind, prot, pw = read_sep(first[0], "|", 4) if first else ["", "", "", ""]
        else:
            text = read_text(f) if os.access(f, os.R_OK) else None
            pw = redis_auth(text, ctx.sysroot) if text is not None else "?"
            if pw == "?":
                r.skipped("sk_cfg_sudo", "Redis")
                continue
            lines = grep(text, _REDIS_BIND)
            bind = _REDIS_BIND_PREFIX.sub("", lines[-1], count=1) if lines else ""
            prot = conf_val(f, "protected-mode")
        prot = bash_lower(prot)
        r.header(t("h_setting"), t("h_value"))
        v = yn(t, pw) if pw in ("0", "1") else "?"
        r.row("bind", bind or t("redis_default_bind"))
        r.row("protected-mode", prot or "yes")
        r.row(t("r_password_req"), v)
        if pw != "0":
            continue   # a password is needed, or the default user is off (or it is not known)
        if not bind or "0.0.0.0" in bind or "*" in bind or _ALL_V6.search(bind):
            # protected-mode lets only local clients in while the default user has no password: from Redis 7
            # always, before only without bind. With bind and an older (or unknown) version it does not help.
            v = redis_major(ctx)
            n = arith(v) if re.fullmatch("[0-9]+", v) else None
            if prot == "no" or (bind and not (n is not None and n >= 7)):
                r.finding("CRIT", "f_redis_open")
            else:
                r.finding("WARN", "f_redis_prot_only")
        if prot == "no":
            r.finding("WARN", "f_redis_prot")
    return found


_MONGO_BIND = re.compile(ere(r"^[[:space:]]*bindIp:[[:space:]]*([^#]*).*"))
_MONGO_ALL = re.compile(ere(r"^[[:space:]]*bindIpAll:[[:space:]]*true"))
_MONGO_AUTH = re.compile(ere(r"^[[:space:]]*authorization:[[:space:]]*([a-z]+).*"))


def _last_line(out: str) -> str:
    return cmdsub(lines_of(out)[-1]) if out else ""


def section_mongo(r: Report, ctx: Context) -> bool:
    t = r.t
    f = ctx.sysroot + "/etc/mongod.conf"
    if not os.path.exists(f):
        return False
    r.out("", "**MongoDB** `/etc/mongod.conf`", "")
    text = read_text(f) if os.access(f, os.R_OK) else None
    if text is None:
        r.skipped("sk_cfg_sudo", "MongoDB")
        return True
    bindip = _last_line(sed_p(text, _MONGO_BIND, lambda m: m.group(1)))
    if grep_c(text, lambda line: _MONGO_ALL.search(line) is not None):
        bindip = "0.0.0.0 (bindIpAll)"
    auth = _last_line(sed_p(text, _MONGO_AUTH, lambda m: m.group(1)))
    r.header(t("h_setting"), t("h_value"))
    r.row("bindIp", bindip or "127.0.0.1")
    r.row("authorization", auth or "disabled")
    if auth != "enabled":
        if any_addr(bindip):
            r.finding("CRIT", "f_mongo_open")
        else:
            r.finding("WARN", "f_mongo_noauth")
    return True


def section_databases(r: Report, ctx: Context) -> None:
    t = r.t
    r.h2(t("s_databases"))
    found = section_postgres(r, ctx)
    if ctx.has("mysqld") or ctx.has("mariadbd"):
        found = section_mysql(r, ctx) or found
    found = section_redis(r, ctx) or found
    found = section_mongo(r, ctx) or found
    if not found:
        r.out(t("no_databases"))
