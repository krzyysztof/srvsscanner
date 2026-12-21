"""Section 6: SSH configuration and keys — ported from offline/lib/06-ssh.sh (v0.2.2)."""
from __future__ import annotations

import os
import re
from typing import Dict, List, Optional

from . import section
from .context import Context
from .helpers import join_list, lines_of
from .report import Report, md
from .sed import ere
from .shell import (arith, awk_fields, c_order, cmdsub, cut_field, echo, executable, grep, ls_1, read_lines, read_sep,
                    read_ws, words)

SETTINGS = ["port", "listenaddress", "permitrootlogin", "passwordauthentication", "kbdinteractiveauthentication",
            "pubkeyauthentication", "permitemptypasswords", "usepam", "authenticationmethods", "allowusers",
            "allowgroups", "denyusers", "denygroups", "maxauthtries", "logingracetime", "x11forwarding",
            "allowtcpforwarding", "allowagentforwarding"]
# the settings a Match block may open, in the order of the global values handed to awk (SSH_G)
MATCH_KEYS = ["permitrootlogin", "permitemptypasswords", "passwordauthentication", "kbdinteractiveauthentication",
              "authenticationmethods"]
_KEY_ONLY = re.compile(ere(r",(publickey|hostbased|gssapi-with-mic)(:[^,]*)?,"))
_KBD = re.compile(ere(r",keyboard-interactive(:[^,]*)?,"))
_WEAK = re.compile(ere(r"-cbc$|arcfour|3des|hmac-md5|-96$|diffie-hellman-group1-|diffie-hellman-group14-sha1"
                       r"|diffie-hellman-group-exchange-sha1"))
_FIRST_WORD = re.compile("[^ ]* *")
_DIGITS = re.compile("[0-9]+")


def ssh_risks(root: str, empty: str, pw: str, kbd: str, pam: str, methods: str) -> str:
    """What these values let in: " root_yes root_key empty pw kbd " (those that apply, with a blank before and after
    each). A password counts only when it is enough alone: AuthenticationMethods "publickey,password" wants a key and
    then a password ("-" or nothing = any)."""
    r = " "
    pwl = kbl = False
    m = methods or "any"
    if root == "yes":
        r += "root_yes "
    elif root in ("without-password", "prohibit-password"):
        r += "root_key "
    if empty == "yes":
        r += "empty "
    if m == "-":
        m = "any"
    for lst in words(m.split("\n", 1)[0]):   # read -ra lists <<<"$m": the first line's words
        if lst == "any":
            pwl = kbl = True
            continue
        if _KEY_ONLY.search(f",{lst},"):
            continue
        if ",password," in f",{lst},":
            pwl = True
        if _KBD.search(f",{lst},"):
            kbl = True
    if pw == "yes" and pwl:
        r += "pw "
    if kbd == "yes" and pam == "yes" and kbl:
        r += "kbd "
    return r


# --- sshd -T, as awk reads it ----------------------------------------------------------------------------------------

def values_of(sshd: str, k: str) -> str:
    """awk '$1 == k { $1 = ""; sub(/^ /, ""); print }' | paste -sd' ': every value of K, words joined by one blank."""
    found = []
    for line in lines_of(sshd):
        f = awk_fields(line)
        if f and f[0] == k:
            found.append(" ".join(f[1:]))
    return " ".join(found)


def sv(sshd: str, k: str) -> Optional[str]:
    """awk '$1 == k { print $2; exit }': the first word of K's first value; None: no such line (nothing printed)."""
    for line in lines_of(sshd):
        f = awk_fields(line)
        if f and f[0] == k:
            return f[1] if len(f) > 1 else ""
    return None


def first_value(sshd: str, k: str) -> str:
    """awk '$1 == k { $1 = ""; sub(/^ /, ""); print; exit }'"""
    for line in lines_of(sshd):
        f = awk_fields(line)
        if f and f[0] == k:
            return " ".join(f[1:])
    return ""


# --- Match blocks ---------------------------------------------------------------------------------------------------

def _tab_fields(line: str) -> List[str]:
    """awk -F'\\t': $1, $2 (empty past the last field)."""
    f = line.split("\t")
    return [f[0], f[1] if len(f) > 1 else ""]


def first_per_setting(match: str) -> str:
    """awk -F'\\t' '{ k = $2; sub(/ .*/, "", k) } !seen[$1, k]++': each condition's first line of each setting."""
    seen = set()
    out = []
    for line in lines_of(match):
        cond, kv = _tab_fields(line)
        key = cond + "\x1c" + kv.split(" ", 1)[0]   # SUBSEP
        if key not in seen:
            seen.add(key)
            out.append(line + "\n")
    return "".join(out)


def match_values(match: str, glob: List[str]) -> str:
    """Per condition (in the order of its first line): the condition, then the value of each of MATCH_KEYS — its own
    first non-empty one, else the global one (GLOB, "-" for none) — tab-separated, as the awk program in 06-ssh.sh."""
    order: List[str] = []
    val: Dict[str, str] = {}
    for line in lines_of(match):
        cond, kv = _tab_fields(line)
        k = kv.split(" ", 1)[0]
        v = kv[_FIRST_WORD.match(kv).end():]   # type: ignore[union-attr]
        if cond not in order:
            order.append(cond)
        if v != "" and (cond + "\x1c" + k) not in val:
            val[cond + "\x1c" + k] = v
    return "".join(cond + "".join("\t" + val.get(cond + "\x1c" + k, g) for k, g in zip(MATCH_KEYS, glob)) + "\n"
                   for cond in order)


def _tab_read(line: str, n: int) -> List[str]:
    """IFS=$'\\t' read -r V1 … VN: a tab is a blank there — tabs around the fields trimmed, several count as one."""
    rest = line.strip("\t\n")
    out = []
    for _ in range(n - 1):
        parts = re.split("[\t\n]+", rest, maxsplit=1)
        out.append(parts[0])
        rest = parts[1] if len(parts) > 1 else ""
    out.append(rest)
    return out


# --- keys -------------------------------------------------------------------------------------------------------

def bash_number(s: str) -> Optional[int]:
    """The value Bash's arithmetic gives a key's bits or a count: digits (blanks around them allowed; a leading 0:
    octal), nothing = 0. None: an error, or not a number (Bash would read it as an expression: PLAN-PYTHON.md §8)."""
    s = s.strip(" \t\n")
    if s == "":
        return 0
    return arith(s) if _DIGITS.fullmatch(s) else None


def key_lines(ctx: Context) -> str:
    """name|type|bits per key in the accounts' authorized_keys — other accounts' files only if they are normal files
    (a named pipe would block, a link may lead to a device), each read with a time limit."""
    out = []
    for line in read_lines(ctx.run(["getent", "passwd"]).out):
        f = read_sep(line, ":", 7)
        name, home = f[0], f[5]
        if ctx.dead_share(home) is not None:
            continue   # its share does not answer (a note under the table)
        for path in (home + "/.ssh/authorized_keys", home + "/.ssh/authorized_keys2"):
            r = cmdsub(os.path.realpath(path))   # readlink -f
            if not (os.path.isfile(r) and os.access(r, os.R_OK) and not r.startswith(("/proc/", "/sys/"))):
                continue
            for kl in read_lines(ctx.run(["ssh-keygen", "-lf", r], timeout=10).out):
                bits, _, rest = read_ws(kl, 3)
                typ = rest.rsplit("(", 1)[-1]
                out.append(echo(f"{name}|{typ[:-1] if typ.endswith(')') else typ}|{bits}"))
    return "".join(out)


def sort_u_by_name_type(text: str) -> List[str]:
    """sort -u -t'|' -k1,2: one line per account and key type (the first one in), by those two fields."""
    first: Dict[str, str] = {}
    for line in lines_of(text):
        f = line.split("|")
        first.setdefault("|".join(f[:2]), line)
    return [first[k] for k in sorted(first, key=c_order)]


def section_ssh(r: Report, ctx: Context) -> None:
    t = r.t
    r.h2(t("s_ssh"))
    sshd_bin = ctx.which("sshd") or ctx.sysroot + "/usr/sbin/sshd"
    sshd = (ctx.read("sshd.txt") if ctx.cf("sshd.txt") else None) or ""   # as main copies it (detect_ssh_ports)
    if not executable(sshd_bin) and not sshd:
        r.out(t("no_sshd"))
        return
    version = cmdsub(ctx.run(["ssh", "-V"], timeout=5, merge_stderr=True).out.split("\n", 1)[0])
    r.out(t("ssh_version", version, section("03-software").package_of(ctx, sshd_bin)))
    r.out("")
    r.out(t("ssh_dropins", join_list(ls_1([ctx.sysroot + "/etc/ssh/sshd_config.d/"]))))

    prl = ""   # effective PermitRootLogin (the most open one, when a Match block opens more)
    if r.needs_root(ctx.has_root, "nr_sshd"):
        if not sshd:
            r.finding("WARN", "f_sshd_t_fail")
        else:
            r.h3(t("h3_sshd_t"))
            r.header(t("h_setting"), t("h_value"))
            for k in SETTINGS:
                r.row(k, values_of(sshd, k))

            def get(k: str) -> str:
                return sv(sshd, k) or ""
            prl = get("permitrootlogin")
            emp, pw, kbd, pam = get("permitemptypasswords"), get("passwordauthentication"), \
                get("kbdinteractiveauthentication"), get("usepam")
            am = first_value(sshd, "authenticationmethods")
            g = ssh_risks(prl, emp, pw, kbd, pam, am)
            if " root_yes " in g:
                r.finding("CRIT", "f_root_login")
            if " root_key " in g:
                r.finding("WARN", "f_root_key", prl)
            if " empty " in g:
                r.finding("CRIT", "f_empty_pw")
            if " pw " in g:
                r.finding("WARN", "f_ssh_pw")
            if " kbd " in g:
                r.finding("WARN", "f_ssh_kbd")
            # Match blocks (sshd -T leaves them out): a condition's own values over the global ones; a finding only
            # for what it opens more than the global settings. The first value of a setting wins.
            opened = ""
            match = ctx.read("sshd_match.txt") if ctx.cf("sshd_match.txt") else None
            if match:
                r.h3(t("h3_sshd_match"))
                r.header(t("h_condition"), t("h_setting"), t("h_value"))
                firsts = first_per_setting(match)
                for line in read_lines(firsts):
                    cond, kv = _tab_read(line, 2)
                    r.row(cond, kv.split(" ", 1)[0], kv.split(" ", 1)[1] if " " in kv else kv)
                glob = [x or "-" for x in (prl, emp, pw, kbd, am)]
                for line in read_lines(match_values(firsts, glob)):
                    cond, v1, v2, v3, v4, v5 = _tab_read(line, 6)
                    for x in words(ssh_risks(v1, v2, v3, v4, pam, v5)):
                        if f" {x} " in g or (x == "root_key" and " root_yes " in g):
                            continue
                        opened += " " + x
                        if x == "root_yes":
                            r.finding("CRIT", "f_root_login_m", cond)
                            prl = "yes"
                        elif x == "root_key":
                            r.finding("WARN", "f_root_key_m", cond, v1)
                            if prl != "yes":
                                prl = v1
                        elif x == "empty":
                            r.finding("CRIT", "f_empty_pw_m", cond)
                        elif x == "pw":
                            r.finding("WARN", "f_ssh_pw_m", cond)
                        elif x == "kbd":
                            r.finding("WARN", "f_ssh_kbd_m", cond)
            if prl == "no":
                r.finding("OK", "f_root_off")
            if " pw " not in g + opened + " " and " kbd " not in g + opened + " ":
                if am in ("", "any"):
                    r.finding("OK", "f_ssh_keys_only")
                else:
                    r.finding("OK", "f_ssh_key_needed", am)
            if get("allowusers") + get("allowgroups") == "":
                r.finding("INFO", "f_no_allowusers")
            v = get("maxauthtries")
            if _DIGITS.fullmatch(v):
                n = arith(v)
                if n is not None and n > 6:
                    r.finding("INFO", "f_maxauthtries", v)
            if get("x11forwarding") == "yes":
                r.finding("INFO", "f_x11")
            algos = ""   # for k in ciphers macs kexalgorithms; do sv "$k" | tr ',' '\n'; done
            for k in ("ciphers", "macs", "kexalgorithms"):
                a = sv(sshd, k)
                if a is not None:
                    algos += (a + "\n").replace(",", "\n")
            weak = join_list(grep(algos, _WEAK))
            if weak:
                r.finding("WARN", "f_weak_algos", weak)

    r.h3(t("h3_authkeys"))
    if not ctx.has_root:
        r.out(f"_{t('note_keys_nosudo')}_")
    r.header(t("h_account"), t("h_type"), t("h_bits"), t("h_count"))
    dead: List[str] = []
    if ctx.dead_shares:
        homes = "".join(cut_field(line, ":", 6) + "\n" for line in lines_of(ctx.run(["getent", "passwd"]).out))
        found = {d for d in (ctx.dead_share(h) for h in read_lines(homes)) if d}   # … | sort -u
        dead = sorted(found, key=c_order)
    if ctx.cf("keys.txt"):
        keys = ctx.read("keys.txt") or ""
    else:
        keys = key_lines(ctx)
    keys_txt = ""
    lines = sorted(lines_of(keys), key=c_order)   # sort | uniq -c
    i = 0
    while i < len(lines):
        j = i
        while j < len(lines) and lines[j] == lines[i]:
            j += 1
        n, entry = read_ws(f"{j - i:7d} {lines[i]}", 2)
        name, typ, bits = read_sep(entry, "|", 3)
        r.row(name, typ, bits, n)
        keys_txt += echo(entry)
        i = j
    if dead:
        r.out("")
        for d in dead:
            r.skipped("sk_share_keys", md(d))
    for line in sort_u_by_name_type(keys_txt):
        name, typ, bits = read_sep(line, "|", 3)
        if typ == "DSA":
            r.finding("WARN", "f_key_dsa", name)
        if typ == "RSA":
            b = bash_number(bits)
            if b is not None and b < 2048:
                r.finding("WARN", "f_key_rsa", name, bits)
        if name == "root" and prl == "no":
            r.finding("INFO", "f_root_keys")

    if ctx.cf("ssh_fails.txt"):
        fails = cmdsub(ctx.read("ssh_fails.txt") or "")
        r.out("")
        r.out(t("ssh_fails", fails or "?"))
        n = bash_number(fails or "0")
        if n is not None and n > 0:
            r.finding("INFO", "f_ssh_fails", fails)
