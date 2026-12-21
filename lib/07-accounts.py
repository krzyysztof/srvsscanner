"""Section 7: accounts, privileged groups, sudo — ported from offline/lib/07-accounts.sh (v0.2.2)."""
from __future__ import annotations

import re
from typing import List

from .context import Context
from .helpers import lines_of
from .report import Report
from .shell import awk_cmp, c_order, cmdsub, read_lines, read_sep, read_ws, sort_n, words

_NO_LOGIN = re.compile(r"(nologin|false|sync|shutdown|halt)\Z")
GROUPS = {"sudo": "grp_sudo", "admin": "grp_sudo", "wheel": "grp_sudo", "docker": "grp_root", "lxd": "grp_root",
          "adm": "grp_adm"}


def _field(f: List[str], i: int) -> str:
    """awk -F: $I: empty past the last field."""
    return f[i - 1] if i <= len(f) else ""


def shell_accounts(passwd: str) -> List[List[str]]:
    """getent passwd → name, UID, shell, home of the accounts that can log in, by UID (sort -t'|' -k2,2n, then the
    whole line) — read back as "IFS='|' read -r n uid sh home" reads them."""
    rows = []
    for line in lines_of(passwd):
        f = line.split(":")
        if not _NO_LOGIN.search(_field(f, 7)):
            rows.append(f"{_field(f, 1)}|{_field(f, 3)}|{_field(f, 7)}|{_field(f, 6)}")
    rows.sort(key=lambda s: (sort_n(s.split("|")[1] if "|" in s else ""), c_order(s)))
    return [read_sep(s, "|", 4) for s in rows]


def uid0_accounts(passwd: str) -> List[str]:
    """Accounts other than root with UID 0 (awk '$3 == 0 && $1 != "root"', then the words of the list)."""
    found = []
    for line in lines_of(passwd):
        f = line.split(":")
        if awk_cmp(_field(f, 3), 0) == 0 and _field(f, 1) != "root":
            found.append(_field(f, 1))
    return words(cmdsub("".join(n + "\n" for n in found)))


def section_accounts(r: Report, ctx: Context) -> None:
    t = r.t
    r.h2(t("s_accounts"))
    r.h3(t("h3_shell_accounts"))
    r.header(t("h_account"), "UID", t("h_shell"), t("h_home"))
    passwd = ctx.run(["getent", "passwd"]).out
    for row in shell_accounts(passwd):
        r.row(*row)
    for n in uid0_accounts(passwd):
        r.finding("CRIT", "f_uid0", n)

    r.h3(t("h3_priv_groups"))
    r.header(t("h_group"), t("h_members"), t("h_meaning"))
    for g, desc in GROUPS.items():
        res = ctx.run(["getent", "group", g])
        if not res.ok:
            continue
        members = cmdsub(res.out).rsplit(":", 1)[-1].replace(",", ", ")
        r.row(g, members, t(desc))
        if g == "docker" and members:
            r.finding("INFO", "f_docker_group", members)

    if r.needs_root(ctx.has_root, "nr_sudoers"):
        for line in read_lines(ctx.read("nopasswd.txt")):
            w = read_ws(line, 1)[0]
            if w:
                r.finding("WARN", "f_nopasswd", w)
        for line in read_lines(ctx.read("no_password.txt")):   # collected with passwd -S: status only, no hashes
            n = read_ws(line, 1)[0]
            if n:
                r.finding("CRIT", "f_no_password", n, n, n)
