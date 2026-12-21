"""Section 2: pending updates, unattended-upgrades, repositories — ported from offline/lib/02-updates.sh (v0.2.2)."""
from __future__ import annotations

import os
import re
from typing import List

from .context import Context
from .helpers import join_list, lines_of
from .report import Report
from .sed import ere
from .shell import any_char, c_order, cmdsub, glob, grep, grep_c, read_lines, read_sep, read_ws, sed_p

# apt-get -s dist-upgrade: "Inst package [installed] (available origins [arch])…" → package|installed|available|origins
_INST = re.compile(ere(r"^Inst ([^ ]+) (\[([^]]*)\] )?\(([^ ]+) (.*) \[[^]]*\]\).*"))
_UU_ON = re.compile(ere(r'^APT::Periodic::Unattended-Upgrade "([^"]*)";'))
_LISTS = re.compile(ere(r'^APT::Periodic::Update-Package-Lists "([^"]*)";'))
_URIS = re.compile(ere(r"^URIs:[[:space:]]*"))
_DEB = re.compile(ere(r"^[[:space:]]*deb(-src)?[[:space:]]+(\[[^]]*\][[:space:]]+)?([^[:space:]]+).*"))
_EMPTY = re.compile("^$")
_OFFICIAL = re.compile(r"(archive|security|ports|esm)\.ubuntu\.com|\.debian\.org|canonical\.com")


def _apt_line(m: "re.Match[str]") -> str:
    return "|".join(m.group(i) or "" for i in (1, 3, 4, 5))


def _field(line: str, n: int) -> str:
    """awk -F'|' '$N'"""
    f = line.split("|")
    return f[n - 1] if n <= len(f) else ""


def _security(line: str) -> bool:
    """tolower($4) ~ /security/ (mawk's tolower: ASCII letters only)"""
    return b"security" in _field(line, 4).encode("utf-8", "surrogateescape").lower()


def repo_uris(path: str, text: str) -> List[str]:
    """The URIs of an apt sources file, as the loop reads them: sed | (tr) | grep -v '^$' | sort -u | read -r u."""
    if path.endswith(".sources"):
        found = sed_p(text, _URIS, "").replace(" ", "\n")
    else:
        found = sed_p(text, _DEB, r"\3")
    lines = sorted(set(grep(found, _EMPTY, invert=True)), key=c_order)
    return [read_ws(line, 1)[0] for line in read_lines("".join(x + "\n" for x in lines))]


def section_updates(r: Report, ctx: Context) -> None:
    t = r.t
    r.h2(t("s_updates"))
    if not ctx.has("apt-get"):
        r.skipped("sk_no_apt")
        return
    stamp = ctx.sys("/var/lib/apt/periodic/update-success-stamp")
    if not os.path.exists(stamp):
        stamp = ctx.sys("/var/lib/apt/lists")
    age = ctx.file_age_days(stamp)
    r.header(t("h_item"), t("h_value"))
    status = ctx.run(["dpkg-query", "-W", "-f=${db:Status-Abbrev}\\n"]).out
    r.row(t("r_packages"), str(grep_c(status, lambda line: line.startswith("ii"))))
    r.row(t("r_apt_update"), t("days_ago", "?" if age is None else str(age)))
    if age is not None and age > 7:
        r.finding("WARN", "f_apt_stale", str(age))

    # simulation (-s): no root, no changes
    sim = ctx.run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade"], timeout=120).out
    apt = lines_of(sed_p(sim, _INST, _apt_line))   # package|installed|available|origins
    new = t("new_pkg")
    all_ = sum(any_char(line) for line in apt)
    sec = sum(any_char(line) for line in apt if _security(line))
    r.row(t("r_pending"), t("pending_fmt", str(all_), str(sec)))
    if sec > 0:
        r.finding("WARN", "f_sec_updates", str(sec))
    elif all_ == 0:
        r.finding("OK", "f_no_updates")

    uu = cmdsub(ctx.run(["dpkg-query", "-W", "-f=${db:Status-Abbrev}", "unattended-upgrades"]).out)
    dump = ctx.run(["apt-config", "dump"]).out
    on = cmdsub((lines_of(sed_p(dump, _UU_ON, r"\1")) or [""])[-1])        # | tail -n1
    lists = cmdsub((lines_of(sed_p(dump, _LISTS, r"\1")) or [""])[-1])
    if uu.startswith("ii"):
        r.row("unattended-upgrades", t("uu_fmt", lists or "—", on or "—"))
        uu_age = ctx.file_age_days(ctx.sys("/var/lib/apt/periodic/unattended-upgrades-stamp"))
        r.row(t("r_uu_last"), "" if uu_age is None else t("days_ago", str(uu_age)))
        if (on or "0") == "0":
            r.finding("WARN", "f_uu_off")
        else:
            r.finding("OK", "f_uu_on")
            if uu_age is not None and uu_age > 3:
                r.finding("WARN", "f_uu_idle", str(uu_age))
    else:
        r.row("unattended-upgrades", t("missing"))
        r.finding("WARN", "f_uu_missing")
    held = cmdsub(join_list(ctx.run(["apt-mark", "showhold"]).out))
    r.row(t("r_held"), held or "—")
    if held:
        r.finding("INFO", "f_held", held)

    def listed(security: bool) -> List[str]:   # awk … '{ print $1 " " ($2 == "" ? nw : $2) " -> " $3 }' | sort
        return sorted((f"{_field(x, 1)} {_field(x, 2) or new} -> {_field(x, 3)}" for x in apt
                       if _security(x) == security), key=c_order)

    if 0 < sec <= 40:
        r.h3(t("h3_sec_updates"))
        r.header(t("h_package"), t("h_installed"), t("h_available"))
        rows = sorted((f"{_field(x, 1)}|{_field(x, 2)}|{_field(x, 3)}" for x in apt if _security(x)), key=c_order)
        for line in read_lines("".join(x + "\n" for x in rows)):
            p, s, n = read_sep(line, "|", 3)
            r.row(p, s or new, n)
    elif sec > 40:
        r.out("", t("sec_list_appx", str(sec)))
        r.appx("", f"### {t('h3_sec_updates')}", "")
        r.appx_block(listed(True))
    if all_ > sec:
        r.appx("", f"### {t('h3_other_updates')}", "")
        r.appx_block(listed(False))

    r.h3(t("h3_repos"))
    r.header(t("h_file"), "URI", t("h_third_party"))
    files = ["/etc/apt/sources.list", *glob(ctx.sysroot, "/etc/apt/sources.list.d/*.list"),
             *glob(ctx.sysroot, "/etc/apt/sources.list.d/*.sources")]
    for f in files:
        if not os.access(ctx.sys(f), os.R_OK):
            continue
        for u in repo_uris(f, ctx.read_sys(f) or ""):
            foreign = t("yes")
            if _OFFICIAL.search(u):
                foreign = t("no")
            if "launchpadcontent.net" in u or "ppa.launchpad" in u:
                foreign = f"{t('yes')} (PPA)"
            r.row(f, u, foreign)
