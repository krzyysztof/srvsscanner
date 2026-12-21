"""Section 13: cron — ported from offline/lib/13-cron.sh (v0.2.2)."""
from __future__ import annotations

import os
import re
from typing import Optional

from .context import Context
from .helpers import join_list
from .report import Report, md
from .sed import ere
from .shell import cmdsub, count_lines, grep, names

# Variables set in a crontab (NAME=value) often hold passwords and tokens: only these well-known ones keep their value.
CRON_VARS = ("SHELL|PATH|HOME|LANG|LANGUAGE|LC_[A-Z_]+|TZ|CRON_TZ|MAILTO|MAILFROM|LOGNAME|USER|RANDOM_DELAY|"
             "START_HOURS_RANGE")   # as in 13-cron.sh (the tests compare)
_KEEP = re.compile(ere(rf"^[[:space:]]*({CRON_VARS})[[:space:]]*="))
_HIDE = re.compile(ere(r"^([[:space:]]*[A-Za-z_][A-Za-z0-9_]*[[:space:]]*=[[:space:]]*).+"))
_NO_JOB = re.compile(ere(r"^[[:space:]]*(#|$)"))
_DEVNULL = re.compile(ere(r">[[:space:]]*/dev/null"))
_PLACEHOLDER = re.compile(r"^\.placeholder$")
SCRIPT_DIRS = ("/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly")


def cron_vars(line: str) -> str:
    """A variable's value → ***, except for the well-known ones (sed: /KEEP/b; s/HIDE/\\1***/)."""
    return line if _KEEP.search(line) else _HIDE.sub(r"\g<1>***", line, count=1)


def show_cron(r: Report, label: str, text: Optional[str]) -> int:
    """A crontab without comments and empty lines, in a code block → the number of its lines."""
    lines = grep(text or "", _NO_JOB, invert=True)
    if not lines:
        return 0
    r.out(f"**{md(label)}**", "")
    r.block([cron_vars(line) for line in lines])
    if any(_DEVNULL.search(line) for line in lines):
        r.finding("INFO", "f_cron_devnull", label)
    return count_lines("\n".join(lines))


def section_cron(r: Report, ctx: Context) -> None:
    t = r.t
    r.h2(t("s_cron"))
    st = cmdsub(ctx.run(["systemctl", "is-active", "cron"]).out)
    if st != "active":
        s2 = cmdsub(ctx.run(["systemctl", "is-active", "crond"]).out)
        if s2 == "active":
            st = s2
    r.out(t("service_state", st or "?"))
    r.h3(t("h3_crontabs"))
    jobs = 0
    if ctx.collected is not None:
        for name in names(ctx.collected / "cron"):
            if os.path.isfile(ctx.collected / "cron" / name):
                jobs += show_cron(r, name.rstrip("\n"), ctx.read(f"cron/{name}"))   # $(basename …)
    else:
        res = ctx.run(["crontab", "-l"])
        if res.ok:
            jobs += show_cron(r, cmdsub(ctx.run(["id", "-un"]).out), res.out)
        r.out(f"_{t('note_cron_nosudo')}_")
    r.h3(t("h3_cron_system"))
    for f in ["/etc/crontab"] + [f"/etc/cron.d/{n}" for n in names(ctx.sys("/etc/cron.d"))]:
        if os.path.isfile(ctx.sys(f)):
            jobs += show_cron(r, f, ctx.read_sys(f))
    r.header(t("h_directory"), t("h_scripts"))
    for d in SCRIPT_DIRS:
        if os.path.isdir(ctx.sys(d)):
            listed = "".join(n + "\n" for n in names(ctx.sys(d)))   # ls -1: a newline in a name splits it
            r.row(d, join_list(grep(listed, _PLACEHOLDER, invert=True)))
    if jobs > 0 and st != "active":
        r.finding("WARN", "f_cron_down", st or "?")
