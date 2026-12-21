"""Section 4: systemd services and timers — ported from offline/lib/04-services.sh (v0.2.2)."""
from __future__ import annotations

from typing import List

from .context import Context
from .helpers import lines_of
from .report import Report
from .shell import awk_fields, c_order, cmdsub, count_lines, words


def first_fields(text: str) -> List[str]:
    """awk '{ print $1 }': an empty line gives an empty one."""
    return [(awk_fields(line) or [""])[0] for line in lines_of(text)]


def timer_lines(text: str) -> List[str]:
    """awk '{ print $(NF-1) " -> " $NF }' — the unit and what it starts. On a line without fields $(NF-1) is $-1: mawk
    stops there with an error, the lines before it stay. One field: $0 is the whole line."""
    out = []
    for line in lines_of(text):
        f = awk_fields(line)
        if not f:
            break
        out.append(f"{line if len(f) == 1 else f[-2]} -> {f[-1]}")
    return out


def section_services(r: Report, ctx: Context) -> None:
    t = r.t
    r.h2(t("s_services"))
    if not ctx.has("systemctl"):
        r.skipped("sk_no_systemd")
        return
    out = ctx.run(["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain"]).out
    names = sorted(first_fields(out), key=c_order)
    running = cmdsub("".join(n + "\n" for n in names))
    r.out(t("running_services", str(count_lines(running))), "")
    r.block(running.split("\n"))
    failed = cmdsub("".join(n + "\n" for n in first_fields(
        ctx.run(["systemctl", "list-units", "--failed", "--no-legend", "--plain"]).out)))
    if failed:
        for u in words(failed):   # unit names cannot hold * ? [ (systemd allows letters, digits and :-_.\@)
            r.finding("WARN", "f_failed_unit", u)
    else:
        r.finding("OK", "f_no_failed")
    r.h3(t("h3_timers"))
    timers = ctx.run(["systemctl", "list-timers", "--all", "--no-legend", "--plain"]).out
    r.block(sorted(timer_lines(timers), key=c_order))
