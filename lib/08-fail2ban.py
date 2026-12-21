"""Section 8: brute-force protection (fail2ban, sshguard, CrowdSec) — ported from offline/lib/08-fail2ban.sh (v0.2.2).

SSH brute force is blocked by: fail2ban with a jail named sshd; sshguard (Debian's configuration reads sshd's log);
CrowdSec — its engine only decides, its firewall bouncer blocks. The sshd scenarios come with CrowdSec's default
install (crowdsecurity/linux); a missing one is reported only where /etc/crowdsec/scenarios can be looked at.
"""
from __future__ import annotations

import os
import re

from .context import Context
from .report import Report
from .shell import cmdsub, executable, read_lines, read_sep, read_ws


def section_fail2ban(r: Report, ctx: Context) -> None:
    t = r.t
    r.h2(t("s_fail2ban"))
    states = ctx.run(["systemctl", "is-active", "sshguard", "crowdsec", "crowdsec-firewall-bouncer"]).out
    sg, cs, cb = read_ws(cmdsub(states.replace("\n", " ")), 3)
    f2b = ""
    if ctx.has("fail2ban-client"):
        f2b = cmdsub(ctx.run(["systemctl", "is-active", "fail2ban"]).out) or "?"
        r.out("- " + t("tool_state", "fail2ban", f2b))
    else:
        r.out("- " + t("no_fail2ban"))
    if sg and sg != "inactive":
        r.out("- " + t("tool_state", "sshguard", sg))
    if not re.fullmatch("(?:inactive)*", cs + cb):
        r.out(f"- {t('tool_state', 'CrowdSec', cs)}, {t('tool_state', 'crowdsec-firewall-bouncer', cb)}")
    jail = ""
    if f2b == "active":
        jail = "?"   # without root data the jails are unknown: nothing is claimed
        if r.needs_root(ctx.has_root, "nr_jails"):
            r.out("")
            r.header("Jail", t("h_banned_now"), t("h_banned_total"), t("h_failed_total"))
            jails = ""
            for line in read_lines(ctx.read("fail2ban.txt")):
                j, now, tot, fail = read_sep(line, "|", 4)
                if j:
                    jails += " " + j
                    r.row(j, now, tot, fail)
            jail = "yes" if " sshd " in f" {jails} " else "no"
    sc = ctx.sys("/etc/crowdsec/scenarios")
    cs_ssh = not (executable(sc) and not os.path.lexists(sc / "ssh-bf.yaml"))
    guard = [name for name, on in (("fail2ban", jail == "yes"), ("sshguard", sg == "active"),
                                   ("CrowdSec", cs == "active" and cb == "active" and cs_ssh)) if on]
    for name in guard:
        r.finding("OK", "f_ssh_guard", name)
    said = False
    if f2b and f2b != "active":   # with SSH guarded otherwise only noted: it may guard other services
        r.finding("INFO" if guard else "WARN", "f_f2b_down", f2b)
        said = True
    # Below: nothing is known to guard SSH. Nothing to say when it is unknown or there is no SSH server.
    if guard or jail == "?" or not executable(ctx.sys("/usr/sbin/sshd")):
        return
    if jail == "no":
        r.finding("WARN", "f_f2b_no_sshd")
        said = True
    if cs == "active":
        r.finding("WARN", "f_cs_no_bouncer" if cb != "active" else "f_cs_no_ssh")
        said = True
    elif cb == "active":
        r.finding("INFO", "f_cs_remote", cs or "?")
        said = True
    if not said:
        r.finding("WARN", "f_f2b_missing")
