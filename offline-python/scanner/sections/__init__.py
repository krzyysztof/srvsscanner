"""The report's sections, in the order of the Bash version (offline/srvsscanner.sh, main). Each is a function of
(report, context). Sections not ported yet are left out of the report."""
from __future__ import annotations

from typing import Callable, Dict, List

from ..context import Context
from ..report import Report
from . import network

ORDER = ["system", "updates", "software", "services", "network", "ssh", "accounts", "fail2ban", "docker", "web",
         "databases", "projects", "cron", "hardening"]

PORTED: Dict[str, Callable[[Report, Context], None]] = {
    "network": network.section_network,
}


def prepare(ctx: Context) -> None:
    """What main does before the sections: SSH's ports, then one question to each network share."""
    network.detect_ssh_ports(ctx)
    ctx.ask_shares()


def run_sections(r: Report, ctx: Context) -> List[str]:
    """The ported sections in order → the names of those not ported yet."""
    missing = []
    for name in ORDER:
        section = PORTED.get(name)
        if section is None:
            missing.append(name)
        else:
            section(r, ctx)
    return missing
