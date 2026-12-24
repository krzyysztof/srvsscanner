"""srvsscanner — the scanner's engine. Laid out as the Bash version was (offline/lib/ up to v0.2.2): one file per
section, numbered in the report's order (05-network.py, from 05-network.sh), and the shared parts beside them. Reads
what collect-root.sh collected as root, and the report texts in lang/*.sh. Standard library only; Python 3.8 or newer
(Ubuntu 20.04, Debian 11).
"""
from __future__ import annotations

import importlib
from types import ModuleType
from typing import Callable

VERSION = "0.3.1"

# The report's sections, in its order.
SECTIONS = ["01-system", "02-updates", "03-software", "04-services", "05-network", "06-ssh", "07-accounts",
            "08-fail2ban", "09-docker", "10-web", "11-databases", "12-projects", "13-cron", "14-hardening"]


def section(name: str) -> ModuleType:
    """A section's module by its file name: section("05-network") is lib/05-network.py. (A name that starts with a
    digit cannot follow "import", so it is loaded this way.)"""
    return importlib.import_module(f"{__name__}.{name}")


def section_function(name: str) -> Callable:
    """The function that writes the section: section_network in 05-network.py, as in the Bash version."""
    return getattr(section(name), "section_" + name.split("-", 1)[1])
