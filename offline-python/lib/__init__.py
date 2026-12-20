"""srvsscanner — the offline scanner in Python, in progress: sections are ported from the Bash version one by one.

Laid out as the Bash version (offline/lib/): one file per section, numbered in the report's order (05-network.py as
05-network.sh), and the shared parts beside them. Reads the same data: what offline/collect-root.sh collected as root,
and the report texts in offline/lang/*.sh. Standard library only; Python 3.8 or newer (Ubuntu 20.04, Debian 11).
"""
from __future__ import annotations

import importlib
from pathlib import Path
from types import ModuleType
from typing import Callable, List

VERSION = "dev"
HERE = Path(__file__).resolve().parent

# The report's sections, in the order of main in offline/srvsscanner.sh.
SECTIONS = ["01-system", "02-updates", "03-software", "04-services", "05-network", "06-ssh", "07-accounts",
            "08-fail2ban", "09-docker", "10-web", "11-databases", "12-projects", "13-cron", "14-hardening"]


def section(name: str) -> ModuleType:
    """A section's module by its file name: section("05-network") is lib/05-network.py. (A name that starts with a
    digit cannot follow "import", so it is loaded this way.)"""
    return importlib.import_module(f"{__name__}.{name}")


def ported() -> List[str]:
    """The sections that have a Python file so far, in the report's order."""
    return [name for name in SECTIONS if (HERE / f"{name}.py").is_file()]


def section_function(name: str) -> Callable:
    """The function that writes the section: section_network in 05-network.py, as in the Bash version."""
    return getattr(section(name), "section_" + name.split("-", 1)[1])
