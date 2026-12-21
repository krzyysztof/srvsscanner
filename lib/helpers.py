"""Small helpers of offline/lib/core.sh that need neither the system nor the report: lists, yes/no, versions, sizes,
OSV ecosystem names. Each gives what its Bash form gives."""
from __future__ import annotations

import calendar
import datetime
import math
import re
import time
from fractions import Fraction
from typing import Callable, Iterable, List, Optional, Union


def tdiv(a: int, b: int) -> int:
    """a / b as shell arithmetic: towards zero (Python's // goes down)."""
    q = abs(a) // abs(b)
    return q if (a >= 0) == (b > 0) else -q


def lines_of(text: str) -> List[str]:
    """Text → its lines, as the shell's tools read them: a newline at the end does not start another line."""
    if text == "":
        return []
    return (text[:-1] if text.endswith("\n") else text).split("\n")


def join_list(items: Union[str, Iterable[str]]) -> str:
    """Lines → "a, b, c" (paste -sd, | sed 's/,/, /g' — so a "," inside an item gets a space after it too)."""
    lines = lines_of(items) if isinstance(items, str) else list(items)
    return ",".join(lines).replace(",", ", ")


def yn(t: Callable[..., str], value: str) -> str:
    return t("yes") if value in ("1", "yes", "true") else t("no")


_VERSION = re.compile(r"[0-9]+\.[0-9]+")


def version_of(text: str) -> str:
    """A program's --version output → its first line with a version number (grep -m1: none if that line is not UTF-8
    or the output has a NUL), without leading spaces ([[:space:]], as glibc), at most 100 bytes (cut -c counts bytes).
    """
    from .sed import ere          # here: lib.shell and lib.sed import this module
    from .shell import grep_m1
    line = grep_m1(text, _VERSION)
    if line is None:
        return ""
    s = re.sub(ere("^[[:space:]]+"), "", line)
    return s.encode("utf-8", "surrogateescape")[:100].decode("utf-8", "surrogateescape")


_IEC = ("", "Ki", "Mi", "Gi", "Ti", "Pi", "Ei", "Zi", "Yi", "Ri", "Qi")


def _iec(n: int) -> str:
    """numfmt --to=iec-i --suffix=B: one decimal below 10 (from Ki up), rounded up, as numfmt does. Exact; GNU's
    numfmt counts in long double, so above 2^64 bytes (16 EiB, more than any disk) it may differ by one."""
    v, p = Fraction(n), 0
    while v >= 1024 and p < len(_IEC) - 1:
        v /= 1024
        p += 1
    if p > 0 and v < 10:
        v = Fraction(math.ceil(v * 10), 10)
    else:
        v = Fraction(math.ceil(v))
    if v >= 1024 and p < len(_IEC) - 1:   # rounding up reached the next unit: 1023.9 KiB → 1.0 MiB
        v /= 1024
        p += 1
    if p > 0 and v < 10:
        tenths = math.ceil(v * 10)
        return f"{tenths // 10}.{tenths % 10}{_IEC[p]}B"
    return f"{math.ceil(v)}{_IEC[p]}B"


def human(s: str) -> str:
    """Bytes → "1.5MiB"; anything that is not a number stays as it is ("" → "?")."""
    if s == "":
        return "?"
    if re.fullmatch(r"[0-9]+", s):
        return _iec(int(s))
    return s


# Dates the sections read, in the forms they come in: OS end of support (distro-info: 2029-05-31), certificates
# (openssl -enddate: "Mar  1 12:00:00 2026 GMT"), Docker's times (RFC 3339: 2024-05-01T12:34:56.123456789Z).
_DAY = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})")
_RFC3339 = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})[T ]([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]+)?"
                      r"(Z|[+-][0-9]{2}:?[0-9]{2})?")
_OPENSSL = re.compile(r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +([0-9]{1,2}) +([0-9]{2}):([0-9]{2}):"
                      r"([0-9]{2}) +([0-9]{4}) +GMT")
_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def _epoch(y: int, mo: int, d: int, h: int = 0, mi: int = 0, s: int = 0, utc_offset: Optional[int] = None) -> int:
    datetime.datetime(y, mo, d, h, mi, s)   # ValueError for a date that does not exist
    if utc_offset is None:                  # no zone: local time, as date -d reads it
        return int(time.mktime((y, mo, d, h, mi, s, 0, 0, -1)))
    return calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0)) - utc_offset


def parse_date(s: str) -> Optional[int]:
    """A date in one of the forms above → seconds since 1970 (whole, as date +%s); None for any other form or a date
    that does not exist (the caller asks GNU date then)."""
    try:
        m = _DAY.fullmatch(s)
        if m:
            return _epoch(*map(int, m.groups()))
        m = _RFC3339.fullmatch(s)
        if m:
            zone = m.group(8)
            offset = None
            if zone == "Z":
                offset = 0
            elif zone:
                digits = zone[1:].replace(":", "")
                offset = (int(digits[:2]) * 3600 + int(digits[2:]) * 60) * (-1 if zone[0] == "-" else 1)
            return _epoch(*map(int, m.groups()[:6]), utc_offset=offset)
        m = _OPENSSL.fullmatch(s)
        if m:
            mon, day, h, mi, sec, year = m.groups()
            return _epoch(int(year), _MONTHS.index(mon) + 1, int(day), int(h), int(mi), int(sec), utc_offset=0)
    except (ValueError, OverflowError):
        return None
    return None


_OS_VERSION = re.compile(r"[0-9]+(\.[0-9]+)*")


def os_ecosystem(os_id: str, version: str, pretty: str) -> str:
    """OSV's name for a system's packages, from os-release's ID, VERSION_ID and PRETTY_NAME ("" if none). Inside a
    container the image chooses all three: only the version's digits and dots are taken."""
    m = _OS_VERSION.match(version or "")
    if not m:
        return ""
    v = m.group(0)
    if os_id == "ubuntu":
        return f"Ubuntu:{v}:LTS" if "LTS" in (pretty or "") else f"Ubuntu:{v}"
    if os_id == "debian":
        return f"Debian:{v.split('.')[0]}"
    if os_id == "alpine":
        return "Alpine:v" + ".".join(v.split(".")[:2])
    return ""
