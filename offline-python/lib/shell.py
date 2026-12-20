"""How Bash and the tools of the Bash version read text, for the sections to give what they give: read, $(…), word
splitting, the order of sort/ls/globs, sort -n, awk's fields and numbers, GNU grep. Each function names the form it
stands for. Measured on Bash 5, GNU grep 3.12, GNU coreutils, mawk 1.3.4 and glibc in C.UTF-8 (the scanner's locale).
"""
from __future__ import annotations

import math
import os
import re
from decimal import Decimal
from pathlib import Path
from typing import List, Optional, Pattern, Union

from .helpers import lines_of

_BLANKS = re.compile(r"[ \t\n]+")   # default IFS, and awk's default field separator (not \v \f \r)


def cmdsub(out: str) -> str:
    """$(…): newlines at the end removed, NUL bytes dropped."""
    return out.replace("\0", "").rstrip("\n")


def read_lines(text: Optional[str]) -> List[str]:
    """The lines a "while read" loop sees: a last line without a newline is not seen, NUL bytes are dropped."""
    if not text:
        return []
    return text.replace("\0", "").split("\n")[:-1]


def read_ws(line: str, n: int) -> List[str]:
    """read -r V1 … VN with the default IFS: words between blanks; the last name gets the rest of the line, blanks
    around it trimmed."""
    rest = line.strip(" \t\n")
    out = []
    for _ in range(n - 1):
        parts = _BLANKS.split(rest, maxsplit=1)
        out.append(parts[0])
        rest = parts[1] if len(parts) > 1 else ""
    out.append(rest)
    return out


def read_sep(line: str, sep: str, n: int) -> List[str]:
    """IFS=SEP read -r V1 … VN, SEP one character that is not a blank: the fields between SEPs, blanks kept. The last
    name gets the rest of the line — less one SEP at its end when the rest is a single field ("d|" → "d", "d||" stays).
    """
    out: List[str] = []
    rest: Optional[str] = line
    for _ in range(n - 1):
        if rest is None:
            out.append("")
        elif sep in rest:
            field, rest = rest.split(sep, 1)
            out.append(field)
        else:
            out.append(rest)
            rest = None
    if rest is None:
        out.append("")
    else:
        fields = rest.split(sep)
        if rest.endswith(sep):
            fields.pop()
        out.append(fields[0] if len(fields) == 1 else rest)
    return out


def words(s: str) -> List[str]:
    """$VAR without quotes: the words between blanks. Bash would also expand * ? [ in them as file names (of the
    current directory); this does not."""
    return [w for w in _BLANKS.split(s) if w]


def c_order(s: str) -> bytes:
    """Sort key for the order of sort, ls and globs in C.UTF-8: by bytes."""
    return s.encode("utf-8", "surrogateescape")


def names(directory: Union[str, Path]) -> List[str]:
    """The entries of DIRECTORY that ls and a * glob list: without the hidden ones, in their order. None readable: none.
    """
    try:
        found = os.listdir(directory)
    except OSError:
        return []
    return sorted((n for n in found if not n.startswith(".")), key=c_order)


_SORT_N = re.compile(r"[ \t]*(-?)([0-9]*)(?:\.([0-9]*))?")


def sort_n(s: str) -> Decimal:
    """The number sort -n reads at the start of S: blanks skipped, a minus, digits, a decimal point; nothing → 0."""
    m = _SORT_N.match(s)
    sign, whole, frac = m.group(1), m.group(2), m.group(3) or ""
    if not whole and not frac:
        return Decimal(0)
    return Decimal(f"{sign}{whole or '0'}.{frac or '0'}")


# --- awk (mawk) ----------------------------------------------------------------------------------------------------

def awk_fields(line: str) -> List[str]:
    """awk's fields with the default separator: between runs of spaces, tabs and newlines."""
    return words(line)


_AWK_NUM = re.compile(r"[ \t\n]*[-+]?([0-9]+\.?[0-9]*|\.[0-9]+)([eE][-+]?[0-9]+)?[ \t\n]*")
_DBL_MIN = 2.2250738585072014e-308


def awk_number(field: str) -> Optional[float]:
    """A field as mawk reads it in a comparison: a number if it looks like one and fits a double (strtod without
    ERANGE: not too big, not too small), otherwise None — it is then compared as text."""
    if not _AWK_NUM.fullmatch(field):
        return None
    v = float(field)
    if math.isinf(v) or (v != 0 and abs(v) < _DBL_MIN):
        return None
    if v == 0 and re.search(r"[1-9]", re.split(r"[eE]", field)[0]):
        return None   # underflow to 0
    return v


def awk_cmp(field: str, n: int) -> int:
    """awk's comparison of a field with the number N: -1, 0, 1. As numbers if the field reads as one, otherwise as
    text (by bytes)."""
    v = awk_number(field)
    if v is not None:
        return (v > n) - (v < n)
    a, b = c_order(field), str(n).encode()
    return (a > b) - (a < b)


# --- GNU grep ------------------------------------------------------------------------------------------------------

# A character as glibc reads UTF-8: also the old 5- and 6-byte forms and code points past U+10FFFF; not surrogates,
# overlong forms, FE, FF, a lone continuation byte or a cut sequence.
_GLIBC_CHAR = (rb"[\x00-\x7f]|[\xc2-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}"
               rb"|\xed[\x80-\x9f][\x80-\xbf]|\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf7][\x80-\xbf]{3}"
               rb"|\xf8[\x88-\xbf][\x80-\xbf]{3}|[\xf9-\xfb][\x80-\xbf]{4}|\xfc[\x84-\xbf][\x80-\xbf]{4}"
               rb"|\xfd[\x80-\xbf]{5}")
_GLIBC_TEXT = re.compile(rb"(?:" + _GLIBC_CHAR + rb")*")
_GLIBC_ONE = re.compile(_GLIBC_CHAR)
_UNDECODED = re.compile("[\udc80-\udcff]")   # bytes Python could not read as UTF-8 (surrogateescape)


def encoding_error(s: str) -> bool:
    """S has bytes glibc does not read as UTF-8 (fewer than Python finds: see _GLIBC_CHAR)."""
    return bool(_UNDECODED.search(s)) and _GLIBC_TEXT.fullmatch(c_order(s)) is None


def any_char(s: str) -> bool:
    """grep's "." matches somewhere in S: S has a character glibc reads (an encoding error matches nothing)."""
    if not _UNDECODED.search(s):
        return s != ""
    b = c_order(s)
    return any(_GLIBC_ONE.match(b, i) for i in range(len(b)))


def grep(text: str, rx: Pattern[str], invert: bool = False) -> List[str]:
    """The lines GNU grep prints: those RX matches, with INVERT those it does not (grep -v). A NUL byte makes the file
    binary: nothing is printed. Nor is a line with an encoding error ("binary file matches" goes to stderr).
    A NUL only after grep's first buffer (96 KiB) would let the lines before it through; such files are not read here.
    """
    if "\0" in text:
        return []
    return [line for line in lines_of(text) if (rx.search(line) is None) == invert and not encoding_error(line)]


def count_lines(s: str) -> int:
    """grep -c . <<<"$S": the lines with a character in them (an empty S is one empty line: 0)."""
    return sum(any_char(line) for line in s.split("\n"))


# --- test ----------------------------------------------------------------------------------------------------------

def executable(path: Union[str, Path]) -> bool:
    """[[ -x PATH ]]: as the effective user."""
    return os.access(path, os.X_OK, effective_ids=os.access in os.supports_effective_ids)
