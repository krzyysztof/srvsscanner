"""How Bash and the tools of the Bash version read text, for the sections to give what they give: read, $(…), word
splitting, the order of sort/ls/globs, sort -n, awk's fields and numbers, GNU grep. Each function names the form it
stands for. Measured on Bash 5, GNU grep 3.12, GNU coreutils, mawk 1.3.4 and glibc in C.UTF-8 (the scanner's locale).
"""
from __future__ import annotations

import math
import os
import re
from decimal import Decimal
from functools import cmp_to_key
from pathlib import Path
from typing import Callable, List, Optional, Pattern, Sequence, Union

from .helpers import lines_of
from .sed import ANY  # noqa: F401  (for the sections: what glibc's "." matches)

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


def echo(s: str) -> str:
    """What echo "$S" prints (Bash's builtin): a word of only -n, -e, -E letters is taken as its options."""
    if re.fullmatch(r"-[neE]+", s):
        return "" if "n" in s else "\n"
    return s + "\n"


def arith(digits: str) -> Optional[int]:
    """The value Bash's (( … )) gives a word of digits: a leading 0 means octal — an 8 or 9 is then an error (None:
    the test fails) — and the value wraps around at 64 bits."""
    octal = len(digits) > 1 and digits[0] == "0"
    if octal and re.search("[89]", digits):
        return None
    v = int(digits, 8 if octal else 10) % 2 ** 64
    return v - 2 ** 64 if v >= 2 ** 63 else v


def cut_field(line: str, sep: str, n: int) -> str:
    """cut -dSEP -fN on one line: the Nth field; a line without SEP comes out whole."""
    if sep not in line:
        return line
    fields = line.split(sep)
    return fields[n - 1] if n <= len(fields) else ""


def sed_p(text: str, rx: Pattern[str], repl: Union[str, Callable[["re.Match[str]"], str]]) -> str:
    """sed -nE 's/RX/REPL/p' (RX as lib.sed.ere gives it): each line RX changes, changed — its first match; a last line
    without a newline stays without one."""
    lines = lines_of(text)
    open_end = not text.endswith("\n")
    out = []
    for i, line in enumerate(lines):
        new, n = rx.subn(repl, line, count=1)
        if n:
            out.append(new + ("" if open_end and i == len(lines) - 1 else "\n"))
    return "".join(out)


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


def glob(root: str, pattern: str) -> List[str]:
    """Bash's expansion of PATTERN, an absolute path whose parts may hold * (not matching a leading "."), on the files
    under ROOT (SYSROOT): the paths found, without ROOT, in Bash's order (by bytes). None found: [PATTERN], as Bash
    leaves a pattern that matches nothing."""
    found = [""]
    globbed = False
    for part in pattern.strip("/").split("/"):
        if "*" not in part:
            found = [f"{p}/{part}" for p in found if not globbed or os.path.lexists(root + f"{p}/{part}")]
            continue
        rx = re.compile(".*".join(re.escape(x) for x in part.split("*")), re.DOTALL)
        found = [f"{p}/{n}" for p in found for n in names(root + p + "/") if rx.fullmatch(n)]
        globbed = True
    return sorted(found, key=c_order) if found else [pattern]


def ls_1(paths: Sequence[str]) -> str:
    """What ls -1 PATHS prints (GNU, not to a terminal; PATHS as a glob gives them): first the files, by name; then
    each directory's entries (also of a link to one), under a "PATH:" line when there are other PATHS. One that is not
    there, or a directory that cannot be read, is left out (an error, on stderr)."""
    files, dirs = [], []
    for p in paths:
        if os.path.lexists(p):
            (dirs if os.path.isdir(p) else files).append(p)
    out = [p + "\n" for p in sorted(files, key=c_order)]
    if files and dirs:
        out.append("\n")
    first = True
    for d in sorted(dirs, key=c_order):
        try:
            entries = sorted((n for n in os.listdir(d) if not n.startswith(".")), key=c_order)
        except OSError:
            continue
        if files or len(paths) > 1:
            out.append(("" if first else "\n") + d + ":\n")
        first = False
        out += [n + "\n" for n in entries]
    return "".join(out)


def _order(s: bytes, i: int) -> int:
    if i == len(s):
        return -1
    c = s[i]
    if 0x30 <= c <= 0x39:
        return 0
    if 0x41 <= c <= 0x5a or 0x61 <= c <= 0x7a:
        return c
    return -2 if c == 0x7e else c + 256


def _verrevcmp(a: bytes, b: bytes) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not 0x30 <= a[i] <= 0x39) or (j < len(b) and not 0x30 <= b[j] <= 0x39):
            d = _order(a, i) - _order(b, j)
            if d:
                return d
            i += 1
            j += 1
        while i < len(a) and a[i] == 0x30:
            i += 1
        while j < len(b) and b[j] == 0x30:
            j += 1
        first = 0
        while i < len(a) and j < len(b) and 0x30 <= a[i] <= 0x39 and 0x30 <= b[j] <= 0x39:
            if not first:
                first = a[i] - b[j]
            i += 1
            j += 1
        if i < len(a) and 0x30 <= a[i] <= 0x39:
            return 1
        if j < len(b) and 0x30 <= b[j] <= 0x39:
            return -1
        if first:
            return first
    return 0


_SUFFIX = re.compile(rb"(?:\.[A-Za-z~][A-Za-z0-9~]*)*\Z")


def _prefix_len(s: bytes) -> int:
    """The length of S without its file suffix: the longest run of ".x…" parts at its end (a letter or ~ after
    the dot, then letters, digits, ~), never the whole of S."""
    for i in range(1, len(s) + 1):
        if _SUFFIX.match(s, i):
            return i
    return len(s)


def filevercmp(x: str, y: str) -> int:
    """GNU's version comparison (gnulib filevercmp, as sort -V and ls -v use it): < 0, 0, > 0."""
    a, b = c_order(x), c_order(y)
    if not a or not b:
        return (not b) - (not a)
    if a[:1] == b"." or b[:1] == b".":
        if a[:1] != b[:1]:
            return -1 if a[:1] == b"." else 1
        for special in (b".", b".."):   # "." first, then "..", then the other names that start with "."
            if a == special or b == special:
                return (a != special) - (b != special)
    pa, pb = _prefix_len(a), _prefix_len(b)
    r = _verrevcmp(a[:pa], b[:pb])
    if r or (pa == len(a) and pb == len(b)):
        return r
    return _verrevcmp(a, b)


def _version_then_bytes(x: str, y: str) -> int:
    a, b = c_order(x), c_order(y)
    return filevercmp(x, y) or (a > b) - (a < b)


def sort_v(lines: Sequence[str]) -> List[str]:
    """sort -V: by filevercmp, equal ones by bytes."""
    return sorted(lines, key=cmp_to_key(_version_then_bytes))


_SORT_N = re.compile(r"[ \t]*(-?)([0-9]*)(?:\.([0-9]*))?")


def sort_n(s: str) -> Decimal:
    """The number sort -n reads at the start of S: blanks skipped, a minus, digits, a decimal point; nothing → 0."""
    m = _SORT_N.match(s)
    sign, whole, frac = m.group(1), m.group(2), m.group(3) or ""
    if not whole and not frac:
        return Decimal(0)
    return Decimal(f"{sign}{whole or '0'}.{frac or '0'}")


# --- awk (mawk) ----------------------------------------------------------------------------------------------------

_AWK_ESC = re.compile(rb"\\(?:([0-7]{1,3})|x([0-9A-Fa-f]{1,2})|(.))", re.S)
_AWK_CHAR = {b"\\": b"\\", b'"': b'"', b"n": b"\n", b"t": b"\t", b"a": b"\a", b"b": b"\b", b"f": b"\f",
             b"r": b"\r", b"v": b"\v"}


def awk_v(s: str) -> str:
    """The value mawk's -v NAME=S gives NAME: escapes processed — \\n \\t \\" \\\\ …, octal (up to 3 digits, the byte
    value modulo 256) and hex (up to 2 digits); any other backslash stays, with what follows it."""
    def one(m: "re.Match[bytes]") -> bytes:
        if m.group(1):
            return bytes([int(m.group(1), 8) & 0xFF])
        if m.group(2):
            return bytes([int(m.group(2), 16)])
        return _AWK_CHAR.get(m.group(3), m.group(0))
    return _AWK_ESC.sub(one, s.encode("utf-8", "surrogateescape")).decode("utf-8", "surrogateescape")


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


_AWK_PREFIX = re.compile(r"[ \t\n\v\f\r]*[-+]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][-+]?[0-9]+)?")


def awk_value(s: str) -> float:
    """A string in mawk's arithmetic: the decimal number at its start ("12kB" → 12, "0x1A" → 0, "inf" → 0); too big
    for a double: ±inf."""
    m = _AWK_PREFIX.match(s)
    return float(m.group(0)) if m else 0.0


def awk_f1(v: float) -> str:
    """mawk's printf "%.1f" (an infinity as +inf / -inf)."""
    if math.isinf(v):
        return "+inf" if v > 0 else "-inf"
    return f"{v:.1f}"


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


def grep_m1(text: str, rx: Pattern[str]) -> Optional[str]:
    """The line grep -m1 prints: the first RX matches. None: no match, a NUL in the text (binary), or the first match
    has an encoding error (it counts as the match, and is not printed)."""
    if "\0" in text:
        return None
    for line in lines_of(text):
        if rx.search(line):
            return None if encoding_error(line) else line
    return None


def grep_c(text: str, match: Callable[[str], bool]) -> int:
    """grep -c: the lines MATCH takes, also those with an encoding error. In a file with a NUL (binary), a NUL ends a
    line too."""
    return sum(1 for line in lines_of(text.replace("\0", "\n")) if match(line))


def count_lines(s: str) -> int:
    """grep -c . <<<"$S": the lines with a character in them (an empty S is one empty line: 0)."""
    return sum(any_char(line) for line in s.split("\n"))


# --- test ----------------------------------------------------------------------------------------------------------

def executable(path: Union[str, Path]) -> bool:
    """[[ -x PATH ]]: as the effective user."""
    return os.access(path, os.X_OK, effective_ids=os.access in os.supports_effective_ids)
