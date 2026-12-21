"""The part of GNU sed the report's filters use: s commands (flags g and I) and a loop ":label … t label", on rules
written as for sed -E (POSIX ERE). The secret filter and the anonymization keep the Bash version's rules word for
word, so both versions mask the same way; here they are run with Python's re.

Where Python's re differs from GNU sed (glibc, C.UTF-8), and what is done about it:
- POSIX takes the longest match, Python the first one by the order of alternatives: mysql -p'abc'def would keep
  "def". Rules that cannot look past the match (no $, no \\b at the end) are run with the longest match searched for.
- [[:space:]] is glibc's: ASCII whitespace and the Unicode spaces, not the no-break ones.
- I (any case): ASCII letters, and ı, ſ as i, s — as glibc; Python would also take K (Kelvin) and İ.
- \\b: Python's word characters without "other numbers" (², ½), which glibc does not count either. glibc also counts
  some combining marks and symbols (Ⓐ) as letters, Python does not: there Python finds a boundary and masks more.
- Lines are kept apart, as in sed: negated classes leave the newline out, [[:space:]] has none, ^ and $ are a
  line's ends, and each rule is run line by line.
- "." and negated classes take no byte that is not UTF-8 (glibc's regex does not either).

Speed: Python tries a rule from every character, sed's matcher does not. So each rule runs only on the lines with
one of the texts every match of it must contain (worked out from the rule: "mysql" or "mariadb", "@", "/home/"…).
"""
from __future__ import annotations

import re
import unicodedata
from functools import lru_cache
from bisect import bisect_right
from typing import FrozenSet, Iterator, List, Match, Optional, Pattern, Sequence, Tuple, Union

# glibc's [[:space:]] in C.UTF-8, without the newline (lines are kept apart)
_SPACES = " \t\r\f\v\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2008\u2009\u200a\u2028\u2029\u205f\u3000"
_CLASSES = {"space": _SPACES}
# Bytes that are not UTF-8, as Python reads them (surrogateescape). glibc's "." and negated classes take none of them
# (nor a newline).
NOT_UTF8 = "\udc80-\udcff"
ANY = f"[^\n{NOT_UTF8}]"


@lru_cache(maxsize=None)
def _word() -> str:
    """A word character for \\b: Python's, without the "other numbers" (No) glibc does not count."""
    no = [c for c in range(0x80, 0x30000) if unicodedata.category(chr(c)) == "No"]
    ranges, start = [], None
    for i, c in enumerate(no):
        if start is None:
            start = c
        if i + 1 == len(no) or no[i + 1] != c + 1:
            ranges.append(re.escape(chr(start)) + ("-" + re.escape(chr(c)) if c != start else ""))
            start = None
    return r"[^\W" + "".join(ranges) + "]"


def _boundary() -> str:
    w = _word()
    return rf"(?:(?<={w})(?!{w})|(?<!{w})(?={w}))"


def _case(chars: str) -> str:
    """The characters glibc's I takes for these: both cases, and ı for i, ſ for s."""
    out = set(chars)
    for c in chars:
        if c.isascii() and c.isalpha():
            out.add(c.swapcase())
    if out & {"i", "I"}:
        out.add("ı")
    if out & {"s", "S"}:
        out.add("ſ")
    return "".join(sorted(out))


def _class_chars(chars: str) -> str:
    return "".join("\\" + c if c in "\\]^-[" else c for c in chars)


def _bracket(p: str, i: int, icase: bool) -> Tuple[str, int]:
    """A bracket expression starting at p[i] == "[" → (Python class, index after it). Inside, \\ is a plain
    character (POSIX); ranges are ASCII."""
    j = i + 1
    neg = p[j:j + 1] == "^"
    if neg:
        j += 1
    chars, extra = [], ""
    first = True
    while first or p[j] != "]":
        first = False
        if p.startswith("[:", j):
            k = p.index(":]", j)
            extra += _CLASSES[p[j + 2:k]]
            j = k + 2
        elif p[j] == "[" and p[j + 1:j + 2] in (".", "="):
            raise ValueError(f"unsupported bracket expression in {p!r}")
        elif p[j + 1:j + 2] == "-" and p[j + 2:j + 3] not in ("]", ""):
            lo, hi = p[j], p[j + 2]
            if not (lo.isascii() and hi.isascii()) or lo > hi:
                raise ValueError(f"unsupported range {lo}-{hi} in {p!r}")
            chars.extend(chr(c) for c in range(ord(lo), ord(hi) + 1))
            j += 3
        else:
            chars.append(p[j])
            j += 1
    s = "".join(chars)
    if icase:
        s = _case(s)
    body = _class_chars(s) + extra.replace("-", "\\-")
    if neg:
        body += "\n" + NOT_UTF8   # never the newline (matches stay on their line), nor a byte that is not UTF-8
    return "[" + ("^" if neg else "") + body + "]", j + 1


def _convert(p: str, icase: bool) -> Tuple[str, bool]:
    """→ (Python pattern, whether the rule may look past its match: a $, or a \\b at its end). A \\b inside a rule
    is always followed by something it must take (checked by the tests), so it looks inside the match only."""
    out: List[str] = []
    past = False
    i = 0
    while i < len(p):
        c = p[i]
        if c == "\\":
            n = p[i + 1]
            if n == "b":
                out.append(_boundary())
                past = past or i + 2 == len(p)
            elif n.isalnum():
                raise ValueError(f"unsupported escape \\{n} in {p!r}")
            else:
                out.append(re.escape(n))
            i += 2
        elif c == "[":
            cls, i = _bracket(p, i, icase)
            out.append(cls)
        elif c == "{":
            k = p.index("}", i)
            out.append(p[i:k + 1])
            i = k + 1
        elif c == ".":
            out.append(ANY)
            i += 1
        elif c in "()|*+?^$":
            out.append(c)
            past = past or c == "$"
            i += 1
        elif icase and c.isascii() and c.isalpha():
            out.append("[" + _case(c) + "]")
            i += 1
        else:
            out.append(re.escape(c))
            i += 1
    return "".join(out), past


def ere(p: str, icase: bool = False) -> str:
    """A POSIX ERE (as GNU sed -E reads it) → a Python pattern with the same meaning, line by line."""
    return _convert(p, icase)[0]


# --- what every match must contain: a quick test before the rule itself --------------------------------------------

Node = tuple
_MAX = 64   # at most this many strings in a set


def _parse_alt(p: str, i: int) -> Tuple[Node, int]:
    branches = []
    node, i = _parse_cat(p, i)
    branches.append(node)
    while i < len(p) and p[i] == "|":
        node, i = _parse_cat(p, i + 1)
        branches.append(node)
    return (("alt", branches) if len(branches) > 1 else branches[0]), i


def _parse_cat(p: str, i: int) -> Tuple[Node, int]:
    items = []
    while i < len(p) and p[i] not in "|)":
        atom, i = _parse_atom(p, i)
        while i < len(p) and p[i] in "*+?{":
            if p[i] == "{":
                k = p.index("}", i)
                atom = ("rep", atom, int(p[i + 1:k].split(",")[0] or 0))
                i = k + 1
            else:
                atom = ("rep", atom, 1 if p[i] == "+" else 0)
                i += 1
        items.append(atom)
    return ("cat", items), i


def _parse_atom(p: str, i: int) -> Tuple[Node, int]:
    c = p[i]
    if c == "(":
        node, i = _parse_alt(p, i + 1)
        if p[i:i + 1] != ")":
            raise ValueError(f"unbalanced ( in {p!r}")
        return node, i + 1
    if c == "[":
        return ("any",), _bracket(p, i, False)[1]
    if c == "\\":
        return (("zero",) if p[i + 1] == "b" else ("lit", p[i + 1])), i + 2
    if c in "^$":
        return ("zero",), i + 1
    if c == ".":
        return ("any",), i + 1
    return ("lit", c), i + 1


def _best(sets: List[FrozenSet[str]]) -> Optional[FrozenSet[str]]:
    good = [s for s in sets if s and "" not in s]
    return max(good, key=lambda s: (min(map(len, s)), -len(s))) if good else None


def _info(node: Node, icase: bool) -> Tuple[Optional[FrozenSet[str]], Optional[FrozenSet[str]]]:
    """→ (every string the node can match, if few; strings one of which every match contains)."""
    kind = node[0]
    if kind == "lit":
        s = frozenset([node[1].lower() if icase else node[1]])
        return s, s
    if kind == "zero":
        return frozenset([""]), None
    if kind == "any":
        return None, None
    if kind == "rep":
        if node[2] == 0:
            return None, None
        exact, need = _info(node[1], icase)
        return None, need or _best([exact] if exact else [])
    if kind == "alt":
        infos = [_info(b, icase) for b in node[1]]
        exacts = [e for e, _ in infos]
        exact = frozenset().union(*exacts) if all(e is not None for e in exacts) else None
        needs = [n or _best([e] if e else []) for e, n in infos]
        need = frozenset().union(*needs) if all(needs) else None   # type: ignore[arg-type]
        return (exact if exact is not None and len(exact) <= _MAX else None), need
    cands: List[FrozenSet[str]] = []
    run: Optional[FrozenSet[str]] = frozenset([""])
    whole: Optional[FrozenSet[str]] = frozenset([""])
    for child in node[1]:
        exact, need = _info(child, icase)
        if need:
            cands.append(need)
        if exact is None:
            if run:
                cands.append(run)
            run, whole = frozenset([""]), None
            continue
        if run is not None and len(run) * len(exact) <= _MAX:
            run = frozenset(a + b for a in run for b in exact)
        else:
            if run:
                cands.append(run)
            run = exact
        whole = frozenset(a + b for a in whole for b in exact) if whole is not None and len(whole) * len(
            exact) <= _MAX else None
    if run:
        cands.append(run)
    return whole, _best(cands)


def must_contain(p: str, icase: bool = False) -> Optional[FrozenSet[str]]:
    """Strings one of which every match of the ERE contains (lowercase with icase), or None if no such set."""
    node, i = _parse_alt(p, 0)
    if i != len(p):
        raise ValueError(f"unbalanced ) in {p!r}")
    return _info(node, icase)[1]


_FOLD = str.maketrans({"ı": "i", "ſ": "s"})


class _Lines:
    """A text's lines, and the same in lowercase (ı, ſ as i, s): to find the lines a rule can match."""

    def __init__(self, text: str):
        self.text = text
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self._folded: Optional[Tuple[str, List[int]]] = None

    def span(self, k: int) -> Tuple[int, int]:
        end = self.starts[k + 1] - 1 if k + 1 < len(self.starts) else len(self.text)
        return self.starts[k], end

    def folded(self) -> Tuple[str, List[int]]:
        if self._folded is None:
            f = self.text.translate(_FOLD).lower()   # may change lengths (İ), never the number of lines
            self._folded = (f, [0] + [m.end() for m in re.finditer("\n", f)])
        return self._folded

    def with_any(self, rx: Optional[Pattern[str]], icase: bool) -> Iterator[int]:
        """Numbers of the lines that contain a match of RX (all lines if RX is None)."""
        if rx is None:
            yield from range(len(self.starts))
            return
        hay, starts = self.folded() if icase else (self.text, self.starts)
        last = -1
        for m in rx.finditer(hay):
            k = bisect_right(starts, m.start()) - 1
            if k != last:
                yield k
                last = k


Part = Union[str, int]


def replacement(r: str) -> List[Part]:
    """A sed replacement → text and group numbers: \\N a group, & the whole match, \\n a newline, \\x x itself."""
    parts: List[Part] = []
    lit = ""
    i = 0
    while i < len(r):
        c = r[i]
        if c == "\\" and i + 1 < len(r):
            n = r[i + 1]
            if n.isdigit():
                parts += [lit, int(n)] if lit else [int(n)]
                lit = ""
            else:
                lit += "\n" if n == "n" else n
            i += 2
        elif c == "&":
            parts += [lit, 0] if lit else [0]
            lit = ""
            i += 1
        else:
            lit += c
            i += 1
    if lit:
        parts.append(lit)
    return parts


def _expand(parts: Sequence[Part], m: Match[str]) -> str:
    return "".join(p if isinstance(p, str) else (m.group(p) or "") for p in parts)


def _split(cmd: str) -> Tuple[str, str, str]:
    """s<d>regex<d>replacement<d>flags → its three parts; \\<d> stands for <d> itself."""
    d = cmd[1]
    fields, cur, i = [], "", 2
    while i < len(cmd) and len(fields) < 2:
        c = cmd[i]
        if c == "\\" and i + 1 < len(cmd):
            cur += d if cmd[i + 1] == d else cmd[i:i + 2]
            i += 2
        elif c == d:
            fields.append(cur)
            cur = ""
            i += 1
        else:
            cur += c
            i += 1
    if len(fields) != 2:
        raise ValueError(f"not an s command: {cmd!r}")
    return fields[0], fields[1], cmd[i:]


class Subst:
    """One s command. longest: search for POSIX's longest match (only where the rule cannot look past its end)."""

    def __init__(self, cmd: str):
        regex, repl, flags = _split(cmd)
        if set(flags) - set("gI"):
            raise ValueError(f"unsupported flags in {cmd!r}")
        self.cmd = cmd
        self.all = "g" in flags
        self.icase = "I" in flags
        pattern, past = _convert(regex, self.icase)
        self.rx: Pattern[str] = re.compile(pattern, re.MULTILINE)
        self.parts = replacement(repl)
        self.longest = not past   # Python's match may end earlier than POSIX's: the longer ones are tried
        need = must_contain(regex, self.icase)
        self.need = need
        self.quick = re.compile("|".join(re.escape(s) for s in sorted(need, key=len, reverse=True))) if need else None

    def _longest(self, text: str, m: Match[str], line_end: int) -> Match[str]:
        if not self.longest:
            return m
        for e in range(line_end, m.end(), -1):
            mm = self.rx.fullmatch(text, m.start(), e)
            if mm:
                return mm
        return m

    def run(self, text: str, lines: Optional[_Lines] = None) -> Tuple[str, bool]:
        """Line by line, as sed: g every match, otherwise the first one. → (the text, whether anything matched)."""
        lines = lines if lines is not None and lines.text is text else _Lines(text)
        out: List[str] = []
        pos = 0
        for k in lines.with_any(self.quick, self.icase):
            start, end = lines.span(k)
            while True:
                m = self.rx.search(text, start, end)   # endpos: the line's end is the text's end, as in sed
                if m is None:
                    break
                m = self._longest(text, m, end)
                out += [text[pos:m.start()], _expand(self.parts, m)]
                pos = m.end()
                if not self.all:
                    break
                start = m.end() if m.end() > m.start() else m.end() + 1
                if start > end:
                    break
        if not out:
            return text, False
        out.append(text[pos:])
        return "".join(out), True


Step = Union[Subst, Tuple[str, List[Subst]]]


class Sed:
    """A sed -E script: s commands, and loops ":label / s… / t label" (repeated while they change something)."""

    def __init__(self, script: str):
        self.steps: List[Step] = []
        loop: Optional[Tuple[str, List[Subst]]] = None
        for line in script.split("\n"):
            if not line:
                continue
            if line.startswith(":"):
                if loop:
                    raise ValueError("nested loops are not supported")
                loop = (line[1:], [])
            elif line.startswith("t "):
                if not loop or line[2:] != loop[0]:
                    raise ValueError(f"t without its label: {line!r}")
                self.steps.append(loop)
                loop = None
            elif line.startswith("s"):
                (loop[1] if loop else self.steps).append(Subst(line))   # type: ignore[union-attr]
            else:
                raise ValueError(f"unsupported command: {line!r}")
        if loop:
            raise ValueError(f"label without t: {loop[0]}")

    def run(self, text: str) -> str:
        lines = _Lines(text)
        for step in self.steps:
            subs = [step] if isinstance(step, Subst) else step[1]
            changed = True
            while changed:
                changed = False
                for sub in subs:
                    text, did = sub.run(text, lines)
                    if did:
                        lines = _Lines(text)
                    changed = changed or did
                changed = changed and not isinstance(step, Subst)
        return text
