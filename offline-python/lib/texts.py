"""Report texts, read from the Bash version's offline/lang/<code>.sh: both versions share one set of texts.

A language file holds lines like  M[key]='value'  (several per line, separated by ";"). A value is a shell word made
of '…' parts and, for an apostrophe, "'" parts ('it'"'"'s'); it may run over several lines. Nothing in it is
expanded: a "$" or "`" would mean the file is not what we expect, and it is refused.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Dict

_ASSIGN = re.compile(r"(?:^|;[ \t]*)M\[([A-Za-z0-9_.]+)\]=", re.MULTILINE)   # sysctl_kernel.kptr_restrict
_LANG_CODE = re.compile(r"[a-z]{2,3}")


def parse_lang(text: str) -> Dict[str, str]:
    """The M[key]='…' assignments of a language file → {key: value}."""
    texts: Dict[str, str] = {}
    pos = 0
    while True:
        m = _ASSIGN.search(text, pos)
        if not m:
            return texts
        i, parts = m.end(), []
        while i < len(text) and text[i] in "'\"":
            quote = text[i]
            end = text.find(quote, i + 1)
            if end < 0:
                raise ValueError(f"unclosed quote in M[{m.group(1)}]")
            part = text[i + 1:end]
            if quote == '"' and any(c in part for c in "$`\\"):
                raise ValueError(f'M[{m.group(1)}]: "…" with $, ` or \\ is not supported')
            parts.append(part)
            i = end + 1
        texts[m.group(1)] = "".join(parts)
        pos = i


_ESCAPES = {"n": "\n", "t": "\t", "\\": "\\"}


def printf(fmt: str, args: tuple) -> str:
    """Bash printf for the formats the language files use: %s, %% and the escapes \\n, \\t, \\\\.
    A %s with no argument left is empty, as in printf."""
    out, it, i = [], iter(args), 0
    while i < len(fmt):
        c = fmt[i]
        nxt = fmt[i + 1] if i + 1 < len(fmt) else ""
        if c == "%" and nxt == "s":
            out.append(str(next(it, "")))
            i += 2
        elif c == "%" and nxt == "%":
            out.append("%")
            i += 2
        elif c == "\\" and nxt in _ESCAPES:
            out.append(_ESCAPES[nxt])
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


class Texts:
    """t("key", args…) → the text in the chosen language; a key missing there falls back to English, as in Bash."""

    def __init__(self, lang_dir: Path, code: str = "en"):
        if not _LANG_CODE.fullmatch(code) or not (lang_dir / f"{code}.sh").is_file():
            code = "en"
        self.code = code
        self.m = parse_lang((lang_dir / "en.sh").read_text(encoding="utf-8"))
        if code != "en":
            self.m.update(parse_lang((lang_dir / f"{code}.sh").read_text(encoding="utf-8")))

    def __call__(self, key: str, *args: object) -> str:
        return printf(self.m.get(key, key), args)
