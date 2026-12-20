"""The report: sections, tables, findings and the summary — as offline/lib/core.sh and report.sh write them.

Names from outside (processes, files, rules…) go in as plain text: \\ ` < [ ] are escaped, so a name cannot add a
link, an image or HTML, and "|" cannot shift a table's columns.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Sequence

from .texts import Texts

LEVELS = ("CRIT", "WARN", "INFO", "OK")

_MD = re.compile(r"[][\\<`]")


def md(s: str) -> str:
    """A name from outside, on one line, with Markdown's active characters escaped."""
    return _MD.sub(lambda m: "\\" + m.group(0), s.replace("\n", " "))


_MD_ESCAPED = re.compile(r"\\([][\\<`])")


def md_plain(s: str) -> str:
    """md's escapes off again: names as they are, for the terminal (not for Markdown)."""
    return _MD_ESCAPED.sub(r"\1", s)


def code(s: str) -> str:
    """A name for inside `…`, where nothing can be escaped: on one line, ` → '."""
    return s.replace("\n", " ").replace("`", "'")


def cell(s: str) -> str:
    """md, and "|" escaped: a table cell. Empty → "—"."""
    return md(s).replace("|", "\\|") or "—"


_CTL = re.compile("[\x00-\x08\x0b-\x1f\x7f\x80-\x9f\udc80-\udcff]")


def strip_ctl(s: str) -> str:
    """Terminal control characters out: C0 except tab and newline, DEL, C1, and bytes that are not UTF-8 (read with
    errors="surrogateescape", they are U+DC80–U+DCFF here)."""
    return _CTL.sub("", s)


def mask_name(s: str) -> str:
    return (s[:3] if len(s) > 3 else s[:1]) + "***"


# IPs without the last part (0.0.0.0 and 127.x stay: they tell who can connect). The same rules as mask_ips in
# core.sh, in the same order; the IPv4 rule runs twice, because each match takes the character after it.
# Replacements use \g<N>: Python would read "\1127" as the octal character \112.
_IP3 = r"([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})"
_AFTER = r"([^0-9A-Za-z.~+_-]|\.([^0-9A-Za-z]|$)|$)"
_IP_RULES = [
    (r"(^|[^0-9.])0\.0\.0\.0([^0-9.]|$)", r"\g<1>QQZEROQQ\g<2>"),
    (r"(^|[^0-9.])127\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})([^0-9.]|$)",
     r"\g<1>127QQDOTQQ\g<2>QQDOTQQ\g<3>QQDOTQQ\g<4>\g<5>"),
    (r"(^|[^0-9A-Za-z.:~+_-])" + _IP3 + r"\.[0-9]{1,3}-" + _IP3 + r"\.[0-9]{1,3}([^0-9A-Za-z.~+_-]|$)",
     r"\g<1>\g<2>.x-\g<3>.x\g<4>"),
    (r"([A-Za-z]:)" + _IP3 + r"\.[0-9]{1,3}" + _AFTER, r"\g<1>\g<2>.x\g<3>"),
    (r"(^|[^0-9A-Za-z.:~+_-])" + _IP3 + r"\.[0-9]{1,3}" + _AFTER, r"\g<1>\g<2>.x\g<3>"),
    (r"(^|[^0-9A-Za-z.:~+_-])" + _IP3 + r"\.[0-9]{1,3}" + _AFTER, r"\g<1>\g<2>.x\g<3>"),
    (r"(^|[^0-9a-fA-F:])([23][0-9a-fA-F]{3}):([0-9a-fA-F]{1,4}):[0-9a-fA-F:]*[0-9a-fA-F]", r"\g<1>\g<2>:\g<3>:x::"),
    (r"(^|[^0-9a-fA-F:])([fF][eE][89abAB][0-9a-fA-F]):[0-9a-fA-F:]*[0-9a-fA-F]", r"\g<1>\g<2>::x"),
    (r"(^|[^0-9a-fA-F:])([fF][cdCD][0-9a-fA-F]{2}):[0-9a-fA-F:]*[0-9a-fA-F]", r"\g<1>\g<2>:x::"),
    (r"(::[fF]{4}:)" + _IP3 + r"\.[0-9]{1,3}([^0-9A-Za-z.~+_-]|$)", r"\g<1>\g<2>.x\g<3>"),
    (r"QQZEROQQ", "0.0.0.0"),
    (r"QQDOTQQ", "."),
]
_IP_RULES_C = [(re.compile(p), r) for p, r in _IP_RULES]


def mask_ips(text: str) -> str:
    lines = []
    for line in text.split("\n"):   # as sed: line by line, so ^ and $ are a line's ends
        for rx, rep in _IP_RULES_C:
            line = rx.sub(rep, line)
        lines.append(line)
    return "\n".join(lines)


@dataclass
class Finding:
    level: str
    section: str
    text: str


@dataclass
class Report:
    t: Texts
    body: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    skipped_list: List[str] = field(default_factory=list)
    section: str = ""
    progress: Optional[Callable[[str], None]] = None

    # --- body ---
    def out(self, *lines: str) -> None:
        self.body.extend(lines)

    def h2(self, title: str) -> None:
        self.close_section()
        self.section = title
        self.out("", f"## {title}", "")
        if self.progress:
            self.progress(title)

    def h3(self, title: str) -> None:
        self.out("", f"### {title}", "")

    def row(self, *cells: str) -> None:
        self.out("|" + "".join(f" {cell(c)} |" for c in cells))

    def header(self, *cells: str) -> None:
        self.row(*cells)
        self.out("|" + " --- |" * len(cells))

    def block(self, lines: Sequence[str]) -> None:
        """A code block. A ``` line inside (up to 3 spaces before it) would close it early."""
        self.out("```", *(re.sub(r"^( {0,3})```", r"\1` ``", ln) for ln in lines), "```")

    # --- findings and notes ---
    def finding(self, level: str, key: str, *args: str) -> None:
        text = self.t(key, *(md(a) for a in args))
        self.findings.append(Finding(level, self.section, text.replace("\t", " ").replace("\n", " ")))

    def skipped(self, key: str, *args: str) -> None:
        s = self.t(key, *args)
        self.out(f"_{self.t('skipped_label')}: {s}._")
        self.skipped_list.append(f"{self.section} — {s}")

    def needs_root(self, have_root: bool, key: str) -> bool:
        if have_root:
            return True
        self.skipped("needs_sudo", self.t(key))
        return False

    def close_section(self) -> None:
        if not self.section:
            return
        lines = [f"- **{self.t('lvl_' + f.level)}** — {f.text}"
                 for f in self.findings if f.section == self.section and f.level != "OK"]
        if lines:
            self.out("", f"**{self.t('findings_label')}:**", "", *lines)

    # --- the whole report ---
    def count(self, level: str) -> int:
        return sum(f.level == level for f in self.findings)

    def counts_line(self) -> str:
        return " · ".join(f"{self.t('lvl_' + lv)}: {self.count(lv)}" for lv in LEVELS)

    def build(self, host: str, scanner: str, full: bool, seconds: int, notice: str) -> str:
        """The finished Markdown: header, summary, sections. IPs shortened, control characters removed."""
        self.close_section()
        self.section = ""
        t = self.t
        head = [
            f"# {t('report_title', mask_name(host))}", "",
            "| | |", "| --- | --- |",
            f"| {t('h_date')} | {time.strftime('%Y-%m-%d %H:%M %Z')} |",
            f"| {t('r_scanner')} | {scanner} ({t.code}) |",
            f"| {t('r_mode')} | {t('mode_full') if full else t('mode_partial')} |",
            f"| {t('r_duration')} | {seconds} s |", "",
            notice, "",
            f"## {t('summary')}", "",
            f"**{self.counts_line()}**",
        ]
        for lv in LEVELS:
            items = [f"- {f.text} _({f.section})_" for f in self.findings if f.level == lv]
            if items:
                head += ["", f"### {t('lvl_' + lv)}", "", *(mask_ips(i) for i in items)]
        if self.skipped_list:
            head += ["", f"### {t('skipped_title')}", "", *(f"- {s}" for s in self.skipped_list)]
        text = "\n".join(head) + "\n" + mask_ips("\n".join(self.body)) + "\n"
        return strip_ctl(text)

    def terminal_summary(self) -> List[str]:
        """CRIT and WARN lines for the terminal: as plain text (escapes back off), IPs shortened."""
        return [strip_ctl(mask_ips(f"  [{self.t('lvl_' + f.level)}] " + md_plain(f.text)))
                for f in self.findings if f.level in ("CRIT", "WARN")]
