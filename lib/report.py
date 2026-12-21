"""The report: sections, tables, findings and the summary — as offline/lib/core.sh and report.sh write them.

Names from outside (processes, files, rules…) go in as plain text: \\ ` < [ ] are escaped, so a name cannot add a
link, an image or HTML, and "|" cannot shift a table's columns.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Callable, List, Optional, Sequence, Tuple

from .anon import Anonymization, mask_ips, mask_name, md_masks, redact_secrets, strip_ctl
from .helpers import os_ecosystem
from .shell import c_order, grep
from .texts import Texts

if TYPE_CHECKING:
    from .context import Context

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


def fence(lines: Sequence[str]) -> List[str]:
    """LINES as a code block. A ``` line inside (up to 3 spaces before it) would close it early."""
    return ["```", *(re.sub(r"^( {0,3})```", r"\1` ``", ln) for ln in lines), "```"]


def fence_text(text: str) -> List[str]:
    """printf '%s' TEXT | block_to: fence on TEXT's lines; when the last one has no newline, the closing ``` goes on
    it (sed keeps the missing newline)."""
    if text == "" or text.endswith("\n"):
        return fence(text.split("\n")[:-1])
    lines = fence(text.split("\n"))
    return lines[:-2] + [lines[-2] + "```"]


def cell(s: str) -> str:
    """md, and "|" escaped: a table cell. Empty → "—"."""
    return md(s).replace("|", "\\|") or "—"


@dataclass
class Finding:
    level: str
    section: str
    text: str


@dataclass
class Report:
    t: Texts
    body: List[str] = field(default_factory=list)
    appendix: List[str] = field(default_factory=list)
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
        self.out(*fence(lines))

    def block_text(self, text: str) -> None:
        """printf '%s' TEXT | block: as block, on TEXT's lines; a last line without a newline gets the closing ```
        on it, as in the Bash version."""
        self.out(*fence_text(text))

    # --- appendix ---
    def appx(self, *lines: str) -> None:
        self.appendix.extend(lines)

    def appx_block(self, lines: Sequence[str]) -> None:
        """block_to "$APPENDIX"."""
        self.appx(*fence(lines))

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

    def build(self, host: str, scanner: str, full: bool, seconds: int, notice: str,
              anon: Optional[Anonymization] = None) -> Tuple[str, List[str]]:
        """The finished Markdown, and the CRIT and WARN lines for the terminal — in build_report's order: control
        characters out first (one could split a secret or an IP), IPs shortened, then the secret filter and the
        anonymization over the whole text (the domains found in it are shortened everywhere)."""
        self.close_section()
        self.section = ""
        t = self.t
        findings = [Finding(f.level, strip_ctl(f.section), strip_ctl(f.text)) for f in self.findings]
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
            items = [f"- {f.text} _({f.section})_" for f in findings if f.level == lv]
            if items:
                head += ["", f"### {t('lvl_' + lv)}", "", mask_ips("\n".join(items))]
        if self.skipped_list:
            head += ["", f"### {t('skipped_title')}", ""]
            head += ["- " + line for s in self.skipped_list for line in strip_ctl(s).split("\n")]   # as sed 's/^/- /'
        body = strip_ctl("".join(line + "\n" for line in self.body))
        raw = "\n".join(head) + "\n" + mask_ips(body)
        if self.appendix:   # not through mask_ips, as in build_report
            raw += f"\n## {t('appendix')}\n" + strip_ctl("".join(line + "\n" for line in self.appendix))
        sed = (anon or Anonymization(host)).sed(raw)
        text = sed.run(md_masks(redact_secrets(raw)))
        lines = "".join(f"  [{t('lvl_' + f.level)}] {f.text}\n" for f in findings if f.level in ("CRIT", "WARN"))
        summary = sed.run(redact_secrets(mask_ips(md_plain(lines))))
        return text, summary.split("\n")[:-1]


# --- the appendix of system packages (appendix_packages in report.sh) -------------------------------------------------
DPKG_FORMAT = "${db:Status-Abbrev}|${source:Package}|${source:Version}|${Package}|${Version}\n"
_II = re.compile(r"^ii")


def appendix_packages(r: Report, ctx: "Context") -> None:
    """Every installed package (dpkg) in the appendix, and in the inventory as the system's (OSV's ecosystem name)."""
    if not ctx.has("dpkg-query"):
        return
    rows = grep(ctx.run(["dpkg-query", "-W", "-f=" + DPKG_FORMAT]).out, _II) or [""]   # <<<"": one empty line
    fields = [row.split("|") for row in rows]

    def f(x: List[str], i: int) -> str:
        return x[i - 1] if i <= len(x) else ""
    r.appx("", f"### {r.t('appx_dpkg')}", "")
    r.appx_block(sorted((f"{f(x, 4)} {f(x, 5)}" for x in fields), key=c_order))
    eco = os_ecosystem(ctx.os_id, ctx.os_version, ctx.os_name)
    if eco:
        ctx.inventory += sorted({f"{eco}|{f(x, 2)}|{f(x, 3)}|host" for x in fields}, key=c_order)
