"""The report as one HTML page, made from the finished Markdown (after the secret filter and the anonymization, so the
page holds nothing the .md does not) — md_to_html of offline/lib/html.sh. Every text from the .md is escaped; the page
has no scripts, links nowhere outside itself and loads nothing (its CSP says so too, in case an escape were ever
missed).

The Bash version converts with awk (mawk, busybox): it counts bytes, not characters — so does this, on bytes, for the
same page. Every step is linear in the line length: a 100 000-character line from a hostile file name must not stall
the report.
"""
from __future__ import annotations

import re
from typing import Dict, List, Tuple

from .texts import Texts

HEAD = """<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<style>
:root {
  --bg: #ffffff; --surface: #f5f7fa; --surface-2: #eaeef3; --border: #d6dce4;
  --text: #1a1f26; --muted: #56606b; --link: #1d5fc4; --focus: #1d5fc4;
  --crit: #b42318; --crit-bg: #fef3f2; --crit-bd: #f5a8a0;
  --warn: #8f3b0b; --warn-bg: #fffaeb; --warn-bd: #f5c467;
  --info: #175cd3; --info-bg: #eff8ff; --info-bd: #93c5fd;
  --ok:   #067647; --ok-bg:   #ecfdf3; --ok-bd:   #8bd9ae;
  --s1: 4px; --s2: 8px; --s3: 12px; --s4: 16px; --s5: 24px; --s6: 32px; --s7: 48px;
  --radius: 8px;
  --mono: ui-monospace, SFMono-Regular, "DejaVu Sans Mono", Menlo, Consolas, monospace;
  color-scheme: light dark;
}
/* dark theme on screen only: print always uses the light colours */
@media screen and (prefers-color-scheme: dark) {
  :root {
    --bg: #0e1116; --surface: #161b22; --surface-2: #202731; --border: #2e3642;
    --text: #e6e9ee; --muted: #9ba6b4; --link: #7fb3ff; --focus: #7fb3ff;
    --crit: #ff8f86; --crit-bg: #2b1517; --crit-bd: #7c2d2a;
    --warn: #fcc66f; --warn-bg: #2a2113; --warn-bd: #77591e;
    --info: #86c3ff; --info-bg: #12213a; --info-bd: #29507e;
    --ok:   #74dca0; --ok-bg:   #102a1c; --ok-bd:   #22603e;
  }
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body { margin: 0; background: var(--bg); color: var(--text);
  font: 16px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, Ubuntu, "Noto Sans", sans-serif; }
.wrap { max-width: 76rem; margin: 0 auto; padding: 0 var(--s5); }
a { color: var(--link); text-underline-offset: 2px; }
a:focus-visible, summary:focus-visible { outline: 3px solid var(--focus); outline-offset: 2px; border-radius: 4px; }
.vh { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
.skip { position: absolute; left: -999px; top: var(--s2); background: var(--bg); padding: var(--s2) var(--s3); z-index: 10; }
.skip:focus { left: var(--s2); }

/* header */
header.top { background: var(--surface); border-bottom: 1px solid var(--border); padding: var(--s6) 0 var(--s5); }
.kicker { margin: 0; color: var(--muted); font-size: .875rem; }
h1 { margin: var(--s1) 0 var(--s4); font-size: 1.75rem; line-height: 1.25; overflow-wrap: anywhere; }
.meta { display: flex; flex-wrap: wrap; gap: var(--s3) var(--s6); margin: 0; }
.meta dt { color: var(--muted); font-size: .8125rem; }
.meta dd { margin: 0; font-weight: 600; }

/* page + table of contents: a small box with the sections in columns */
main.wrap { padding-top: var(--s5); padding-bottom: var(--s7); }
.toc { border: 1px solid var(--border); border-radius: var(--radius); background: var(--surface); padding: var(--s2) var(--s4) var(--s3); margin: 0 0 var(--s6); }
.toc-title { font-size: .75rem; font-weight: 600; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); margin: 0 0 var(--s1); }
.toc ol { list-style: none; margin: 0; padding: 0; columns: 4 8.5rem; column-gap: var(--s4); }   /* 4 columns, 2 on a phone */
.toc li { break-inside: avoid; }
.toc a { display: flex; align-items: center; gap: var(--s2); padding: 3px 0; text-decoration: none; color: var(--text); font-size: .875rem; line-height: 1.35; }
.toc a:hover .name { text-decoration: underline; }
.toc .cnt { margin-left: auto; font-size: .75rem; font-weight: 700; color: var(--muted); font-variant-numeric: tabular-nums; }
.totop { position: fixed; right: var(--s4); bottom: var(--s4); padding: var(--s2) var(--s3); border-radius: 999px;
  background: var(--surface); border: 1px solid var(--border); color: var(--text); text-decoration: none; font-size: .875rem;
  box-shadow: 0 2px 8px rgb(0 0 0 / .12); }
.dot { width: .625rem; height: .625rem; border-radius: 50%; flex: none; border: 2px solid var(--muted); }   /* hollow = no findings */
.dot.crit { background: var(--crit); border-color: var(--crit); } .dot.warn { background: var(--warn); border-color: var(--warn); }
.dot.info { background: var(--info); border-color: var(--info); } .dot.ok { background: var(--ok); border-color: var(--ok); }

/* headings, sections */
main section { scroll-margin-top: var(--s4); }
h2 { font-size: 1.375rem; line-height: 1.3; margin: 0 0 var(--s4); }
h3 { font-size: 1.0625rem; margin: var(--s5) 0 var(--s3); }
.sec { padding-top: var(--s6); margin-top: var(--s6); border-top: 1px solid var(--border); }
p { margin: 0 0 var(--s3); }

/* overview */
.verdict { border-radius: var(--radius); padding: var(--s4) var(--s5); border: 1px solid; font-size: 1.0625rem; margin: 0 0 var(--s5); }
.verdict.crit { background: var(--crit-bg); border-color: var(--crit-bd); }
.verdict.warn { background: var(--warn-bg); border-color: var(--warn-bd); }
.verdict.ok   { background: var(--ok-bg);   border-color: var(--ok-bd); }
.tiles { list-style: none; padding: 0; margin: 0 0 var(--s5); display: grid; grid-template-columns: repeat(auto-fit, minmax(8.5rem, 1fr)); gap: var(--s3); }
.tile { border: 1px solid var(--border); border-top: 4px solid; border-radius: var(--radius); padding: var(--s3) var(--s4); }
.tile.crit { border-top-color: var(--crit); } .tile.warn { border-top-color: var(--warn); }
.tile.info { border-top-color: var(--info); } .tile.ok { border-top-color: var(--ok); }
.tile .n { display: block; font-size: 2rem; font-weight: 700; line-height: 1.1; font-variant-numeric: tabular-nums; }
.tile .l { color: var(--muted); font-size: .875rem; }
.tile.zero { border-top-color: var(--border); } .tile.zero .n { color: var(--muted); }

/* findings */
.findings { list-style: none; margin: 0 0 var(--s4); padding: 0; display: grid; gap: var(--s2); }
.f { display: grid; grid-template-columns: 7.5rem minmax(0, 1fr); gap: var(--s1) var(--s3); align-items: baseline;
  padding: var(--s3) var(--s4); border: 1px solid var(--border); border-left: 4px solid; border-radius: var(--radius); overflow-wrap: anywhere; }
.f.crit { border-left-color: var(--crit); background: var(--crit-bg); }
.f.warn { border-left-color: var(--warn); background: var(--warn-bg); }
.f.info { border-left-color: var(--info); }
.f.ok   { border-left-color: var(--ok); }
.f .where { grid-column: 2; font-size: .8125rem; }
.badge { justify-self: start; display: inline-block; font-size: .6875rem; font-weight: 700; letter-spacing: .04em; line-height: 1.6;
  padding: 0 8px; border-radius: 999px; border: 1px solid; white-space: nowrap; }
.badge.crit { color: var(--crit); border-color: var(--crit-bd); background: var(--crit-bg); }
.badge.warn { color: var(--warn); border-color: var(--warn-bd); background: var(--warn-bg); }
.badge.info { color: var(--info); border-color: var(--info-bd); background: var(--info-bg); }
.badge.ok   { color: var(--ok);   border-color: var(--ok-bd);   background: var(--ok-bg); }
h2 .badge { font-size: .75rem; margin-left: var(--s2); vertical-align: middle; position: relative; top: -2px; }

/* collapsibles, notes */
details.more { margin: 0 0 var(--s3); border: 1px solid var(--border); border-radius: var(--radius); }
details.more > summary { cursor: pointer; padding: var(--s3) var(--s4); font-weight: 600; }
details.more[open] > summary { border-bottom: 1px solid var(--border); }
details.more > .findings { padding: var(--s3) var(--s4); margin: 0; }
details.code { margin: 0 0 var(--s4); }
details.code > summary { cursor: pointer; color: var(--link); padding: var(--s1) 0; }
details.code > pre { margin-top: var(--s2); }
.note { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: var(--s3) var(--s4); margin: 0 0 var(--s4); }
.note h3 { margin: 0 0 var(--s2); font-size: 1rem; }
.note ul { margin: 0; padding-left: 1.25rem; }
.muted { color: var(--muted); font-size: .9375rem; font-style: italic; }

/* tables, code */
.tbl { overflow-x: auto; border: 1px solid var(--border); border-radius: var(--radius); margin: 0 0 var(--s4); }
table { border-collapse: collapse; width: 100%; font-size: .9375rem; }
th, td { text-align: left; padding: 8px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { background: var(--surface); font-weight: 600; font-size: .8125rem; color: var(--muted); white-space: nowrap; }
tr:last-child td { border-bottom: 0; }
td { overflow-wrap: break-word; }
td.nw { white-space: nowrap; }
table.kv td:first-child { color: var(--muted); width: 36%; }
td.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
code { font-family: var(--mono); font-size: .875em; background: var(--surface-2); padding: 1px 5px; border-radius: 4px; overflow-wrap: anywhere; }
pre { font: .8125rem/1.5 var(--mono); background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: var(--s3) var(--s4); overflow-x: auto; margin: 0 0 var(--s4); }
pre code { background: none; padding: 0; font-size: inherit; overflow-wrap: normal; }
.label { margin: var(--s4) 0 var(--s2); }

footer { border-top: 1px solid var(--border); background: var(--surface); color: var(--muted); font-size: .875rem; padding: var(--s5) 0 var(--s7); }
footer p { margin: 0 0 var(--s1); }

@media (max-width: 40rem) {
  .wrap { padding: 0 var(--s4); }
  h1 { font-size: 1.5rem; }
  .f { grid-template-columns: minmax(0, 1fr); }
  .f .where { grid-column: 1; }
}

/* print */
@page { margin: 14mm 14mm 16mm; }
@media print {
  body { font-size: 10pt; }
  .skip, .totop { display: none; }
  header.top { padding: 0 0 var(--s4); background: none; }
  a { color: inherit; text-decoration: none; }
  h2, h3, .label { break-after: avoid; break-inside: avoid; }
  /* Firefox ignores break-after: avoid — a heading needs room for itself and ~5 lines, or it moves to the next page */
  h2::after, h3::after, .label::after { content: ""; display: block; height: 5em; margin-bottom: -5em; }
  .f, tr, .tile, .verdict, .note { break-inside: avoid; }
  pre { white-space: pre-wrap; overflow-wrap: anywhere; }
  .tbl { overflow: visible; }
  * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
}
</style>"""

LV = ("CRIT", "WARN", "INFO", "OK")
CL = {"CRIT": b"crit", "WARN": b"warn", "INFO": b"info", "OK": b"ok"}
PUN = b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"   # what a backslash escapes in Markdown
_ESC = {ord("&"): b"&amp;", ord("<"): b"&lt;", ord(">"): b"&gt;", ord('"'): b"&quot;", ord("'"): b"&#39;"}
_ESC_RX = re.compile(rb"[&<>\"']")
_BLANK = re.compile(rb"[ \t]*")
_HEADING = re.compile(rb"#+ ")
_CLOSE_FENCE = re.compile(rb"```[ \t]*")
_SEP_ROW = re.compile(rb"\|[ \t]*:?-")
_DIGITS = re.compile(rb"[0-9]+")


def esc(s: bytes) -> bytes:
    return _ESC_RX.sub(lambda m: _ESC[m.group(0)[0]], s)


def trim(s: bytes) -> bytes:
    return s.strip(b" \t")


def fill(f: bytes, a: bytes) -> bytes:
    i = f.find(b"%s")
    return f[:i] + a + f[i + 2:] if i >= 0 else f


def blank(line: bytes) -> bool:
    return _BLANK.fullmatch(line) is not None


def fence(line: bytes) -> bool:
    return line.startswith(b"```")


def closing_fence(line: bytes) -> bool:
    return _CLOSE_FENCE.fullmatch(line) is not None


def blockstart(line: bytes) -> bool:
    return (blank(line) or fence(line) or _HEADING.match(line) is not None or line.startswith((b"|", b"- ", b"> ")))


def num(n: int) -> bytes:
    return str(n).encode()


class Page:
    """The awk program's state: the lines, the output, the texts (ENVIRON in the Bash version)."""

    def __init__(self, lines: List[bytes], env: Dict[str, bytes]) -> None:
        self.L = [b""] + lines   # 1-based, as awk's L[]
        self.N = len(lines)
        self.E = env
        self.o: List[bytes] = []

    def out(self, s: bytes) -> None:
        self.o.append(s)

    def put(self, s: bytes, a: int, b: int) -> None:   # 1-based a..b
        if b >= a:
            self.out(esc(s[a - 1:b]))

    def plural(self, n: int) -> bytes:
        """1 / 2–4 except 12–14 / the rest: right for Polish, and for English with two equal forms."""
        d, h = n % 10, n % 100
        if n == 1:
            return self.E["H_LINE1"]
        return self.E["H_LINE2"] if 2 <= d <= 4 and (h < 12 or h > 14) else self.E["H_LINE5"]

    # --- inline: \-escapes, `code`, **strong** (not nested); everything else is text ---
    def inl(self, s: bytes) -> None:
        self.span(s, 1, len(s), True)

    def span(self, s: bytes, a: int, b: int, strong: bool) -> None:
        i = st = a
        nocl = False
        while i <= b:
            c = s[i - 1:i]
            if c == b"\\":
                if i < b and s[i:i + 1] in PUN:
                    self.put(s, st, i - 1)
                    self.out(esc(s[i:i + 1]))
                    i += 2
                    st = i
                else:
                    i += 1
                continue
            if c == b"`":   # code span: up to the next backtick; inside, the text as it is
                j = s.find(b"`", i, b)
                j = j + 1 if j >= 0 else b + 1
                if j <= b:
                    self.put(s, st, i - 1)
                    self.out(b"<code>" + esc(codetext(s[i:j - 1])) + b"</code>")
                    i = j + 1
                    st = i
                else:
                    i += 1   # no backtick after it: none to look for later either
                continue
            if c == b"*" and strong:
                k = i
                while k <= b and s[k - 1:k] == b"*":
                    k += 1
                if k - i == 2 and not nocl and k <= b and s[k - 1:k] != b" ":
                    j = closer(s, k, b)
                    if j:
                        self.put(s, st, i - 1)
                        self.out(b"<strong>")
                        self.span(s, k, j - 1, False)
                        self.out(b"</strong>")
                        i = j + 2
                        st = i
                        continue
                    nocl = True   # nothing up to the end closes it: no later ** can be closed either
                i = k
                continue
            i += 1
        self.put(s, st, b)

    # --- blocks ---
    def table(self, a: int, b: int) -> None:
        L = self.L
        H = cells(L[a])
        i = a + 1
        if i <= b and _SEP_ROW.match(L[i]):
            i += 1
        self.out(b"<div class=\"tbl\"><table" + (b" class=\"kv\"" if len(H) == 2 else b"") + b">\n<thead><tr>")
        for h in H:
            self.out(b"<th>")
            self.inl(h)
            self.out(b"</th>")
        self.out(b"</tr></thead>\n<tbody>\n")
        while i <= b:
            self.out(b"<tr>")
            for cell in cells(L[i]):
                self.out(b"<td" + tdclass(cell) + b">")
                self.inl(cell)
                self.out(b"</td>")
            self.out(b"</tr>\n")
            i += 1
        self.out(b"</tbody></table></div>\n")

    def code(self, a: int, b: int, fold: bool) -> None:
        """Lines a..b of a ``` block; long ones, and all in the appendix, folded."""
        n = max(b - a + 1, 0)
        if n > 30:
            fold = True
        if fold:
            show = fill(self.E["H_SHOW"], num(n) + b" " + self.plural(n))
            self.out(b"<details class=\"code\">\n<summary>" + esc(show) + b"</summary>\n")
        self.out(b"<pre><code>")
        for i in range(a, b + 1):
            self.out(esc(self.L[i]) + (b"\n" if i < b else b""))
        self.out(b"</code></pre>\n")
        if fold:
            self.out(b"</details>\n")

    def render(self, a: int, b: int, appx: bool) -> None:
        """Markdown lines a..b → HTML."""
        L = self.L
        i = a
        while i <= b:
            line = L[i]
            if blank(line):
                i += 1
                continue
            if fence(line):
                j = i + 1
                while j <= b and not closing_fence(L[j]):
                    j += 1
                self.code(i + 1, (j if j <= b else b + 1) - 1, appx)
                i = j + 1
                continue
            if _HEADING.match(line):
                n = line.find(b" ") + 1
                self.out(b"<h4>" if n > 4 else b"<h3>")
                self.inl(trim(line[n:]))
                self.out(b"</h4>\n" if n > 4 else b"</h3>\n")
                i += 1
                continue
            if line.startswith(b"|"):
                j = i
                while j <= b and L[j].startswith(b"|"):
                    j += 1
                self.table(i, j - 1)
                i = j
                continue
            if line == self.flabel:   # the section's own list of findings: already at the top of the section
                j = i + 1
                while j <= b and blank(L[j]):
                    j += 1
                while j <= b and L[j].startswith(b"- "):
                    j += 1
                i = j
                continue
            if line.startswith(b"- "):
                self.out(b"<ul>\n")
                while i <= b and L[i].startswith(b"- "):
                    self.out(b"<li>")
                    self.inl(L[i][2:])
                    self.out(b"</li>\n")
                    i += 1
                self.out(b"</ul>\n")
                continue
            j = i + 1
            while j <= b and not blockstart(L[j]):
                j += 1
            self.para(i, j - 1)
            i = j

    def para(self, a: int, b: int) -> None:
        line = self.L[a]
        n = len(line)
        if a == b and n > 2 and line[:1] == b"_" and line[-1:] == b"_":   # a note: _…_
            self.out(b"<p class=\"muted\">")
            self.inl(line[1:-1])
            self.out(b"</p>\n")
            return
        if line[:2] == b"> ":
            line = line[2:]
        self.out(b"<p class=\"label\">" if line[:2] == b"**" else b"<p>")
        for i in range(a, b + 1):
            if i > a:
                self.out(b"\n")
            self.inl(line if i == a else self.L[i])
        self.out(b"</p>\n")

    # --- findings ---
    def fitem(self, f: int, where: bool) -> None:
        c = CL[self.FLV[f]]
        self.out(b"<li class=\"f " + c + b"\"><span class=\"badge " + c + b"\">" + esc(self.LBL[self.FLV[f]])
                 + b"</span><span>")
        self.inl(self.FTX[f])
        self.out(b"</span>")
        sec = self.FSEC[f]
        if where and sec != b"":
            if sec in self.SID:
                self.out(b"<a class=\"where\" href=\"#s" + num(self.SID[sec]) + b"\">\xe2\x86\x92 ")
                self.inl(sec)
                self.out(b"</a>")
            else:
                self.out(b"<span class=\"where\">")
                self.inl(sec)
                self.out(b"</span>")
        self.out(b"</li>\n")

    def more(self, lv: str, fmt: bytes) -> None:
        """INFO and OK: folded."""
        fs = [f for f in range(1, len(self.FLV)) if self.FLV[f] == lv]
        if not fs:
            return
        self.out(b"<details class=\"more\">\n<summary>" + esc(fill(fmt, num(len(fs)))) + b"</summary>\n"
                 b"<ol class=\"findings\">\n")
        for f in fs:
            self.fitem(f, True)
        self.out(b"</ol>\n</details>\n")

    def worst(self, k: int) -> str:
        for lv in LV:
            if self.SC.get((k, lv), 0) > 0:
                return lv
        return ""

    def page(self) -> bytes:
        E, L, N = self.E, self.L, self.N
        self.LBL = {lv: E["H_L_" + lv] for lv in LV}
        CNT = {lv: awk_int(E["H_N_" + lv]) for lv in LV}
        self.flabel = b"**" + E["H_FLABEL"] + b":**"
        T = 0
        H2: List[int] = []
        i = 1
        while i <= N:
            if fence(L[i]):   # "## " in a code block is text
                i += 1
                while i <= N and not closing_fence(L[i]):
                    i += 1
                i += 1
                continue
            if not T and L[i].startswith(b"# "):
                T = i
            elif L[i].startswith(b"## "):
                H2.append(i)
            i += 1
        nh = len(H2)
        OV = H2[0] if nh else 0
        last = nh
        AH = 0
        if nh > 1 and L[H2[-1]][3:] == E["H_APPX"]:
            AH = H2[-1]
            last = nh - 1
        ST: List[bytes] = [b""]
        SH: List[int] = [0]
        self.SID: Dict[bytes, int] = {}
        for k in range(2, last + 1):
            ST.append(L[H2[k - 1]][3:])
            SH.append(H2[k - 1])
            self.SID.setdefault(ST[-1], len(ST) - 1)
        ns = len(ST) - 1

        MK: List[bytes] = []
        MV: List[bytes] = []
        if OV:   # header table: date, scanner, mode, duration
            for i in range(T + 1, OV):
                if L[i].startswith(b"|") and not _SEP_ROW.match(L[i]):
                    R = cells(L[i])
                    if len(R) >= 2 and R[0] + R[1] != b"":
                        MK.append(R[0])
                        MV.append(R[1])
        nm = len(MK)

        ORD = [lv for lv in LV if CNT[lv] > 0]
        e = SH[1] - 1 if ns else (AH - 1 if AH else N)
        self.FTX: List[bytes] = [b""]
        self.FLV: List[str] = [""]
        self.FSEC: List[bytes] = [b""]
        self.SC: Dict[Tuple[int, str], int] = {}
        SF: Dict[int, List[int]] = {}
        SK: List[bytes] = []
        g, cur = 0, ""
        if OV:   # summary: "- text _(section)_" under each level, then the skipped checks
            for i in range(OV + 1, e + 1):
                line = L[i]
                if line.startswith(b"### "):
                    g += 1
                    cur = ORD[g - 1] if g <= len(ORD) else ("SKIP" if E["H_SKIPPED"] == b"1" else "")
                    continue
                if cur == "" or not line.startswith(b"- "):
                    continue
                t = line[2:]
                if cur == "SKIP":
                    SK.append(t)
                    continue
                sec = b""
                if t[-2:] == b")_":
                    p = lastpos(t, b" _(")
                    if p > 0:
                        sec = substr(t, p + 3, len(t) - p - 4)
                        t = substr(t, 1, p - 1)
                self.FTX.append(t)
                self.FLV.append(cur)
                self.FSEC.append(sec)
                nf = len(self.FTX) - 1
                if sec in self.SID:
                    k = self.SID[sec]
                    SF.setdefault(k, []).append(nf)
                    self.SC[(k, cur)] = self.SC.get((k, cur), 0) + 1

        title = L[T][2:] if T else b""
        date = MV[0].split(b" ", 1)[0] if nm else b""
        self.out(b"<title>" + esc(plain(title)) + (b" \xe2\x80\x94 " + esc(plain(date)) if date != b"" else b"")
                 + b"</title>\n</head>\n<body>\n")
        self.out(b"<a class=\"skip\" href=\"#ov\">" + esc(E["H_SKIP"]) + b"</a>\n\n<header class=\"top\" id=\"top\">\n"
                 b"<div class=\"wrap\">\n")
        self.out(b"<p class=\"kicker\">" + esc(E["H_KICKER"]) + b"</p>\n<h1>")
        self.inl(title)
        self.out(b"</h1>\n")
        if nm:
            self.out(b"<dl class=\"meta\">\n")
            for mk, mv in zip(MK, MV):
                self.out(b"<div><dt>")
                self.inl(mk)
                self.out(b"</dt><dd>")
                self.inl(mv)
                self.out(b"</dd></div>\n")
            self.out(b"</dl>\n")
        self.out(b"</div>\n</header>\n\n<main id=\"main\" class=\"wrap\">\n")

        if ns or AH:   # contents: a dot for the worst level found in the section (hollow: none), and the number to fix
            self.out(b"<nav class=\"toc\" aria-labelledby=\"toc-title\" id=\"toc\">\n<p class=\"toc-title\" "
                     b"id=\"toc-title\">" + esc(E["H_TOC"]) + b"</p>\n<ol>\n")
            for k in range(1, ns + 1):
                w = self.worst(k)
                n = self.SC.get((k, "CRIT"), 0) + self.SC.get((k, "WARN"), 0)
                self.out(b"<li><a href=\"#s" + num(k) + b"\"><span class=\"dot" + (b" " + CL[w] if w else b"")
                         + b"\" aria-hidden=\"true\"></span><span class=\"name\">")
                self.inl(ST[k])
                self.out(b"</span>")
                if n:
                    self.out(b"<span class=\"cnt\">" + num(n) + b"</span><span class=\"vh\">"
                             + esc(fill(E["H_TOFIX_SR"], num(n))) + b"</span>")
                self.out(b"</a></li>\n")
            if AH:
                self.out(b"<li><a href=\"#appx\"><span class=\"dot\" aria-hidden=\"true\"></span><span class=\"name\">")
                self.inl(L[AH][3:])
                self.out(b"</span></a></li>\n")
            self.out(b"</ol>\n</nav>\n")

        if OV:
            self.out(b"\n<section id=\"ov\" aria-labelledby=\"ov-h\">\n<h2 id=\"ov-h\">")
            self.inl(L[OV][3:])
            self.out(b"</h2>\n")
            if CNT["CRIT"]:
                v, vh, vt = b"crit", E["H_V_CRIT_H"], fill(E["H_V_CRIT"], num(CNT["CRIT"]))
            elif CNT["WARN"]:
                v, vh, vt = b"warn", E["H_V_WARN_H"], fill(E["H_V_WARN"], num(CNT["WARN"]))
            else:
                v, vh, vt = b"ok", E["H_V_OK_H"], E["H_V_OK"]
            if E["H_PARTIAL"] == b"1":
                vt = vt + b" " + E["H_V_PARTIAL"]
            self.out(b"<p class=\"verdict " + v + b"\"><strong>" + esc(vh) + b"</strong> \xe2\x80\x94 " + esc(vt)
                     + b"</p>\n<ul class=\"tiles\">\n")
            for lv in LV:
                self.out(b"<li class=\"tile " + CL[lv] + (b"" if CNT[lv] else b" zero") + b"\"><span class=\"n\">"
                         + num(CNT[lv]) + b"</span><span class=\"l\">" + esc(self.LBL[lv]) + b"</span></li>\n")
            self.out(b"</ul>\n")
            fix = [f for f in range(1, len(self.FLV)) if self.FLV[f] in ("CRIT", "WARN")]
            if fix:
                self.out(b"<h3>" + esc(fill(E["H_TOFIX"], num(len(fix)))) + b"</h3>\n<ol class=\"findings\">\n")
                for f in fix:
                    self.fitem(f, True)
                self.out(b"</ol>\n")
            self.more("INFO", E["H_INFOS"])
            self.more("OK", E["H_OKS"])
            if SK:
                self.out(b"<div class=\"note\">\n<h3>" + esc(fill(E["H_SKIPS"], num(len(SK)))) + b"</h3>\n<ul>")
                for s in SK:
                    self.out(b"<li>")
                    self.inl(s)
                    self.out(b"</li>")
                self.out(b"</ul>\n</div>\n")
            self.out(b"</section>\n")
        else:
            self.render(T + 1, N, False)   # not the shape of our report: just the text

        for k in range(1, ns + 1):   # sections: their findings first (all levels, from the summary), then the text
            self.out(b"\n<section id=\"s" + num(k) + b"\" class=\"sec\" aria-labelledby=\"s" + num(k) + b"-h\">\n"
                     b"<h2 id=\"s" + num(k) + b"-h\">")
            self.inl(ST[k])
            for lv in LV:
                n = self.SC.get((k, lv), 0)
                if n > 0:
                    self.out(b" <span class=\"badge " + CL[lv] + b"\">" + num(n) + b" " + esc(self.LBL[lv])
                             + b"</span>")
            self.out(b"</h2>\n")
            if SF.get(k):
                self.out(b"<ol class=\"findings\">\n")
                for f in SF[k]:
                    self.fitem(f, False)
                self.out(b"</ol>\n")
            self.render(SH[k] + 1, SH[k + 1] - 1 if k < ns else (AH - 1 if AH else N), False)
            self.out(b"</section>\n")
        if AH:
            self.out(b"\n<section id=\"appx\" class=\"sec\" aria-labelledby=\"appx-h\">\n<h2 id=\"appx-h\">")
            self.inl(L[AH][3:])
            self.out(b"</h2>\n")
            self.render(AH + 1, N, True)
            self.out(b"</section>\n")
        self.out(b"</main>\n\n<a class=\"totop\" href=\"#toc\">" + esc(E["H_TOTOP"]) + b"</a>\n\n<footer>\n"
                 b"<div class=\"wrap\">\n<p>")
        if nm >= 2:
            self.inl(MV[1])
            self.out(b" \xc2\xb7 ")
        self.out(esc(E["H_FOOTER"]) + b"</p>\n</div>\n</footer>\n</body>\n</html>\n")
        return b"".join(self.o)


def substr(s: bytes, m: int, n: int) -> bytes:
    """awk's substr(s, m, n), 1-based: the part of s..s+n-1 that lies in the string."""
    start, end = max(m, 1), m + n   # end: first position after
    return s[start - 1:end - 1] if end > start else b""


def lastpos(s: bytes, p: bytes) -> int:
    """The last P in S (1-based, 0: none), looked for in the last 300 bytes only."""
    base = max(len(s) - 300, 0)
    return s.rfind(p, base) + 1


def closer(s: bytes, j: int, b: int) -> int:
    """Position of the ** that closes one opened before j, or 0."""
    while j <= b:
        c = s[j - 1:j]
        if c == b"\\":
            j += 2
            continue
        if c == b"`":
            m = s.find(b"`", j, b)
            j = m + 2 if m >= 0 else j + 1
            continue
        if c == b"*":
            m = j
            while m <= b and s[m - 1:m] == b"*":
                m += 1
            if m - j == 2 and s[j - 2:j - 1] != b" ":
                return j
            j = m
            continue
        j += 1
    return 0


def codetext(t: bytes) -> bytes:
    """One space on each side of a code span is padding."""
    if len(t) > 2 and t[:1] == b" " and t[-1:] == b" " and t.strip(b" "):
        return t[1:-1]
    return t


def plain(s: bytes) -> bytes:
    """A short text (title, date) without Markdown escapes, for <title>."""
    s = s[:300]
    out, i, n = [], 0, len(s)
    while i < n:
        c = s[i:i + 1]
        if c == b"\\" and i < n - 1 and s[i + 1:i + 2] in PUN:
            i += 1
            c = s[i:i + 1]
        out.append(c)
        i += 1
    return b"".join(out)


def cells(line: bytes) -> List[bytes]:
    """A table row → its cells; "\\|" stays inside its cell."""
    out: List[bytes] = []
    n = len(line)
    i = 2 if line[:1] == b"|" else 1
    st = i
    while i <= n:
        c = line[i - 1:i]
        if c == b"\\":
            i += 2
            continue
        if c == b"|":
            out.append(trim(line[st - 1:i - 1]))
            st = i + 1
        i += 1
    if st <= n:
        r = trim(line[st - 1:])
        if r != b"":
            out.append(r)
    return out


def tdclass(t: bytes) -> bytes:
    if _DIGITS.fullmatch(t):
        return b" class=\"num nw\""
    if b" " not in t and b"\t" not in t and len(t) <= 24:
        return b" class=\"nw\""
    return b""


_AWK_INT = re.compile(rb"[ \t\n]*([-+]?[0-9]+)")


def awk_int(s: bytes) -> int:
    """ENVIRON[…] + 0 for the counts build_report passes (whole numbers)."""
    m = _AWK_INT.match(s)
    return int(m.group(1)) if m else 0


def md_to_html(md: str, t: Texts, counts: Dict[str, int], skipped: bool, partial: bool) -> str:
    """The page for the finished report MD (as md_to_html FILE CRIT WARN INFO OK SKIPPED)."""
    def raw(key: str) -> bytes:   # ${M[key]-}: the text as written, %s and \n left as they are
        return t.m.get(key, "").encode("utf-8", "surrogateescape")

    def m(key: str) -> bytes:
        return t(key).encode("utf-8", "surrogateescape")
    env = {"H_N_" + lv: str(counts.get(lv, 0)).encode() for lv in LV}
    env.update({"H_L_" + lv: m("lvl_" + lv) for lv in LV})
    env.update(H_SKIPPED=b"1" if skipped else b"0", H_PARTIAL=b"1" if partial else b"0", H_FLABEL=m("findings_label"),
               H_APPX=m("appendix"))
    for key in ("kicker", "skip", "toc", "totop", "tofix", "tofix_sr", "infos", "oks", "skips", "show", "line1",
                "line2", "line5", "v_crit_h", "v_crit", "v_warn_h", "v_warn", "v_ok_h", "v_ok", "v_partial", "footer"):
        env["H_" + key.upper()] = raw("html_" + key)
    data = md.encode("utf-8", "surrogateescape")
    lines = (data[:-1] if data.endswith(b"\n") else data).split(b"\n") if data else []   # awk's records
    page = Page(lines, env).page()
    head = f"<!DOCTYPE html>\n<html lang=\"{t.code}\">\n<head>\n{HEAD}\n"
    return head + page.decode("utf-8", "surrogateescape")
