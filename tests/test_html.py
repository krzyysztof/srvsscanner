"""The HTML page (lib/html.py), against md_to_html of offline/lib/html.sh: the same page byte for byte for real reports
and thousands of generated Markdown documents (every kind of block, hostile names, bytes that are not UTF-8); the
same <head>; long hostile lines in little time; and the files srvsscanner.py writes for each format."""
from __future__ import annotations

import io
import os
import random
import re
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import srvsscanner as cli  # noqa: E402
from lib.html import HEAD, md_to_html  # noqa: E402
from lib.texts import Texts  # noqa: E402
from tests.bashref import LANG_DIR, bash  # noqa: E402

LV = ("CRIT", "WARN", "INFO", "OK")

# md_to_html in Bash; each case: FILE, then FILE.args holds lang, C ("-": partial) and the five numbers
HTML = r'''for f; do read -r lang c a b d e s < "$f.args"; LANG_CODE="$lang"; load_lang; C="${c#-}"
md_to_html "$f" "$a" "$b" "$d" "$e" "$s"; printf '\037'; done'''

WORDS = ["a", "x y", "<b>", "&amp;", '"q"', "'", "\\", "\\*", "\\`", "`code`", "` sp `", "`", "**b**", "**", "***",
         "** x**", "*", "_", "_(", ")_", " _(1. System)_", "|", "\\|", "é", "\udce9", "→", "#", "- ", "> ", ":", "-",
         "[l](u)", "<!--", "%s", "\t", "  ", "1", "42", "ok", "**Findings:**"]


def text(r: random.Random, n: int = 6) -> str:
    return "".join(r.choice(WORDS) for _ in range(r.randint(0, n)))


def block(r: random.Random, t: Texts) -> List[str]:
    k = r.randrange(12)
    if k == 0:
        rows = [f"| {text(r)} | {text(r)} |" + (f" {text(r)} |" if r.random() < 0.5 else "")
                for _ in range(r.randint(1, 4))]
        return rows[:1] + (["| --- | --- |"] if r.random() < 0.8 else []) + rows[1:] + [""]
    if k == 1:
        return ["```"] + [text(r) for _ in range(r.randint(0, 35 if r.random() < 0.2 else 4))] + \
               (["```" + r.choice(["", " ", "\t", "x"])] if r.random() < 0.9 else []) + [""]
    if k == 2:
        return [f"- {text(r)}" for _ in range(r.randint(1, 3))] + [""]
    if k == 3:
        return [f"_{text(r)}_", ""]
    if k == 4:
        return [f"**{t('findings_label')}:**", "", *[f"- {text(r)}" for _ in range(r.randint(0, 2))], ""]
    if k == 5:
        return [r.choice(["### ", "#### ", "##### ", "#"]) + text(r), ""]
    if k == 6:
        return [f"**`{text(r, 3)}`** — {text(r)}", ""]
    if k == 7:
        return [f"> {text(r)}", text(r)]
    if k == 8:
        return [r.choice(["", " ", "\t", "  \t"])]
    return [text(r, 10) for _ in range(r.randint(1, 3))] + [""]


def document(r: random.Random, t: Texts) -> str:
    """Mostly the shape of our report; sometimes not."""
    if r.random() < 0.05:
        return "\n".join(block(r, t)[0] for _ in range(r.randint(0, 6)))
    lines = [f"# {t('report_title', text(r, 3))}", ""]
    if r.random() < 0.9:
        lines += ["| | |", "| --- | --- |", f"| {t('h_date')} | 2026-12-21 10:{r.randint(10, 59)} CET |",
                  f"| {t('r_scanner')} | srvsscanner {text(r, 2)} |", f"| {t('r_mode')} | {text(r, 2)} |",
                  f"| {r.choice(['', text(r, 1)])} | {r.choice(['', text(r, 1)])} |", ""]
    lines += [t("report_notice"), ""]
    sections = [f"{i}. {r.choice(['System', 'SSH', text(r, 2)])}" for i in range(1, r.randint(0, 5) + 1)]
    if r.random() < 0.95:
        lines += [f"## {t('summary')}", "", f"**{text(r, 2)}**"]
        for _ in range(r.randint(0, 5)):
            lines += ["", f"### {text(r, 1)}", ""]
            for _ in range(r.randint(0, 4)):
                sec = r.choice(sections + [text(r, 2), ""])
                lines.append(f"- {text(r)}" + (f" _({sec})_" if r.random() < 0.8 else ""))
    for s in sections:
        lines += ["", f"## {s}", ""]
        for _ in range(r.randint(0, 5)):
            lines += block(r, t)
    if r.random() < 0.6:
        lines += ["", f"## {t('appendix')}"]
        for _ in range(r.randint(0, 3)):
            lines += ["", f"### {text(r, 2)}", ""] + block(r, t)
    doc = "\n".join(lines)
    return doc + ("\n" if r.random() < 0.9 else "")


class SameAsBash(unittest.TestCase):
    def test_head(self):
        self.assertEqual(HEAD.encode(), bash('printf %s "$HTML_HEAD"', python=HEAD.encode))

    def test_pages(self):
        r = random.Random(10)
        tmp = Path(tempfile.mkdtemp())
        cases = []
        try:
            for i in range(1500):
                lang = r.choice(["en", "pl"])
                t = Texts(LANG_DIR, lang)
                doc = document(r, t)
                counts = [r.choice([0, 0, 1, 2, 3, 12, 22]) for _ in LV]
                skipped, partial = r.random() < 0.5, r.random() < 0.5
                (tmp / str(i)).write_bytes(doc.encode("utf-8", "surrogateescape"))
                (tmp / f"{i}.args").write_text(f"{lang} {'-' if partial else '/c'} {' '.join(map(str, counts))} "
                                               f"{int(skipped)}\n")   # C: "-" for none (read cannot give "")
                cases.append((doc, t, dict(zip(LV, counts)), skipped, partial))
            refs = bash(HTML, *(str(tmp / str(i)) for i in range(len(cases))), timeout=600,
                        python=lambda: b"".join(md_to_html(*c).encode("utf-8", "surrogateescape") + b"\x1f"
                                                for c in cases)).split(b"\x1f")[:-1]
        finally:
            shutil.rmtree(tmp)
        self.assertEqual(len(refs), len(cases))
        for i, ((doc, t, counts, skipped, partial), ref) in enumerate(zip(cases, refs)):
            with self.subTest(case=i, doc=doc[:300]):
                self.assertEqual(md_to_html(doc, t, counts, skipped, partial).encode("utf-8", "surrogateescape"), ref)

    def test_polish_forms(self):
        t = Texts(LANG_DIR, "pl")
        doc = f"# T\n\n## {t('summary')}\n\n## {t('appendix')}\n" + "".join(
            f"\n### {n}\n```\n" + "".join(f"{k}\n" for k in range(1, n + 1)) + "```\n" for n in (1, 2, 5, 12, 22))
        page = md_to_html(doc, t, {}, False, False)
        self.assertEqual(re.findall(r"Pokaż listę \([^)]*\)", page),
                         ["Pokaż listę (1 linia)", "Pokaż listę (2 linie)", "Pokaż listę (5 linii)",
                          "Pokaż listę (12 linii)", "Pokaż listę (22 linie)"])

    def test_long_lines(self):
        """Four lines of 100 000 characters from hostile names: linear, well under the Bash version's 5 s."""
        t = Texts(LANG_DIR, "en")
        doc = "# T\n\n## S\n\n## X\n\n| a |\n| --- |\n| " + ("*" * 50000).replace("**", "**a ") + " |\n" + \
              "`" * 100000 + "\n" + "\\" * 100000 + "\n" + "<" * 100000 + "\n**" + "a" * 100000 + "\n"
        start = time.time()
        page = md_to_html(doc, t, {}, False, True)
        self.assertLess(time.time() - start, 5)
        self.assertNotIn("<<", page)


class Files(unittest.TestCase):
    """The files srvsscanner.py writes for each format (no sections run: only the report around them)."""

    def setUp(self):
        self.w = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.w)

    def scan(self, *argv: str) -> Tuple[int, str]:
        err = io.StringIO()
        rc = cli.main(["--no-root", "--lang", "en", *argv],
                      cli.Scan(err=err, ask=lambda: False, host="web01", sections=[]))
        return rc, err.getvalue()

    def test_formats(self):
        rc, term = self.scan("--format", "both", "-o", f"{self.w}/r.md")
        self.assertEqual(rc, 0)
        self.assertEqual(sorted((p.name, oct(p.stat().st_mode & 0o777)) for p in self.w.iterdir()),
                         [("r.html", "0o600"), ("r.md", "0o600")])
        self.assertIn(f"Report: {self.w}/r.md", term)
        self.assertIn(f"Report: {self.w}/r.html", term)
        page = (self.w / "r.html").read_text()
        self.assertIn("<title>Security report: web***", page)
        self.assertIn("content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\"",
                      page)
        rc, term = self.scan("-o", f"{self.w}/only.html")
        self.assertEqual(sorted(p.name for p in self.w.iterdir() if p.name.startswith("only")), ["only.html"])
        self.assertEqual(term.count("Report: "), 1)
        self.assertIn(f"Report: {self.w}/only.html", term)

    def test_default_names(self):
        old = cli.real_home
        cli.real_home = lambda: str(self.w)   # type: ignore[assignment]
        try:
            self.assertEqual(self.scan("--format", "both")[0], 0)
        finally:
            cli.real_home = old   # type: ignore[assignment]
        names = sorted(re.sub(r"[0-9-]+\.", ".", n) for n in os.listdir(self.w / "srvsscanner-reports"))
        self.assertEqual(names, ["report-web.html", "report-web.md"])

    def test_write_error(self):
        rc, term = self.scan("--format", "html", "-o", f"{self.w}/no-such-dir/x.html")
        self.assertNotEqual(rc, 0)
        self.assertIn(f"Could not save the report: {self.w}/no-such-dir/x.html", term)
        self.assertNotIn("Report: ", term)


if __name__ == "__main__":
    unittest.main()
