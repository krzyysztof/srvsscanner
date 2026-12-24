"""Texts and report helpers: the same results as the Bash version."""
from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.anon import mask_ips, strip_ctl  # noqa: E402
from lib.report import Report, cell, md  # noqa: E402
from lib.texts import Texts, parse_lang, printf  # noqa: E402
from tests.bashref import LANG_DIR, bash  # noqa: E402

# The files of lang/ as bash itself reads them (the Bash version sourced them: English, then the chosen language
# over it) — the files of today, not a saved result, so a new text needs nothing recorded.
DUMP = r'''declare -A M; source "$1/en.sh"; [[ $2 == en ]] || source "$1/$2.sh"
for k in "${!M[@]}"; do printf '%s\0%s\0' "$k" "${M[$k]}"; done'''


def bash_texts(code: str) -> dict:
    out = subprocess.run(["bash", "-c", DUMP, "dump", str(LANG_DIR), code], capture_output=True, check=True,
                         env=dict(os.environ, LC_ALL="C.UTF-8")).stdout
    parts = out.decode("utf-8").split("\0")
    return dict(zip(parts[0::2], parts[1::2]))


class TextsTest(unittest.TestCase):
    def test_every_text_as_bash_reads_it(self):
        for code in ("en", "pl"):
            with self.subTest(lang=code):
                self.assertEqual(Texts(LANG_DIR, code).m, bash_texts(code))

    def test_apostrophe_and_several_lines(self):
        texts = parse_lang("M[a]='it'\"'\"'s'; M[b]='one\ntwo'\n# M[c]='comment'\nM[d]=''")
        self.assertEqual(texts, {"a": "it's", "b": "one\ntwo", "d": ""})

    def test_refuses_expansion(self):
        with self.assertRaises(ValueError):
            parse_lang('M[a]="$HOME"')

    def test_printf(self):
        self.assertEqual(printf("Disk %s is %s%% full", ("/", "91")), "Disk / is 91% full")
        self.assertEqual(printf("a %s b %s\\n", ("x",)), "a x b \n")
        self.assertEqual(printf("%s", ("\\n",)), "\\n")   # an argument's backslash is not an escape

    def test_unknown_language_is_english(self):
        self.assertEqual(Texts(LANG_DIR, "xx").code, "en")
        self.assertEqual(Texts(LANG_DIR, "../en").code, "en")
        self.assertEqual(Texts(LANG_DIR, "pl")("lvl_WARN"), "UWAGA")


SAMPLES = [
    "listen 203.0.113.5:80 and 0.0.0.0:22, 127.0.0.1:631",
    "10.0.0.5 10.0.0.6,192.168.1.20 fd00::/8 2a01:4f8:c0c:1234::1 fe80::1ff:fe23:4567:890a%eth0",
    "range 192.0.2.1-192.0.2.200, v1.2.3.4, host:198.51.100.7.",
    "[::ffff:203.0.113.6]:8985 and 3.14.159.265 and 1.2.3",
    "image app:1.2.3.4 path /srv/10.0.0.1/x 239.255.255.250",
    "",
]

CELLS = ["plain", "a|b", "x[y](z)", "<!-- hide -->", "back\\slash `code`", "line\nbreak", ""]


class ReportHelpersTest(unittest.TestCase):
    def test_mask_ips_as_bash(self):
        out = bash('printf "%s\\n" "$@" | mask_ips', *SAMPLES).decode("utf-8")
        self.assertEqual([mask_ips(s) for s in SAMPLES], out.split("\n")[:-1])

    def test_cells_as_bash(self):
        out = bash('for c in "$@"; do printf "%s\\0" "$(cell "$c")"; done', *CELLS).decode("utf-8")
        self.assertEqual([cell(c) for c in CELLS], out.split("\0")[:-1])

    def test_md_escapes_links_and_html(self):
        self.assertEqual(md("[x](http://e) <b>"), "\\[x\\](http://e) \\<b>")

    def test_strip_ctl(self):
        raw = b"a\x1b[7m\xc2\x9b\xff\tb\n".decode("utf-8", "surrogateescape")
        self.assertEqual(strip_ctl(raw), "a[7m\tb\n")

    def test_code_block_cannot_be_closed_early(self):
        r = Report(Texts(LANG_DIR))
        r.block(["ok", "```", "   ```x", "    ```"])
        self.assertEqual(r.body, ["```", "ok", "` ``", "   ` ``x", "    ```", "```"])


if __name__ == "__main__":
    unittest.main()
