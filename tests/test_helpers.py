"""The helpers of core.sh that need neither the system nor the report: the same results as the Bash version."""
from __future__ import annotations

import random
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.context import unescape_mount  # noqa: E402
from lib.helpers import human, join_list, lines_of, os_ecosystem, tdiv, version_of, yn  # noqa: E402
from lib.report import code, md_plain  # noqa: E402
from lib.texts import Texts  # noqa: E402
from tests.bashref import LANG_DIR, bash  # noqa: E402


def each(script: str, values) -> list:
    """SCRIPT run by Bash for each value ($v); its outputs as the engine takes them, in $(…), in order."""
    loop = 'for v in "$@"; do r="$(' + script + ')"; printf "%s\\0" "$r"; done'
    out = bash(loop, *values).decode("utf-8", "surrogateescape").split("\0")
    return out[:-1]


class HelpersTest(unittest.TestCase):
    def test_join_list(self):
        texts = ["", "a", "a\n", "a\nb\nc\n", "a\n\nb", "x,y\nz", "\n", "one two\nthree"]
        ref = each('printf "%s" "$v" | join_list', texts)
        self.assertEqual([join_list(x) for x in texts], ref)
        self.assertEqual(join_list(["a", "b"]), "a, b")

    def test_yn(self):
        t = Texts(LANG_DIR)
        values = ["1", "yes", "true", "0", "no", "", "TRUE", "y"]
        self.assertEqual([yn(t, v) for v in values], each('yn "$v"', values))

    def test_version_of(self):
        texts = [
            "nginx version: nginx/1.24.0\n",
            "usage: foo\n   Version 2.3 (build 7)\nother 4.5\n",
            "no version here\n",
            "",
            "\t  " + "ł" * 60 + " 1.2\n",    # longer than 100 bytes, cut inside a character
            "v1.2\r\n",
            "\u3000\u2003 3.4 Unicode spaces\n",          # glibc's [[:space:]]
            "\u00a0 5.6 no-break space\n",                  # not one
            "x\n\udce9 1.2 not UTF-8\n  3.4 next\n",        # the first match is not printed: nothing
            "\udce9 none\n 7.8 after\n",                    # a line that is not UTF-8 and does not match
            "a\0b 1.2\n3.4\n",                              # NUL: a binary file
            "\udcff\udcfe 1.2\n",
        ]
        with tempfile.TemporaryDirectory() as d:   # as files: an argument cannot hold a NUL
            files = []
            for i, x in enumerate(texts):
                files.append(str(Path(d) / str(i)))
                Path(files[-1]).write_bytes(x.encode("utf-8", "surrogateescape"))
            ref = each('version_of < "$v"', files)
        self.assertEqual([version_of(x) for x in texts], ref)

    def test_human(self):
        rnd = random.Random(7)
        values = ["", "?", "abc", "12k", "007", "0", "1", "9", "10"]
        for p in range(1, 7):   # up to 2^64: GNU counts in long double, exact only so far
            for d in (-1, 0, 1):
                values.append(str(1024 ** p + d))
            for k in (10, 100, 1000, 1023, 1024):
                values.append(str(k * 1024 ** p - 1))
                values.append(str(k * 1024 ** p + 1))
        values += [str(rnd.randrange(0, 2 ** rnd.randrange(1, 64))) for _ in range(200)]
        values += [str(2 ** 64 - 1)]
        values = [v for v in values if not v.isdigit() or int(v) < 2 ** 64]
        self.assertEqual([human(v) for v in values], each('human "$v"', values))

    def test_os_ecosystem(self):
        cases = [("ubuntu", "24.04", "Ubuntu 24.04.1 LTS"), ("ubuntu", "24.10", "Ubuntu 24.10"),
                 ("debian", "12", "Debian GNU/Linux 12 (bookworm)"), ("debian", "11.9", ""),
                 ("alpine", "3.20.3", "Alpine Linux v3.20"), ("alpine", "3", ""), ("fedora", "40", ""),
                 ("ubuntu", "", "x"), ("debian", "bookworm/sid", ""), ("ubuntu", "22.04abc", "LTS")]
        ref = bash('while [[ $# -gt 0 ]]; do r="$(os_ecosystem "$1" "$2" "$3")"; printf "%s\\0" "$r"; shift 3; done',
                   *[x for c in cases for x in c]).decode().split("\0")[:-1]
        self.assertEqual([os_ecosystem(*c) for c in cases], ref)

    def test_code_and_md_plain(self):
        names = ["plain", "a`b`c", "line\nbreak", "\\[x\\](y)", "\\\\ \\< \\`", "\\n", ""]
        self.assertEqual([code(x) for x in names], each('code "$v"', names))
        self.assertEqual([md_plain(x) for x in names], each('printf "%s" "$v" | md_plain', names))

    def test_mount_names(self):
        names = ["/mnt/a\\040b", "/srv/tab\\011x", "/x\\134y", "\\0101", "/plain", "/q\\9", "/m\\0400"]
        self.assertEqual([unescape_mount(x) for x in names], each('printf "%b" "$v"', names))

    def test_tdiv(self):
        pairs = [(7, 2), (-7, 2), (86399, 86400), (-86399, 86400), (-86400, 86400), (0, 5)]
        ref = bash('while [[ $# -gt 0 ]]; do echo $(( $1 / $2 )); shift 2; done',
                   *[str(x) for p in pairs for x in p]).decode().split()
        self.assertEqual([str(tdiv(a, b)) for a, b in pairs], ref)

    def test_lines_of(self):
        self.assertEqual(lines_of(""), [])
        self.assertEqual(lines_of("a\n"), ["a"])
        self.assertEqual(lines_of("a\n\n"), ["a", ""])


if __name__ == "__main__":
    unittest.main()
