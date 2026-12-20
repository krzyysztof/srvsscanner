"""Section 13 (cron): the scenarios of tests/test_cron.sh, and the same findings and body as the Bash version on
generated crontabs — comments, variables (only well-known ones keep their value), bytes that are not UTF-8 (GNU grep
leaves such lines out), a NUL byte (grep: a binary file), Unicode spaces, ``` lines, odd file names.
The Bash version reads this machine's /etc: for the comparison a copy of its function reads $SYSROOT/etc."""
from __future__ import annotations

import os
import random
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib import section  # noqa: E402
from tests.bashref import REPO  # noqa: E402
from tests.sectionref import Scenario, Scenarios, write  # noqa: E402

cron = section("13-cron")
PATCH = r"s#(/etc/cron)#$SYSROOT\1#g"

LINES = ["# comment", "  # indented", "", "   ", "\t", "\r", "\u3000", "\u00a0", "\u00a0x", "SHELL=/bin/bash",
         "PATH=/usr/bin:/bin", " PATH = /x", "MAILTO=root", "MAILTO=", "LC_ALL=C.UTF-8", "LC_=x", "PATHX=FakeValue2",
         "DB_PASS=FakePass1", 'BACKUP_TARGET = "s3 bucket FakeName"', "X= ", "X=", "x =  y", "_a1=b", "1A=b",
         "A-B=c", "0 3 * * * /usr/local/bin/backup", "*/5 * * * * php /srv/app/artisan schedule:run > /dev/null 2>&1",
         "@reboot cmd >/dev/null", "0 * * * * x >\u3000/dev/null", "0 * * * * x >\t/dev/null",
         "0 * * * * x 2>/dev/nullx", "```", "  ```x", "    ```", "<!--x", "[l](u)", "0 1 * * * echo zażółć",
         "0 2 * * * echo za\udcbf\udcf3\udcb3\udce6", "# komentarz \udce9", "\udcf4\udc90\udc80\udc80 for glibc a char",
         "\udced\udca0\udc80 a surrogate", "a\x1b[7m", "VAR=\u3000x", "\u3000VAR=1", "TZ = Europe/Warsaw",
         "LANGUAGE=pl", "x\udcc2"]
NAMES = ["root", "deploy", "<!--x", "a b", "é", "\udce9", "x\n", ".hidden", "Zeta", "_u", "~t", "a\\b", "back`t",
         "x|y"]
SCRIPTS = [".placeholder", "0anacron", "apt-compat", "logrotate", "\udce9x", "a\nb", ".hid", "Z", "a b", "<x>", "x|y",
           ".placeholder2", "\n"]
STATES = ["active\n", "inactive\n", "failed\n", "", "activating\n", "unknown\n\n"]


def crontab(r: random.Random) -> str:
    text = "\n".join(r.choice(LINES) for _ in range(r.randint(0, 6)))
    if r.random() < 0.85:
        text += "\n"
    if r.random() < 0.03:
        text = text[:len(text) // 2] + "\0" + text[len(text) // 2:]
    return text


def cron_scenario(s: Scenario, r: random.Random) -> Scenario:
    s.command(["systemctl", "is-active", "cron"], r.choice(STATES))
    s.command(["systemctl", "is-active", "crond"], r.choice(STATES))
    root = s.root()
    if r.random() < 0.6:
        c = s.collected()
        d = c / "cron"
        if r.random() < 0.9:
            d.mkdir()
            for name in r.sample(NAMES, r.randint(0, 5)):
                write(d / name, crontab(r))
            if r.random() < 0.2:
                (d / "subdir").mkdir()
            if r.random() < 0.2:
                os.symlink("root", d / "link")
            if r.random() < 0.1:
                os.symlink("missing", d / "dangling")
    else:
        s.command(["crontab", "-l"], crontab(r), rc=0 if r.random() < 0.7 else 1)
        s.command(["id", "-un"], r.choice(["deploy\n", "user name\n\n", "<!--x\n", "\udce9\n"]))
    if r.random() < 0.7:
        write(root / "etc/crontab", crontab(r))
    if r.random() < 0.8:
        (root / "etc/cron.d").mkdir(parents=True, exist_ok=True)
        for name in r.sample(NAMES, r.randint(0, 3)):
            write(root / "etc/cron.d" / name, crontab(r))
    for d in cron.SCRIPT_DIRS:
        if r.random() < 0.6:
            (root / d.lstrip("/")).mkdir(parents=True, exist_ok=True)
            for name in r.sample(SCRIPTS, r.randint(0, 4)):
                write(root / d.lstrip("/") / name, "#!/bin/sh\n")
    return s


def bash_refs(ss: Scenarios, lang: str):
    """Bash's outputs, with SYSROOT taken out of the paths again."""
    for s, ref in zip(ss.all, ss.bash("section_cron", lang, patch=PATCH)):
        root = str(s.d / "root").encode()
        yield s, tuple(x.replace(root, b"") for x in ref)


class SameAsBash(unittest.TestCase):
    def test_scenarios(self):
        ss = Scenarios()
        try:
            r = random.Random(13)
            for _ in range(300):
                cron_scenario(ss.new(), r)
            for lang in ("en", "pl"):
                for i, (s, ref) in enumerate(bash_refs(ss, lang)):
                    with self.subTest(scenario=i, lang=lang):
                        self.assertEqual(s.python(cron.section_cron, lang), ref)
        finally:
            ss.close()

    def test_well_known_variables_as_bash(self):
        bash_line = next(x for x in (REPO / "offline/lib/13-cron.sh").read_text().splitlines()
                         if x.startswith("CRON_VARS="))
        self.assertEqual(bash_line, f"CRON_VARS='{cron.CRON_VARS}'")


class CronChecks(unittest.TestCase):
    """The assertions of tests/test_cron.sh."""

    def run_cron(self, files):
        ss = Scenarios()
        try:
            s = ss.new().command(["systemctl", "is-active", "cron"], "active\n")
            s.root()
            c = s.collected()
            for name, text in files.items():
                write(c / "cron" / name, text)
            return tuple(x.decode() for x in s.python(cron.section_cron))
        finally:
            ss.close()

    def test_crontabs(self):
        findings, body, *_ = self.run_cron({
            "deploy": "# comment\n*/5 * * * * php /srv/app/artisan schedule:run > /dev/null 2>&1\n",
            "<!--x": "0 3 * * * /usr/local/bin/backup\n"})
        self.assertIn("**deploy**\n\n```\n*/5 * * * * php /srv/app/artisan schedule:run > /dev/null 2>&1\n```", body)
        self.assertNotIn("# comment", body)
        self.assertIn("INFO\t13. Cron\tCron (deploy): errors go to /dev/null", findings)
        self.assertIn("**\\<!--x**", body)
        self.assertNotIn("**<!--x**", body)

    def test_variables(self):
        _, body, *_ = self.run_cron({"deploy": "\n".join([
            "SHELL=/bin/bash", "PATH=/usr/local/bin:/usr/bin:/bin", "MAILTO=root", "DB_PASS=FakePass1",
            'BACKUP_TARGET = "s3 bucket FakeName"', "PATHX=FakeValue2", "0 3 * * * /usr/local/bin/backup"]) + "\n"})
        self.assertIn("SHELL=/bin/bash\nPATH=/usr/local/bin:/usr/bin:/bin\nMAILTO=root", body)
        self.assertIn("DB_PASS=***\nBACKUP_TARGET = ***\nPATHX=***", body)
        self.assertNotIn("Fake", body)
        self.assertIn("0 3 * * * /usr/local/bin/backup", body)

    def test_lines_glibc_cannot_read_left_out(self):
        _, body, *_ = self.run_cron({"deploy": "0 1 * * * a\n0 2 * * * za\udcbf\udcf3\n0 3 * * * b\n"})
        self.assertIn("```\n0 1 * * * a\n0 3 * * * b\n```", body)
        self.assertTrue(re.search(r"\*\*deploy\*\*", body))


if __name__ == "__main__":
    unittest.main()
