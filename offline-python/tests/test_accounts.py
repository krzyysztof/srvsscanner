"""Section 7 (accounts, privileged groups, sudo): the scenarios of tests/test_accounts.sh, and the same findings and
body as the Bash version on generated getent output and collect-root.sh files — UIDs as awk reads them (00, +0,
1e400), names with | and blanks, groups on several lines, lines without a newline at the end."""
from __future__ import annotations

import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib import section  # noqa: E402
from lib.shell import awk_cmp, read_sep, read_ws, sort_n  # noqa: E402
from tests.bashref import bash  # noqa: E402
from tests.sectionref import Scenario, Scenarios  # noqa: E402

section_accounts = section("07-accounts").section_accounts
GROUPS = ("sudo", "admin", "wheel", "docker", "lxd", "adm")

PASSWD = """root:x:0:0:root:/root:/bin/bash
toor:x:0:0::/root:/bin/bash
www-data:x:33:33::/var/www:/usr/sbin/nologin
deploy:x:1000:1000::/home/deploy:/bin/bash
ci:x:1001:1001::/home/ci:/bin/sh
"""


def accounts_scenario(s: Scenario, passwd: str, groups: dict, collected=None) -> Scenario:
    s.command(["getent", "passwd"], passwd)
    for g in GROUPS:
        if g in groups:
            s.command(["getent", "group", g], groups[g])
        else:
            s.command(["getent", "group", g], "", rc=2)   # like getent: no such group
    if collected is not None:
        s.collected(collected)
    return s


NAMES = ["root", "toor", "deploy", "ci", "a b", "x|y", "<!--x", "[l](u)", "é", "\udce9x", "back`t", "", " sp",
         "a\\b", "jan.kowalski", "a\tb", "x\x1b[7m"]
UIDS = ["0", "00", " 0", "+0", "-0", "0.0", ".0", "0e5", "0x0", "0abc", "", "inf", "1e-400", "1e400", "1000", "999",
        "1.5", " 3", "-5", "65534", "abc", "10", "2", "1e3", "0 ", "1e-310"]
SHELLS = ["/bin/bash", "/bin/sh", "/usr/sbin/nologin", "/bin/false", "/bin/sync", "/sbin/shutdown", "/sbin/halt",
          "/bin/truefalse", "/usr/bin/zsh", "", "/bin/nologin2", "nologin ", "/bin/bash|x", "/bin/é"]
HOMES = ["/home/x", "/root", "/var/www", "/h|ome", "", "/home/a b", "/home/<x>"]
MEMBERS = ["", "deploy", "deploy,ci", "a, b,c", "<!--x", "x|y", "a:b", "é,\udce9"]
LINES = ["deploy ALL=(ALL) NOPASSWD: ALL", "  %sudo ALL=(ALL:ALL) NOPASSWD:ALL  ", "", "   ", "\t", "guest",
         "<!--x", "a\0b", "Defaults !authenticate", "x|y", "[l](u)"]


def passwd_line(r: random.Random) -> str:
    if r.random() < 0.04:
        return ""
    uid = r.choice(UIDS)
    name = r.choice(NAMES)
    f = [name, "x", uid, uid, "", r.choice(HOMES), r.choice(SHELLS)]
    if r.random() < 0.1:
        f = f[:r.randint(1, 6)]
    elif r.random() < 0.05:
        f.append("extra")
    return ":".join(f)


def lines_file(r: random.Random) -> str:
    text = "".join(r.choice(LINES) + "\n" for _ in range(r.randint(0, 4)))
    return text + (r.choice(LINES) if r.random() < 0.3 else "")   # a last line without a newline: read skips it


class SameAsBash(unittest.TestCase):
    def test_scenarios(self):
        ss = Scenarios()
        try:
            accounts_scenario(ss.new(), PASSWD, {"sudo": "sudo:x:27:deploy\n", "docker": "docker:x:999:deploy,ci\n",
                                                 "adm": "adm:x:4:\n"},
                              {"nopasswd.txt": "deploy ALL=(ALL) NOPASSWD: ALL\n", "no_password.txt": "guest\n<!--x\n"})
            accounts_scenario(ss.new(), PASSWD, {"sudo": "sudo:x:27:deploy\n"})   # without root data
            r = random.Random(7)
            for _ in range(300):
                passwd = "".join(passwd_line(r) + "\n" for _ in range(r.randint(0, 8)))
                groups = {g: f"{g}:x:{r.randint(1, 999)}:{r.choice(MEMBERS)}" + r.choice(["\n", "", "\n\n"])
                          for g in GROUPS if r.random() < 0.5}
                if groups and r.random() < 0.1:
                    g = r.choice(list(groups))
                    groups[g] += f"{g}:x:1:second\n"
                collected = None
                if r.random() < 0.7:
                    collected = {n: lines_file(r) for n in ("nopasswd.txt", "no_password.txt") if r.random() < 0.8}
                accounts_scenario(ss.new(), passwd, groups, collected)
            for lang in ("en", "pl"):
                for i, (s, ref) in enumerate(zip(ss.all, ss.bash("section_accounts", lang))):
                    with self.subTest(scenario=i, lang=lang):
                        self.assertEqual(s.python(section_accounts, lang), ref)
        finally:
            ss.close()


class AccountsChecks(unittest.TestCase):
    """The assertions of tests/test_accounts.sh."""

    def test_as_the_bash_test(self):
        ss = Scenarios()
        try:
            s = accounts_scenario(ss.new(), PASSWD, {"sudo": "sudo:x:27:deploy\n",
                                                     "docker": "docker:x:999:deploy,ci\n", "adm": "adm:x:4:\n"},
                                  {"nopasswd.txt": "deploy ALL=(ALL) NOPASSWD: ALL\n",
                                   "no_password.txt": "guest\n<!--x\n"})
            findings, body, *_ = (x.decode() for x in s.python(section_accounts))
            findings = "\n".join(f"{x.split(chr(9))[0]}\t{x.split(chr(9))[2]}" for x in findings.splitlines())
            self.assertIn("CRIT\tAccount toor has UID 0", findings)
            self.assertNotIn("Account root has UID 0", findings)
            self.assertIn("INFO\tdocker group (= root): deploy, ci", findings)
            self.assertIn("WARN\tsudo without password: deploy ALL=(ALL) NOPASSWD: ALL", findings)
            self.assertIn("CRIT\tAccount guest has an empty password (not locked): su guest may work without one "
                          "— sudo passwd -l guest", findings)
            self.assertIn("Account \\<!--x has an empty password", findings)
            self.assertNotIn("Account <!--x", findings)
            self.assertIn("| deploy | 1000 | /bin/bash | /home/deploy |\n| ci | 1001 | /bin/sh | /home/ci |", body)
            self.assertNotIn("www-data", body)
            self.assertIn("| sudo | deploy | root via sudo |", body)
            self.assertIn("| adm | — | read system logs |", body)
            self.assertNotIn("| wheel |", body)

            findings, _, skipped, *_ = (x.decode() for x in accounts_scenario(ss.new(), PASSWD, {}).python(
                section_accounts))
            self.assertIn("NOPASSWD and passwordless accounts (needs sudo)", skipped)
            self.assertNotIn("sudo without password", findings)
            self.assertIn("Account toor has UID 0", findings)
        finally:
            ss.close()


class ShellForms(unittest.TestCase):
    """The shell and tool forms this section needs, against Bash, GNU sort and mawk themselves."""

    def test_read(self):
        lines = ["a|b|c|d", "a|b|c|d|", "a|b|c|d||", "a|b|c|d|e", "a|b", " a | b |c|d ", "a||c|d", "|b|c|d",
                 "a|b|c|", "a|b|c||", "", "a|", "|", "||||", "a|b|c|d|e|"]
        ref = bash('for s; do IFS="|" read -r n u sh h <<<"$s"; printf "%s\\x1f%s\\x1f%s\\x1f%s\\n" "$n" "$u" "$sh" '
                   '"$h"; done', *lines).decode().split("\n")[:-1]
        self.assertEqual([read_sep(s, "|", 4) for s in lines], [x.split("\x1f") for x in ref])
        lines = ["active inactive failed ", "a b c d  e ", " a  b", "", "\ta\t b\t\tc\t"]
        ref = bash('for s; do read -r x y z <<<"$s"; printf "%s\\x1f%s\\x1f%s\\n" "$x" "$y" "$z"; done',
                   *lines).decode().split("\n")[:-1]
        self.assertEqual([read_ws(s, 3) for s in lines], [x.split("\x1f") for x in ref])

    def test_sort_n(self):
        rows = ["b|10|x", "a|9|x", "c| 3|x", "d|abc|x", "e|-1|x", "f|1.5|x", "g|+2|x", "h|0|x", "i|9|a", "j|1e3|x",
                "k|-0|x", "l|.5|x", "m|-.5|x", "n|1.|x", "o", "p|", "q|\t7|x", "r|00012|x", "s|-|x", "t|1.50|y"]
        ref = bash('printf "%s\\n" "$@" | sort -t"|" -k2,2n', *rows).decode().split("\n")[:-1]
        from lib.shell import c_order
        self.assertEqual(sorted(rows, key=lambda s: (sort_n(s.split("|")[1] if "|" in s else ""), c_order(s))), ref)

    def test_awk_numbers(self):
        ref = bash('for v; do printf "%s:x\\n" "$v"; done | awk -F: \'{ print ($1 == 0) ($1 >= 1000) ($1 < 60000) }\'',
                   *UIDS).decode().split("\n")[:-1]
        got = ["".join(str(int(c)) for c in (awk_cmp(v, 0) == 0, awk_cmp(v, 1000) >= 0, awk_cmp(v, 60000) < 0))
               for v in UIDS]
        self.assertEqual(got, ref)


if __name__ == "__main__":
    unittest.main()
