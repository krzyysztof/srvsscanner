"""Section 2 (pending updates, unattended-upgrades, repositories): the same findings, body and appendix as the Bash
version — the scenarios of tests/test_updates.sh and generated ones (apt-get -s lines, apt-config values, held
packages, sources.list and deb822 files)."""
from __future__ import annotations

import os
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib import section  # noqa: E402
from tests.sectionref import NOW, Scenario, Scenarios  # noqa: E402

updates = section("02-updates")
FAKED = ("apt-get", "dpkg-query", "apt-config", "apt-mark")
STATUS = ["dpkg-query", "-W", "-f=${db:Status-Abbrev}\\n"]
SIM = ["apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade"]
UU = ["dpkg-query", "-W", "-f=${db:Status-Abbrev}", "unattended-upgrades"]
STAMP = "/var/lib/apt/periodic/update-success-stamp"
UU_STAMP = "/var/lib/apt/periodic/unattended-upgrades-stamp"


def apt(s: Scenario, inst: str = "", uu: str = "ii ", uu_on: str = "1", held: str = "",
        status: str = "ii \nii \nrc \n") -> Scenario:
    s.has("apt-get", True)
    s.command(STATUS, status).command(SIM, inst).command(UU, uu)
    s.command(["apt-config", "dump"], f'APT::Periodic::Update-Package-Lists "1";\n'
                                      f'APT::Periodic::Unattended-Upgrade "{uu_on}";\n')
    s.command(["apt-mark", "showhold"], held)
    return s


def aged(s: Scenario, path: str, days: float, directory: bool = False) -> None:
    f = s.d / "root" / path.lstrip("/")
    if directory:
        f.mkdir(parents=True, exist_ok=True)
    else:
        s.root({path: ""})
    os.utime(f, (NOW - days * 86400, NOW - days * 86400))


INST = ("Inst base-files [14ubuntu6.2] (14ubuntu6.3 Ubuntu:26.04/resolute-updates [amd64])\n"
        "Inst libperl5.40 [5.40.1-7ubuntu0.5] (5.40.1-7ubuntu0.6 Ubuntu:26.04/resolute-security [amd64])"
        " [perl:amd64 ]\n"
        "Inst linux-image-6.8.0-45-generic (6.8.0-45.45 Ubuntu:26.04/resolute-security [amd64])\n")

# --- generated scenarios -------------------------------------------------------------------------------------------

PKGS = ["nginx", "libc6", "a|b", "```", "[x](y)", "zz", "pkg\udce9", "Ä", "-n", "x<y", "aa", "b"]
ORIGINS = ["Ubuntu:26.04/resolute-security", "Ubuntu:26.04/resolute-updates", "Debian-Security:12/stable-security",
           "Ubuntu:26.04/RESOLUTE-SECURITY", "Ubuntu:26.04/resolute-SECURİTY", "Debian:12/stable",
           "Ubuntu:26.04/resolute-security, Ubuntu:26.04/resolute-updates", "o|security", "\udce9security", ""]


def inst_line(r: random.Random) -> str:
    p, old, new = r.choice(PKGS), r.choice(["1.0", "", "2:1.2-3", "a b"]), r.choice(["1.1", "2.0~rc1", "", "x|y"])
    x = r.random()
    if x < 0.7:
        o = f"[{old}] " if old and r.random() < 0.8 else ""
        tail = r.choice(["", " [perl:amd64 ]", " extra", "\udce9 tail"])
        return f"Inst {p} {o}({new} {r.choice(ORIGINS)} [{r.choice(['amd64', 'all', ''])}]){tail}"
    return r.choice([f"Conf {p} (1 o [a])", f"Remv {p} [1]", "Inst broken", f"Inst {p} (1 o)", "",
                     "NOTE: This is only a simulation!", f"Inst {p} [1] (2 o [a]) (3 security [b])",
                     f" Inst {p} (1 o [a])", f"Inst {p} [\udce9] (1 o [a])"])


DEB = ["deb http://archive.ubuntu.com/ubuntu jammy main", "deb [arch=amd64] http://security.ubuntu.com/ubuntu j m",
       "deb-src http://ports.ubuntu.com/x j", "# deb http://commented.example.com/ubuntu jammy main",
       "  deb\thttps://download.docker.com/linux/ubuntu jammy stable", "deb [a b] http://y.example/z j",
       "deb [abc]x y", "debfoo x", "deb http://a\udce9b.example main", "deb http://ppa.launchpad.net/x/y j",
       "deb https://ppa.launchpadcontent.net/ondrej/php/ubuntu jammy main", "deb http://deb.debian.org/debian bookworm",
       "deb https://esm.ubuntu.com/apps/ubuntu jammy", "deb http://x.canonical.com/y j", "deb  ", "deb",
       "deb http://archive.ubuntu.com/ubuntu jammy main", "deb ``` x", "deb [x] http://a|b j", "deb\u3000http://wide j",
       "deb http://dup.example j", "deb http://dup.example k", "Deb http://upper j", "deb -n x"]
URIS = ["URIs: https://download.docker.com/linux/ubuntu", "URIs: https://a.example https://b.example",
        "URIs:\thttps://c.example", "URIs:", "uris: http://lower", "URIs: a\tb", "URIs:   http://x.debian.org ",
        "Types: deb", "Suites: jammy", "URIs: http://ppa.launchpadcontent.net/x", "URIs: \udce9bad", "URIs: -e"]


def random_scenario(r: random.Random, s: Scenario) -> None:
    n = r.choice([0, 1, 3, 8, 40, 41, 45])
    lines = [inst_line(r) for _ in range(n)]
    if n >= 40:
        lines = [f"Inst p{i} [1.0] (1.1 Ubuntu:26.04/resolute-security [amd64])" for i in range(n)] + lines[:3]
    inst = "\n".join(lines) + ("\n" if lines and r.random() < 0.9 else "")
    status = r.choice(["ii \nii \nrc \n", "", "ii", "ii\0x\nii\n", "x\0ii\n", "iU \nii\udce9\n", "\n\n"])
    uu = r.choice(["ii ", "un ", "", "iU ", "ii"])
    dump = r.choice(['APT::Periodic::Unattended-Upgrade "1";\n', 'APT::Periodic::Unattended-Upgrade "0";\n',
                     'APT::Periodic::Unattended-Upgrade "";\n', "",
                     'APT::Periodic::Unattended-Upgrade "1";\nAPT::Periodic::Unattended-Upgrade "0";\n',
                     'APT::Periodic::Unattended-Upgrade "2"; // more\n', 'APT::Periodic::Update-Package-Lists "7";',
                     'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n',
                     'APT::Periodic::Unattended-Upgrade "a\udce9";\n', ' APT::Periodic::Unattended-Upgrade "1";\n'])
    s.has("apt-get", r.random() < 0.95)
    s.command(STATUS, status).command(SIM, inst).command(UU, uu).command(["apt-config", "dump"], dump)
    s.command(["apt-mark", "showhold"], r.choice(["", "nginx\n", "a\nb\n", "a,b\n", "\n", "x"]))
    s.root({})
    if r.random() < 0.7:
        aged(s, STAMP, r.choice([0, 3, 7, 7.5, 8, 10, -2]))
    elif r.random() < 0.7:
        aged(s, "/var/lib/apt/lists", r.choice([1, 9]), directory=True)
    if r.random() < 0.6:
        aged(s, UU_STAMP, r.choice([0, 3, 4, 20, -1]))
    files = {}
    if r.random() < 0.8:
        files["/etc/apt/sources.list"] = "\n".join(r.sample(DEB, r.randint(0, 6))) + r.choice(["\n", ""])
    for i in range(r.randint(0, 3)):
        name = r.choice(["php.list", "docker.sources", "a b.list", ".hidden.list", "x.list.bak", f"r{i}.list",
                         f"r{i}.sources", "\udce9.list", "Z.list"])
        if name.endswith(".sources"):
            files[f"/etc/apt/sources.list.d/{name}"] = "\n".join(r.sample(URIS, r.randint(0, 4))) + "\n"
        else:
            files[f"/etc/apt/sources.list.d/{name}"] = "\n".join(r.sample(DEB, r.randint(0, 3))) + "\n"
    s.root(files)
    if r.random() < 0.05:
        (s.d / "root/etc/apt/sources.list.d/dir.list").mkdir(parents=True, exist_ok=True)
    if r.random() < 0.05:
        s.root({"/etc/apt/sources.list.d/closed.list": "deb http://closed j\n"})
        (s.d / "root/etc/apt/sources.list.d/closed.list").chmod(0)


class SameAsBash(unittest.TestCase):
    def test_scenarios(self):
        ss = Scenarios(FAKED)
        try:
            s = apt(ss.new(), INST, held="nginx")                     # the scenarios of test_updates.sh
            aged(s, STAMP, 10)
            aged(s, UU_STAMP, 5)
            aged(apt(ss.new(), uu_on="0"), STAMP, 0)   # a stamp of NOW, not of the day the test runs
            aged(apt(ss.new(), uu="un "), "/var/lib/apt/lists", 9, directory=True)
            apt(ss.new(), "".join(f"Inst pkg{i} [1.0] (1.1 Ubuntu:26.04/resolute-security [amd64])\n"
                                  for i in range(1, 42))).root({})
            apt(ss.new()).root({"/etc/apt/sources.list": "# deb http://commented.example.com/ubuntu jammy main\n"
                                "deb http://archive.ubuntu.com/ubuntu jammy main\n"
                                "deb [arch=amd64] http://security.ubuntu.com/ubuntu jammy-security main\n",
                                "/etc/apt/sources.list.d/php.list": "deb https://ppa.launchpadcontent.net/ondrej/php/"
                                                                    "ubuntu jammy main\n",
                                "/etc/apt/sources.list.d/docker.sources": "Types: deb\nURIs: https://download.docker"
                                                                          ".com/linux/ubuntu\nSuites: jammy\n"})
            ss.new().has("apt-get", False).root({})
            r = random.Random(2)
            for _ in range(300):
                random_scenario(r, ss.new())
            for lang in ("en", "pl"):
                for i, (s, ref) in enumerate(zip(ss.all, ss.bash("section_updates", lang))):
                    with self.subTest(lang=lang, scenario=i):
                        self.assertEqual(s.python(updates.section_updates, lang), ref)
        finally:
            ss.close()


class UpdatesChecks(unittest.TestCase):
    """What test_updates.sh checks, in the Python version itself."""

    def run_updates(self, s: Scenario) -> tuple:
        findings, body, skipped, appendix, *_ = (x.decode() for x in s.python(updates.section_updates))
        return "\n".join(f"{x.split(chr(9))[0]}\t{x.split(chr(9))[2]}" for x in findings.splitlines()), body, \
            skipped, appendix

    def test_updates(self):
        ss = Scenarios(FAKED)
        try:
            s = apt(ss.new(), INST, held="nginx")
            aged(s, STAMP, 10)
            aged(s, UU_STAMP, 5)
            f, body, _, appendix = self.run_updates(s)
            self.assertIn("WARN\tNo apt update for 10 days", f)
            self.assertIn("| Pending updates | 3 (security: 2) |", body)
            self.assertIn("WARN\t2 security updates pending", f)
            self.assertIn("| libperl5.40 | 5.40.1-7ubuntu0.5 | 5.40.1-7ubuntu0.6 |", body)
            self.assertIn("| linux-image-6.8.0-45-generic | (new) | 6.8.0-45.45 |", body)
            self.assertNotIn("| base-files |", body)
            self.assertIn("base-files 14ubuntu6.2 -> 14ubuntu6.3", appendix)
            self.assertIn("OK\tAutomatic security patches enabled", f)
            self.assertIn("WARN\tunattended-upgrades has not run for 5 days", f)
            self.assertIn("INFO\tHeld packages get no updates: nginx", f)
            self.assertIn("| Packages (dpkg) | 2 |", body)

            s = apt(ss.new(), uu_on="0")
            s.root({STAMP: ""})
            f, _, _, _ = self.run_updates(s)
            self.assertIn("OK\tNo pending updates", f)
            self.assertIn("WARN\tunattended-upgrades disabled", f)
            self.assertNotIn("No apt update for", f)

            s = apt(ss.new(), uu="un ")
            aged(s, "/var/lib/apt/lists", 9, directory=True)
            f, _, _, _ = self.run_updates(s)
            self.assertIn("WARN\tNo unattended-upgrades", f)
            self.assertIn("WARN\tNo apt update for 9 days", f)

            s = apt(ss.new(), "".join(f"Inst pkg{i} [1.0] (1.1 Ubuntu:26.04/resolute-security [amd64])\n"
                                      for i in range(1, 42)))
            s.root({})
            _, body, _, appendix = self.run_updates(s)
            self.assertIn("List of 41 security updates: see appendix.", body)
            self.assertNotIn("| pkg1 |", body)
            self.assertIn("pkg41 1.0 -> 1.1", appendix)

            _, _, skipped, _ = self.run_updates(ss.new().has("apt-get", False))
            self.assertIn("no apt — only Ubuntu/Debian are supported", skipped)
        finally:
            ss.close()

    def test_repositories(self):
        ss = Scenarios(FAKED)
        try:
            s = apt(ss.new())
            s.root({"/etc/apt/sources.list": "# deb http://commented.example.com/ubuntu jammy main\n"
                                             "deb http://archive.ubuntu.com/ubuntu jammy main\n"
                                             "deb [arch=amd64] http://security.ubuntu.com/ubuntu jammy-security main\n",
                    "/etc/apt/sources.list.d/php.list": "deb https://ppa.launchpadcontent.net/ondrej/php/ubuntu j m\n",
                    "/etc/apt/sources.list.d/docker.sources": "URIs: https://download.docker.com/linux/ubuntu\n"})
            _, body, _, _ = self.run_updates(s)
            self.assertIn("| /etc/apt/sources.list | http://archive.ubuntu.com/ubuntu | no |", body)
            self.assertIn("| /etc/apt/sources.list | http://security.ubuntu.com/ubuntu | no |", body)
            self.assertIn("| /etc/apt/sources.list.d/php.list | https://ppa.launchpadcontent.net/ondrej/php/ubuntu "
                          "| yes (PPA) |", body)
            self.assertIn("| /etc/apt/sources.list.d/docker.sources | https://download.docker.com/linux/ubuntu | yes |",
                          body)
            self.assertNotIn("commented.example.com", body)
            self.assertNotIn(str(s.d), body)
        finally:
            ss.close()


if __name__ == "__main__":
    unittest.main()
