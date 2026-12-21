"""Section 14 (system hardening): the same findings and body as the Bash version — the scenarios of
tests/test_hardening.sh and generated ones (sysctl values, file modes, host keys, home directories, network shares
that do not answer, world-writable files, collect-root.sh's SUID, deleted-library and dpkg --verify lists)."""
from __future__ import annotations

import os
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib import section  # noqa: E402
from tests.sectionref import Scenario, Scenarios, write  # noqa: E402

hardening = section("14-hardening")
FAKED = ("sysctl", "getenforce", "findmnt", "find", "dpkg", "dpkg-query", "df")
# Bash reads these files from this machine: under SYSROOT for the test (sysglob: tests/sectionref.py)
PATCH = ";".join([
    r"s#cat /sys/module#cat $SYSROOT/sys/module#",
    r'''s#\[\[ -([ed]) "\$f" \]\]#[[ -\1 "$SYSROOT$f" ]]#g''',
    r'''s#stat -c '(%a|%U:%G)' "\$f"#stat -c '\1' "$SYSROOT$f"#g''',
    r'''s#for f in /etc/ssh/ssh_host_\*_key;#sysglob '/etc/ssh/ssh_host_*_key'; for f in "${G[@]}";#''',
    r'''s#for f in /home/\*;#sysglob '/home/*'; for f in "${G[@]}";#''',
])


def find_cmd(dirs) -> list:
    return ["find", *dirs, *hardening.WW_FIND]


def stale_libs(s: Scenario, text: str) -> None:
    s.collected({"stale_libs.txt": text})


# --- generated scenarios -------------------------------------------------------------------------------------------

VALUES = ["2", "1", "0", "", "09", "010", "abc", "2\n3", "  1", "99999999999999999999", "-1", "1 "]
MODES = [0o644, 0o666, 0o600, 0o4755, 0, 0o777, 0o1777, 0o640, 0o440, 0o2755, 0o604, 0o755]
HOMES = ["alice", "bob", "a b", "x\ny", "\udce9", ".hidden", "file"]
SHARE_MOUNTS = ["/home", "/srv", "/var/www/x", "/home/alice", "/etc", "/opt", "/mnt/n"]


def random_scenario(r: random.Random, s: Scenario) -> None:
    root = s.root({})
    for key, _ in hardening.SYSCTL_CHECKS:
        if r.random() < 0.85:
            s.command(["sysctl", "-n", key], r.choice(VALUES) + "\n", rc=0 if r.random() < 0.9 else 255)
    if r.random() < 0.8:
        s.command(["sysctl", "-n", "net.ipv4.ip_forward"], r.choice(["0\n", "1\n", ""]))
    if r.random() < 0.6:
        s.root({"/sys/module/apparmor/parameters/enabled": r.choice(["Y\n", "N\n", "Y", "", "YY\n"])})
    s.has("getenforce", r.random() < 0.3)
    s.command(["getenforce"], r.choice(["Enforcing\n", "Permissive\n", ""]))
    for f, _ in hardening.FILE_PERMS:
        x = r.random()
        if x < 0.6:
            s.root({f: "x\n"})
            (root / f.lstrip("/")).chmod(r.choice(MODES))
        elif x < 0.7:
            s.root({f + ".target": ""})
            os.symlink(root / (f.lstrip("/") + ".target"), root / f.lstrip("/"))
        elif x < 0.75:
            (root / f.lstrip("/")).parent.mkdir(parents=True, exist_ok=True)
            os.symlink("nowhere", root / f.lstrip("/"))
    for name in r.sample(["rsa", "ed25519", "", "a b", "ecdsa", "x.pub"], r.randint(0, 4)):
        path = f"/etc/ssh/ssh_host_{name}_key" if name != "x.pub" else "/etc/ssh/ssh_host_x_key.pub"
        s.root({path: "k"})
        (root / path.lstrip("/")).chmod(r.choice([0o600, 0o644, 0o604, 0o640]))
    if r.random() < 0.1:
        (root / "etc/ssh/ssh_host_d_key").mkdir(parents=True, exist_ok=True)
    s.command(["findmnt", "-no", "OPTIONS", "/tmp"], r.choice(["rw,nosuid,nodev,noexec\n", "", "rw\n"]))
    for name in r.sample(HOMES, r.randint(0, 4)):
        if name == "file":
            s.root({"/home/file": ""})
            continue
        (root / "home" / name).mkdir(parents=True, exist_ok=True)
        (root / "home" / name).chmod(r.choice([0o755, 0o700, 0o750, 0o751, 0o711, 0o701]))
    if r.random() < 0.1:
        (root / "home").mkdir(exist_ok=True)
        os.symlink(root / "etc", root / "home" / "link")
    dead = []
    if r.random() < 0.3:
        mounts = []
        for i, mnt in enumerate(r.sample(SHARE_MOUNTS, r.randint(1, 3))):
            mounts.append(f"srv{i}:/x {mnt} nfs rw 0 0")
            if r.random() < 0.7:
                s.command(["df", "-hPT", "--", mnt], "", rc=124)
                dead.append(mnt)
            else:
                s.command(["df", "-hPT", "--", mnt], "H\nsrv:/x nfs 1 1 1 1% " + mnt + "\n")
        s.root({"/proc/self/mounts": "\n".join(mounts) + "\n"})
        write(s.d / "ask_shares", "")
    wd = [d for d in hardening.WW_DIRS if not any(d == x or d.startswith(x + "/") or x.startswith(d + "/")
                                                    for x in dead)]
    found = [r.choice(["/etc/x", "/opt/a b", "/srv/w", "/var/www/up", "/etc/```", "/usr/local/\udce9", "/etc/z"])
             for _ in range(r.choice([0, 1, 3, 31, 35]))]
    s.command(find_cmd(wd), "\n".join(found) + ("\n" if found else ""))
    if r.random() < 0.7:
        files = {}
        suid = [r.choice(["/usr/bin/sudo", "/usr/bin/passwd", "/opt/x/suid", "-n", "", "/usr/lib/a", "/bin/b",
                          "\udce9", "/usr/bin/a b"]) for _ in range(r.randint(0, 6))]
        files["suid.txt"] = "\n".join(suid) + r.choice(["\n", "", "\0\n"]) if suid else ""
        for f in suid:
            if r.random() < 0.5:
                s.command(["dpkg", "-S", f], "pkg: " + f + "\n")
            if f.startswith("/usr") and r.random() < 0.3:
                s.command(["dpkg", "-S", f[4:]], "pkg: " + f + "\n")
        if r.random() < 0.8:
            files["stale_libs.txt"] = r.choice(["", "nginx\n", "~~~\n[x](https://e.example/x)\nnginx\n", "a\nb",
                                                "```\nx\n", "\n", "a,b\nc\0d\n"])
        if r.random() < 0.7:
            lines = [r.choice(["/usr/bin/x", "/etc/conf", "/lib/a.so", "/usr/sbin/y", "/lib64/z", "/usr/libexec/q",
                               "/sbin/s", "/bin/\udce9", "x /usr/bin/a", "/usr/lib/p"])
                     for _ in range(r.choice([0, 2, 33]))]
            files["dpkg_verify.txt"] = "\n".join(lines) + "\n"
        if r.random() < 0.5:
            files["aa_enforce.txt"] = r.choice(["42\n", "", "7"])
        s.collected(files)
    s.has("dpkg-query", r.random() < 0.8)


class SameAsBash(unittest.TestCase):
    def test_scenarios(self):
        ss = Scenarios(FAKED)
        try:
            s = ss.new()                                              # the scenarios of test_hardening.sh
            s.root({})
            stale_libs(s, "~~~\n[x](https://e.example/x)\nnginx\n")
            s = ss.new()
            s.root({"/proc/self/mounts": "a:/x /home nfs rw 0 0\nb:/y /srv nfs rw 0 0\n"})
            s.command(["df", "-hPT", "--", "/home"], "", rc=124).command(["df", "-hPT", "--", "/srv"], "", rc=124)
            write(s.d / "ask_shares", "")
            r = random.Random(14)
            for _ in range(300):
                random_scenario(r, ss.new())
            for lang in ("en", "pl"):
                for i, (s, ref) in enumerate(zip(ss.all, ss.bash("section_hardening", lang, patch=PATCH))):
                    with self.subTest(lang=lang, scenario=i):
                        self.assertEqual(s.python(hardening.section_hardening, lang), ref)
        finally:
            ss.close()


class HardeningChecks(unittest.TestCase):
    """What test_hardening.sh checks, in the Python version itself."""

    def test_stale_libs_in_a_code_block(self):
        ss = Scenarios(FAKED)
        try:
            s = ss.new()
            s.root({})
            stale_libs(s, "~~~\n[x](https://e.example/x)\nnginx\n")
            findings, body, *_ = (x.decode() for x in s.python(hardening.section_hardening))
            self.assertIn("```\n~~~\n[x](https://e.example/x)\nnginx\n```", body)
            self.assertIn("WARN\t14. System hardening\tProcesses use deleted (old) libraries — patches inactive "
                          "until restart: ~~~, \\[x\\](https://e.example/x), nginx", findings)
        finally:
            ss.close()

    def test_dead_shares(self):
        ss = Scenarios(FAKED)
        try:
            s = ss.new()
            s.root({"/proc/self/mounts": "a:/x /home nfs rw 0 0\nb:/y /srv nfs rw 0 0\n"})
            s.command(["df", "-hPT", "--", "/home"], "", rc=124).command(["df", "-hPT", "--", "/srv"], "", rc=124)
            write(s.d / "ask_shares", "")
            _, body, *_ = (x.decode() for x in s.python(hardening.section_hardening))
            self.assertIn("| Home dirs accessible by others | — |\n\n_Skipped: /home (network share does not "
                          "respond)._", body)
            self.assertIn("_Skipped: /srv (network share does not respond)._", body)
            self.assertIn("None in /etc /usr/local /opt /var/www.", body)
        finally:
            ss.close()


if __name__ == "__main__":
    unittest.main()
