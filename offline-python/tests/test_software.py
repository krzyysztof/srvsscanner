"""Section 3 (software versions): the same findings, body and appendix as the Bash version — programs in a bin/ of the
scenario's own (version output with odd lines, packages from dpkg -S), pip and npm packages, snap and flatpak; and
programs start in "/", with GOTOOLCHAIN=local (tests/test_software.sh)."""
from __future__ import annotations

import os
import random
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib import section  # noqa: E402
from tests.sectionref import Scenario, Scenarios  # noqa: E402

software = section("03-software")
FAKED = ("dpkg", "dpkg-query", "snap", "flatpak")
# Bash: command -v looks only in the scenario's bin/, and pip and npm packages are read under SYSROOT
PATCH = "; ".join([r's#command -v "\$name"#PATH="$S/bin" command -v "$name"#',
                   r"s#(/usr/(local/)?lib/(python3|node_modules))#$SYSROOT\1#g"])

OUTPUTS = [
    "PHP 8.3.6 (cli) (built: Apr 15 2024)\nCopyright (c) The PHP Group\n", "nginx version: nginx/1.24.0\n",
    "usage: x\n   Version 2.3 (build 7)\n", "no version\n", "", "\\t  " + "ł" * 60 + " 1.2\n", "v1.2\\r\n",
    "\\343\\200\\200 3.4 wide\n", "x\\n\\351 1.2 bad\\n 5.6 ok\n", "a\\0000b 1.2\n", "```1.0\n", "[x](y) 1.2 <b>\n",
    "1.2|3.4\n",
]


def program(s: Scenario, name: str, out: str, rc: int = 0, stderr: bool = False) -> Path:
    """A program that prints OUT (printf format: \\NNN octal) on stdout, or on stderr."""
    return s.program(name, f"printf '{out.replace(chr(39), '')}'{' >&2' if stderr else ''}\nexit {rc}\n")


def random_scenario(r: random.Random, s: Scenario) -> None:
    (s.d / "bin").mkdir()   # command -v looks only there, also when it is empty
    names = [e.split("|")[0] for e in software.PROGRAMS if e.split("|")[0] not in FAKED]
    for name in r.sample(names, r.randint(0, 8)):
        f = program(s, name, r.choice(OUTPUTS), rc=r.choice([0, 0, 1]), stderr=r.random() < 0.3)
        x = r.random()
        if x < 0.1:
            f.chmod(0o644)                                        # not executable: not found
        elif x < 0.2:
            real = s.d / "bin" / "real" / (name + "-real")        # a link: readlink -f
            real.parent.mkdir(exist_ok=True)
            os.replace(f, real)
            os.symlink(real, f)
            f = real
        if r.random() < 0.7:
            s.command(["dpkg", "-S", str(f)], r.choice(["pkg-a: " + str(f) + "\n", "diversion by x from: y\n",
                                                       "a, b: y\n", "noColon\n", "x:y:z\n", "\n"]),
                      rc=r.choice([0, 0, 1]))
        if r.random() < 0.5:
            s.command(["dpkg", "-S", str(f.resolve())], "pkg-b: y\n")
        for p in ("pkg-a", "pkg-b", "noColon", "x", ""):
            if r.random() < 0.5:
                s.command(["dpkg-query", "-W", "-f=${Version}", p], r.choice(["1.2-3", "", "1.0\n\n", "a b"]))
    if r.random() < 0.2 and not os.path.lexists(s.d / "bin" / "go"):
        (s.d / "bin" / "go").mkdir(parents=True)                       # a directory: not a program
    s.has("dpkg-query", r.random() < 0.8)
    files = {}
    for _ in range(r.randint(0, 4)):
        py = r.choice(["python3.12", "python3", "python3.11", "python2.7", "python3.x"])
        name = r.choice(["requests-2.31.0", "a b-1", "x\ny-1", "\udce9-1", "```-1", "-n-1", ".hidden-1", "z-1"])
        files[f"/usr/local/lib/{py}/dist-packages/{name}.dist-info/METADATA"] = ""
    if r.random() < 0.1:
        files["/usr/local/lib/python3.12/dist-packages/file.dist-info"] = ""
    for _ in range(r.randint(0, 4)):
        d = r.choice(["/usr/local/lib/node_modules", "/usr/lib/node_modules"])
        name = r.choice(["pm2", "@scope/pkg", "@scope", "npm", "a b", "\udce9x", "```", "@a-b/c", "@a/c", ".hidden"])
        files[f"{d}/{name}/package.json"] = r.choice([
            '{\n  "name": "x",\n  "version": "5.3.0",\n}\n', '{"version": "1.0"}', '  "version" : "1"\n', "",
            '\t"version":\t"2.0" trailing\n"version": "3.0"\n', '"version": "a\udce9b"\n', '"version": ""\n',
            '"version": "-n"\n'])
    s.root(files)
    if r.random() < 0.3:
        s.has("snap", True).command(["snap", "list"], r.choice(["Name Version Rev\ncore 16 1\nlxd 5.0 2\n", "", "\n",
                                                                "Name\n", "```\n"]))
    else:
        s.has("snap", False)
    if r.random() < 0.3:
        s.has("flatpak", True).command(["flatpak", "list", "--columns=application,version"],
                                       r.choice(["org.x.App 1.0\n", "", "a\n\nb\n"]))
    else:
        s.has("flatpak", False)


class SameAsBash(unittest.TestCase):
    def test_scenarios(self):
        ss = Scenarios(FAKED)
        try:
            r = random.Random(3)
            for _ in range(200):
                random_scenario(r, ss.new())
            for lang in ("en", "pl"):
                for i, (s, ref) in enumerate(zip(ss.all, ss.bash("section_software", lang, patch=PATCH))):
                    with self.subTest(lang=lang, scenario=i):
                        self.assertEqual(s.python(software.section_software, lang), ref)
        finally:
            ss.close()


class SoftwareChecks(unittest.TestCase):
    def test_from_root_without_toolchain_download(self):
        """A project's go.mod where the scan was started cannot make Go download a toolchain (no network)."""
        ss = Scenarios(FAKED)
        cwd = os.getcwd()
        try:
            s = ss.new().has("dpkg-query", False).has("snap", False).has("flatpak", False)
            calls = s.d / "calls"
            s.program("go", f'echo "cwd=$(pwd -P) gotoolchain=${{GOTOOLCHAIN:-}}" >> "{calls}"\n'
                            'echo "go version go1.22.0 linux/amd64"\n')
            s.root({})
            with tempfile.TemporaryDirectory() as project:
                Path(project, "go.mod").write_text("module example.com/x\n\ngo 1.99\n")
                os.chdir(project)
                findings, body, _, _ = (x.decode() for x in s.python(software.section_software))
            self.assertIn("cwd=/ gotoolchain=local", calls.read_text())
            self.assertIn("| go | go version go1.22.0 linux/amd64 |", body)
            self.assertIn("INFO\t3. Software\tNot from apt (update manually): go", findings)
        finally:
            os.chdir(cwd)
            ss.close()


if __name__ == "__main__":
    unittest.main()
