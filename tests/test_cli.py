"""srvsscanner.py itself, against offline/srvsscanner.sh: options and their errors, --help, the report language, the
format question, where the report goes, the package appendix — and starting as root or with sudo (root simulated with
a user namespace, unshare -r: our files look like root's there, nothing really runs as root)."""
from __future__ import annotations

import io
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import srvsscanner as cli  # noqa: E402
from lib.context import Context, Result  # noqa: E402
from lib.report import Report, appendix_packages  # noqa: E402
from lib.texts import Texts  # noqa: E402
from tests import golden  # noqa: E402
from tests.bashref import BASH_ROOT, GNU, LANG_DIR, MODE, REPO, bash  # noqa: E402

PY = REPO / "srvsscanner.py"
SH = BASH_ROOT / "offline" / "srvsscanner.sh"   # the reference, while it is recorded (tests/golden.py)


def env(**extra: str) -> Dict[str, str]:
    e = {"PATH": ":".join([*([GNU] if GNU else []), os.environ.get("PATH", "/usr/bin:/bin")]),
         "HOME": os.environ.get("HOME", "/")}
    e.update(extra)
    return e


def run(cmd: List[str], e: Dict[str, str], cwd: str) -> Tuple[int, bytes, bytes]:
    p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, env=e, cwd=cwd, timeout=60, check=False)
    err = b"".join(x for x in p.stderr.splitlines(keepends=True) if not x.startswith(b"bash: warning: setlocale"))
    return p.returncode, p.stdout, err   # (bash's own warning about a locale that is not installed)


TOKENS = ["-o", "r.md", "--output", "--wyjscie", "-f", "--format", "md", "HTML", "oba", "pdf", "--format=",
          "--format=Both",
          "--format=x", "-d", "/srv/a,/b", "--dirs", "-k", "--katalogi", "--no-containers", "--bez-kontenerow",
          "--from", "--no-root", "--lang", "pl", "en", "xx", "--lang=pl", "--lang=", "--lang=de", "-x", "", "-",
          "--pomoc", "ą"]
ENDS = [["--help"], ["-h"], ["--zzz"], ["-o"], ["--lang"], ["--from"], ["--format"], ["--pomoc"]]
LOCALES = [{}, {"LANG": "pl_PL.UTF-8"}, {"LC_ALL": "pl_PL"}, {"LANG": "C"}, {"LANG": "de_DE.UTF-8"},
           {"LC_MESSAGES": "pl", "LANG": "en_US"}, {"LC_ALL": "", "LANG": "pl_PL.UTF-8"}, {"LANG": "PL"}]


class Options(unittest.TestCase):
    def test_as_bash(self):
        """Exit status, stdout and stderr of both, on options that end before a scan: the last option always gets
        read as one (--no-root before it is either a value or an option), and it ends the run. In case one does not:
        a home and a directory of their own, and a sudo that only fails."""
        r = random.Random(3)
        cases = [(ENDS[i % len(ENDS)], LOCALES[i % len(LOCALES)]) for i in range(16)]
        for _ in range(60):
            cases.append(([r.choice(TOKENS) for _ in range(r.randint(0, 5))] + r.choice(ENDS), r.choice(LOCALES)))
        w = Path(tempfile.mkdtemp())
        try:
            (w / "bin").mkdir()
            (w / "bin/sudo").write_text("#!/bin/sh\nexit 1\n")
            (w / "bin/sudo").chmod(0o755)
            for argv, loc in cases:
                argv = argv[:-1] + ["--no-root"] + argv[-1:] if len(argv) > 1 else argv
                with self.subTest(argv=argv, env=loc):
                    e = env(**loc)
                    e.update(HOME=str(w), PATH=f"{w}/bin:{e['PATH']}")
                    def old() -> List[bytes]:
                        rc, out, err = run(["bash", str(SH), *argv], e, str(w))
                        return [b"%d" % rc, out, err.replace(bytes(SH), b"PROG")]
                    rc_sh, out_sh, err_sh = golden.reference(MODE, ["cli", str(w), *argv, "\0env",
                                                                    *(f"{k}={v}" for k, v in sorted(loc.items()))], old)
                    rc_py, out_py, err_py = run([sys.executable, str(PY), *argv], e, str(w))
                    self.assertEqual((rc_py, out_py, err_py.replace(bytes(PY), b"PROG")), (int(rc_sh), out_sh, err_sh))
                    self.assertIn(rc_py, (0, 2))
                    self.assertEqual(sorted(os.listdir(w)), ["bin"], "a scan ran")
        finally:
            shutil.rmtree(w)

    def test_parsed(self):
        err = io.StringIO()
        o, t = cli.parse_args(["--format", "oba", "-d", "/a,/b", "--no-containers", "--from", "/x", "--no-root",
                               "--lang=pl"], {}, err)
        self.assertEqual((o.fmt, o.search_dirs, o.no_containers, o.collected, o.no_root, t.code),
                         ("both", "/var/www /srv /opt /a /b", True, "/x", True, "pl"))
        self.assertEqual(cli.parse_args(["--format=HTML"], {}, err)[0].fmt, "html")
        self.assertEqual(cli.parse_args(["-f", "md"], {}, err)[0].fmt, "md")
        self.assertEqual(err.getvalue(), "")

    def test_path(self):
        self.assertEqual(cli.with_sbin("/usr/local/bin:/usr/bin:/bin"),
                         "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin")
        self.assertEqual(cli.with_sbin("/usr/sbin:/usr/bin:/bin"), "/usr/sbin:/usr/bin:/bin:/usr/local/sbin:/sbin")


# choose_format in Bash, with the terminal check replaced; each case a directory: answers, output, terminal (0 = yes),
# lang → the format, then what it asked
FMT = r'''for d; do OUTPUT="$(cat "$d/output")"; t="$(cat "$d/term")"; LANG_CODE="$(cat "$d/lang")"; FORMAT=""
load_lang; interactive() { return "$t"; }
choose_format < "$d/answers" 2> "$TMPD/q"; printf '%s\036' "$FORMAT"; cat "$TMPD/q"; printf '\037'; done'''


class Format(unittest.TestCase):
    def test_as_bash(self):
        answers = [b"2\n", b"\n", b"3\n", b"x\n9\n 2 \n", b"", b"html\n", b"  OBA \n", b"1", b"\xff\n2\n", b"Md\n",
                   b"\xe2\x80\x83 3\n", b"both\nx\n"]
        cases = [(a, output, term, lang) for lang in ("en", "pl") for a in answers
                 for output in ("", "r.HTML", "r.md", "x.htm") for term in (0, 1)]
        tmp = Path(tempfile.mkdtemp())
        try:
            for i, (a, output, term, lang) in enumerate(cases):
                (tmp / str(i)).mkdir()
                for name, data in (("answers", a), ("output", output.encode()), ("term", str(term).encode()),
                                   ("lang", lang.encode())):
                    (tmp / str(i) / name).write_bytes(data)
            refs = bash(FMT, *(str(tmp / str(i)) for i in range(len(cases)))).split(b"\x1f")[:-1]
        finally:
            shutil.rmtree(tmp)
        self.assertEqual(len(refs), len(cases))
        for (a, output, term, lang), sh in zip(cases, refs):
            with self.subTest(answer=a, output=output, terminal=term, lang=lang):
                err = io.StringIO()
                got = cli.choose_format(cli.Options(output=output), Texts(LANG_DIR, lang), err, term == 0,
                                        io.BytesIO(a).readline)
                self.assertEqual(got.encode() + b"\x1e" + err.getvalue().encode("utf-8", "surrogateescape"), sh)

    def test_report_files(self):
        t = Texts(LANG_DIR, "en")
        home = tempfile.mkdtemp()
        try:
            old = cli.real_home
            cli.real_home = lambda: home   # type: ignore[assignment]
            now = 1_700_000_000
            stamp = __import__("time").strftime("%Y-%m-%d-%H%M", __import__("time").localtime(now))
            d = f"{home}/srvsscanner-reports"
            cases = {("", "md"): (f"{d}/report-web-{stamp}.md", ""),
                     ("", "html"): ("", f"{d}/report-web-{stamp}.html"),
                     ("", "both"): (f"{d}/report-web-{stamp}.md", f"{d}/report-web-{stamp}.html"),
                     ("x.MD", "both"): ("x.md", "x.html"), ("x.HTM", "both"): ("x.md", "x.html"),
                     ("x", "both"): ("x.md", "x.html"), ("a.b/x.txt", "both"): ("a.b/x.txt.md", "a.b/x.txt.html"),
                     ("x.html", "html"): ("", "x.html"), ("x.md", "md"): ("x.md", "")}
            for (output, fmt), want in cases.items():
                with self.subTest(output=output, fmt=fmt):
                    self.assertEqual(cli.report_files(cli.Options(output=output), fmt, t, "webserver01", now), want)
            self.assertEqual(os.stat(d).st_mode & 0o777, 0o700)
        finally:
            cli.real_home = old   # type: ignore[assignment]
            shutil.rmtree(home)


# appendix_packages in Bash, dpkg-query and has replaced; each case: dpkg-query's output, then its directory holds
# os (ID, VERSION_ID, PRETTY_NAME, one per line), has (0 = yes) and lang
APPX = r'''for S; do mapfile -t os < "$S.os"; OS_ID="${os[0]}"; OS_VERSION="${os[1]}"; OS_NAME="${os[2]}"
HAS="$(cat "$S.has")"; LANG_CODE="$(cat "$S.lang")"; load_lang
has() { [[ "$1" == dpkg-query ]] && return "$HAS"; command -v "$1" >/dev/null; }
dpkg-query() { cat "$S"; }
: > "$APPENDIX"; : > "$INVENTORY"; appendix_packages; cat "$APPENDIX"; printf '\036'; cat "$INVENTORY"; printf '\037'
done'''


class OldPython(unittest.TestCase):
    """On Python 3.6 or 3.7 (Ubuntu 18.04, Debian 10) the scanner says what it needs, instead of a SyntaxError."""

    def test_parses_as_old_python(self):
        import ast
        ast.parse(PY.read_text(encoding="utf-8"), feature_version=(3, 6))

    def test_says_it_needs_newer(self):
        code = ("import sys, runpy; sys.version_info = (3, 7, 3, 'final', 0); sys.argv = [sys.argv[1], '--help']; "
                "runpy.run_path(sys.argv[0], run_name='__main__')")
        res = subprocess.run([sys.executable, "-I", "-c", code, str(PY)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 1)
        self.assertEqual(res.stdout, "")
        self.assertIn("needs Python 3.8 or newer; this is Python 3.7", res.stderr)


class Packages(unittest.TestCase):
    def python(self, data: bytes, os_id: str, version: str, name: str, has: bool, lang: str) -> bytes:
        r = Report(Texts(LANG_DIR, lang))
        ctx = Context(os_id=os_id, os_version=version, os_name=name)
        ctx.run = lambda cmd, **kw: Result(0, data.decode("utf-8", "surrogateescape"))   # type: ignore[method-assign]
        ctx.has = lambda n: has if n == "dpkg-query" else Context.has(ctx, n)   # type: ignore[method-assign]
        appendix_packages(r, ctx)
        enc = lambda s: s.encode("utf-8", "surrogateescape")   # noqa: E731
        return enc("".join(x + "\n" for x in r.appendix)) + b"\x1e" + enc("".join(x + "\n" for x in ctx.inventory))

    def test_as_bash(self):
        r = random.Random(4)
        status = ["ii ", "ii", "rc ", "iU ", "iiR", " ii ", "hi "]
        parts = ["openssl", "3.0.13-0ubuntu3", "libc6", "2.39", "", "a b", "é", "\xff", "x|y", "1:2.0~rc1", "\\n"]
        files = [b"", b"ii |a|1|a|1\n", b"ii |a|1|a|1", b"rc |a|1|a|1\n", b"ii \n\n",
                 b"ii |openssl|3.0.13|libssl3t64|3.0.13\nii |openssl|3.0.13|openssl|3.0.13\n"]
        for _ in range(150):
            lines = ["|".join([r.choice(status)] + [r.choice(parts) for _ in range(r.randint(0, 6))])
                     for _ in range(r.randint(0, 8))]
            raw = "".join(x + "\n" for x in lines).encode("latin-1", "replace") if r.random() < 0.2 else \
                "".join(x + "\n" for x in lines).encode("utf-8")
            files.append(raw)
        systems = [("ubuntu", "24.04", "Ubuntu 24.04.1 LTS"), ("ubuntu", "25.10", "Ubuntu 25.10"),
                   ("debian", "12", "Debian GNU/Linux 12 (bookworm)"), ("", "", ""), ("arch", "1", "Arch")]
        tmp = Path(tempfile.mkdtemp())
        cases = []
        try:
            for i, data in enumerate(files):
                f = tmp / str(i)
                f.write_bytes(data)
                os_id, ver, name = systems[i % len(systems)]
                has, lang = i % 9 != 4, ("pl" if i % 2 else "en")
                (tmp / f"{i}.os").write_text(f"{os_id}\n{ver}\n{name}\n")
                (tmp / f"{i}.has").write_text("0" if has else "1")
                (tmp / f"{i}.lang").write_text(lang)
                cases.append((data, os_id, ver, name, has, lang))
            refs = bash(APPX, *(str(tmp / str(i)) for i in range(len(files))),
                        python=lambda: b"".join(self.python(*c) + b"\x1f" for c in cases)).split(b"\x1f")[:-1]
        finally:
            shutil.rmtree(tmp)
        self.assertEqual(len(refs), len(cases))
        for i, (case, sh) in enumerate(zip(cases, refs)):
            with self.subTest(case=i, data=case[0]):
                self.assertEqual(self.python(*case), sh)


@unittest.skipUnless(subprocess.run(["unshare", "-r", "true"], capture_output=True).returncode == 0,
                     "user namespaces are not available here")
class AsRoot(unittest.TestCase):
    """Root simulated with unshare -r: our files are root's there."""

    def setUp(self):
        self.w = Path(tempfile.mkdtemp())
        for name in ("ok", "gw", "gwlang"):
            (self.w / name).mkdir()
            for part in ("lib", "lang"):
                shutil.copytree(REPO / part, self.w / name / part, ignore=shutil.ignore_patterns("__pycache__"))
            for part in ("srvsscanner.py", "collect-root.sh"):
                shutil.copy2(REPO / part, self.w / name / part)
            subprocess.run(["chmod", "-R", "go-w", str(self.w / name)], check=True)
        (self.w / "gw/lib/report.py").chmod(0o664)
        (self.w / "gwlang/lang/pl.sh").chmod(0o664)
        (self.w / "tmp").mkdir()
        evil = self.w / "evil"   # modules a PYTHONPATH would put first: an isolated Python never reads them
        evil.mkdir()
        for mod in ("pwd", "shutil", "socket", "subprocess"):
            (evil / f"{mod}.py").write_text(f"open({str(self.w / 'EVIL_RAN')!r}, 'w').close()\n")

    def tearDown(self):
        shutil.rmtree(self.w)

    def asroot(self, sudo_user: str, script: str, *args: str) -> Tuple[int, str]:
        e = env(LC_ALL="C", LANG="C", TMPDIR=str(self.w / "tmp"), PYTHONPATH=str(self.w / "evil"))
        if sudo_user:
            e["SUDO_USER"] = sudo_user
        p = subprocess.run(["unshare", "-r", "timeout", "20", sys.executable, str(self.w / script), *args],
                           stdin=subprocess.DEVNULL, capture_output=True, env=e, check=False)
        return p.returncode, p.stderr.decode()

    def test_root(self):
        rc, err = self.asroot("someone", "gw/srvsscanner.py", "--no-root")
        self.assertEqual(rc, 2)
        self.assertIn("Run it without sudo (as someone)", err)
        self.assertNotIn("Refusing to load", err)
        self.assertEqual(os.listdir(self.w / "tmp"), [])
        self.assertEqual(self.asroot("root", "ok/srvsscanner.py", "--help")[0], 0)   # SUDO_USER=root
        rc, err = self.asroot("", "ok/srvsscanner.py", "--help")
        self.assertEqual((rc, err), (0, ""))
        rc, err = self.asroot("", "gw/srvsscanner.py", "--help")
        self.assertEqual(rc, 1)
        self.assertIn(f"Refusing to load {self.w}/gw/lib/report.py as root", err)
        rc, err = self.asroot("", "gwlang/srvsscanner.py", "--lang", "pl", "--help")
        self.assertEqual(rc, 1)
        self.assertIn(f"Refusing to load {self.w}/gwlang/lang/pl.sh as root", err)
        self.assertFalse((self.w / "EVIL_RAN").exists(), "a module from PYTHONPATH was loaded as root")
        self.assertEqual([p for p in (self.w / "ok").rglob("__pycache__")], [], "compiled modules written as root")

    def test_root_trusts(self):
        code = "import sys; sys.path.insert(0, sys.argv[1]); import srvsscanner as c; print(c.root_trusts(sys.argv[2]))"
        for path, want in ((self.w / "ok/lib/report.py", "True"),
                           (self.w / "gw/lib/report.py", "False"), (Path("/etc/hostname"), "False")):
            isolated = ["-I", "-B", "-X", "pycache_prefix=/dev/null/none"]   # as srvsscanner.py runs as root
            p = subprocess.run(["unshare", "-r", sys.executable, *isolated, "-c", code,
                                str(self.w / "ok"), str(path)],
                               capture_output=True, text=True, env=env(), check=False)
            self.assertEqual(p.stdout.strip(), want, (path, p.stderr))


if __name__ == "__main__":
    unittest.main()
