#!/usr/bin/env python3
"""srvsscanner — server inventory & security report (Ubuntu/Debian), no secrets (see --help). Ported from the Bash
version's offline/srvsscanner.sh (v0.2.2), with the same options and the same report.

Runs as the calling user and only reads; only collect-root.sh runs as root, started with sudo (the password is asked
once). The texts come from lang/*.sh. Started as real root, it loads only files
no other account can change, and runs isolated (-I: no modules from the current directory or PYTHON* variables).
"""
# No "from __future__ import annotations" here: Python 3.6 and 3.7 must get as far as the check below.
import os
import sys

if sys.version_info < (3, 8):
    sys.stderr.write("srvsscanner needs Python 3.8 or newer; this is Python %d.%d. Install a newer python3, or use the "
                     "Bash version (git tag v0.2.2).\n" % tuple(sys.version_info[:2]))
    sys.exit(1)
# Started with sudo: stop before root loads or creates anything (as in srvsscanner.sh).
if os.geteuid() == 0 and os.environ.get("SUDO_USER", "") not in ("", "root"):
    print(f"Run it without sudo (as {os.environ['SUDO_USER']}): srvsscanner asks for the sudo password itself and "
          "runs only collect-root.sh as root.", file=sys.stderr)
    sys.exit(2)
# As root: again, isolated, without reading or writing compiled modules (__pycache__ another account could change)
if os.geteuid() == 0 and not (sys.flags.isolated and sys.flags.dont_write_bytecode and sys.pycache_prefix):
    os.execv(sys.executable, [sys.executable, "-I", "-B", "-X", "pycache_prefix=/dev/null/none",
                              os.path.abspath(__file__), *sys.argv[1:]])

import pwd  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import subprocess  # noqa: E402
import time  # noqa: E402
from dataclasses import dataclass, field  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Callable, List, Optional, TextIO, Tuple  # noqa: E402

HERE = Path(os.path.realpath(__file__)).parent
LANG_DIR = HERE / "lang"
SCANNER_NAME = "srvsscanner.py (offline)"
SEARCH_DIRS = "/var/www /srv /opt"
SBIN_DIRS = ("/usr/local/sbin", "/usr/sbin", "/sbin")


def root_trusts(path: str) -> bool:
    """As root, load only what no other account can change: the file and its directory owned by root, no write for
    the group or others."""
    f = os.path.realpath(path)
    for p in (f, os.path.dirname(f)):
        try:
            st = os.stat(p)
        except OSError:
            return False
        if st.st_uid != 0 or st.st_mode & 0o022:
            return False
    return True


def need_root_owned(path: str) -> None:
    if os.geteuid() == 0 and not root_trusts(path):
        print(f"Refusing to load {path} as root: it must be owned by root and writable only by root",
              file=sys.stderr)
        sys.exit(1)


need_root_owned(__file__)
for _f in [str(HERE / "lib")] + sorted(str(p) for p in (HERE / "lib").glob("*.py")):
    need_root_owned(_f)
sys.path.insert(0, str(HERE))

from lib import VERSION, SECTIONS, section, section_function  # noqa: E402
from lib.anon import anonymization  # noqa: E402
from lib.context import Context  # noqa: E402
from lib.html import md_to_html  # noqa: E402
from lib.report import LEVELS, Report, appendix_packages  # noqa: E402
from lib.shell import c_order, cmdsub  # noqa: E402
from lib.texts import Texts  # noqa: E402


class Exit(Exception):
    """Leave with this exit status (sys.exit, but testable)."""

    def __init__(self, code: int) -> None:
        super().__init__(code)
        self.code = code


# --- options --------------------------------------------------------------------------------------------------------

@dataclass
class Options:
    output: str = ""
    fmt: str = ""                 # md | html | both; empty: chosen by choose_format
    search_dirs: str = SEARCH_DIRS
    no_containers: bool = False
    collected: str = ""           # --from
    no_root: bool = False
    lang: str = ""                # --lang as given
    help: bool = False


def lang_code(given: str, environ: dict) -> str:
    """The report language: --lang, else the locale the scan started in; an unknown one → en."""
    code = given
    if not code:
        loc = environ.get("LC_ALL") or environ.get("LC_MESSAGES") or environ.get("LANG") or ""
        code = loc.split("_", 1)[0].split(".", 1)[0]
    if not re.fullmatch("[a-z]{2,3}", code) or not os.access(LANG_DIR / f"{code}.sh", os.R_OK):
        code = "en"
    return code


def load_lang(given: str, environ: dict, err: TextIO) -> Texts:
    code = lang_code(given, environ)
    if given and given != code:
        names = sorted((n for n in os.listdir(LANG_DIR) if not n.startswith(".")), key=c_order)
        print(f"Unknown language '{given}', using en. Available: "
              + " ".join(n[:-3] if n.endswith(".sh") else n for n in names), file=err)
    for f in {str(LANG_DIR / "en.sh"), str(LANG_DIR / f"{code}.sh")}:
        need_root_owned(f)
    return Texts(LANG_DIR, code)


def set_format(value: str) -> str:
    """md | html | both (oba) → the format, "" if none of them."""
    v = value.lower()
    return {"md": "md", "markdown": "md", "html": "html", "htm": "html", "both": "both", "oba": "both",
            "md+html": "both"}.get(v, "")


def parse_args(argv: List[str], environ: dict, err: TextIO, prog: str = "srvsscanner.py") -> Tuple[Options, Texts]:
    """The options, as parse_args in srvsscanner.sh: --lang first (the messages are in that language)."""
    o = Options()
    for a in argv:
        if a.startswith("--lang="):
            o.lang = a[len("--lang="):]
    for prev, a in zip([""] + argv, argv):
        if prev == "--lang":
            o.lang = a
    t = load_lang(o.lang, environ, err)

    def fail(key: str, *args: str) -> None:
        err.write(t(key, *args))
        raise Exit(2)

    i = 0
    while i < len(argv):
        a = argv[i]
        value = argv[i + 1] if i + 1 < len(argv) else ""
        if a in ("-o", "--output", "--wyjscie", "-f", "--format", "-d", "--dirs", "-k", "--katalogi", "--from",
                 "--lang"):
            if not value:
                fail("err_missing", a)
            if a in ("-o", "--output", "--wyjscie"):
                o.output = value
            elif a in ("-f", "--format"):
                o.fmt = set_format(value) or fail("err_format", value) or ""
            elif a in ("-d", "--dirs", "-k", "--katalogi"):
                o.search_dirs += " " + value.replace(",", " ")
            elif a == "--from":
                o.collected = value
            i += 2
        elif a.startswith("--format="):
            o.fmt = set_format(a[len("--format="):]) or fail("err_format", a[len("--format="):]) or ""
            i += 1
        elif a in ("--no-containers", "--bez-kontenerow"):
            o.no_containers = True
            i += 1
        elif a == "--no-root":
            o.no_root = True
            i += 1
        elif a.startswith("--lang="):
            i += 1
        elif a in ("-h", "--help", "--pomoc"):
            o.help = True
            return o, t
        else:
            fail("err_option", a, prog)
    return o, t


def interactive() -> bool:
    """A person at a terminal."""
    return os.isatty(0) and os.isatty(2)


def choose_format(o: Options, t: Texts, err: TextIO, ask: bool, readline: Callable[[], bytes]) -> str:
    """--format, else the extension of -o, else a question — only at a terminal (ASK). From cron, a pipe or ssh
    without -t nothing is asked: Markdown."""
    if o.fmt:
        return o.fmt
    if o.output:
        return "html" if o.output.lower().endswith((".html", ".htm")) else "md"
    if not ask:
        return "md"
    err.write(t("format_question"))
    while True:
        err.write(t("format_prompt"))
        err.flush()
        line = readline()
        if not line.endswith(b"\n"):   # end of input (Ctrl+D): as Enter
            err.write("\n")
            return "md"
        a = "".join(line.decode("utf-8", "surrogateescape").split()).lower()
        if a in ("", "1", "md"):
            return "md"
        if a in ("2", "html"):
            return "html"
        if a in ("3", "both", "oba"):
            return "both"


# --- root data ------------------------------------------------------------------------------------------------------

@dataclass
class Collected:
    path: Optional[Path] = None
    owned: bool = False           # made by this run: removed at the end


def run_collector(o: Options, t: Texts, err: TextIO) -> Collected:
    """Root data: only collect-root.sh runs as root; everything else runs as the calling user."""
    col = str(HERE / "collect-root.sh")
    if o.collected:
        if not os.path.isfile(os.path.join(o.collected, "complete")):
            err.write(t("err_from", o.collected))
            raise Exit(2)
        return Collected(Path(o.collected))
    if os.geteuid() == 0:   # real root: a start with sudo was refused at the top
        need_root_owned(col)
        p = subprocess.run(["bash", col], stdout=subprocess.PIPE)
        if p.returncode != 0:
            raise Exit(1)
        err.write(t("warn_real_root"))
        return Collected(Path(cmdsub(p.stdout.decode("utf-8", "surrogateescape"))), True)
    if o.no_root:
        return Collected()
    err.write(t("sudo_prompt"))
    err.flush()
    p = subprocess.run(["sudo", "bash", col], stdout=subprocess.PIPE)
    d = cmdsub(p.stdout.decode("utf-8", "surrogateescape"))
    if p.returncode == 0 and os.path.isfile(os.path.join(d, "complete")):
        return Collected(Path(d), True)
    err.write(t("warn_no_root"))
    return Collected()


def cleanup(c: Collected) -> None:
    if c.owned and c.path is not None and str(c.path).startswith("/tmp/srvsscanner-collect."):
        shutil.rmtree(c.path, ignore_errors=True)


# --- the report -----------------------------------------------------------------------------------------------------

def real_home() -> str:
    """The home of the account that runs the scan (the report goes there), else $HOME."""
    try:
        home = pwd.getpwuid(os.geteuid()).pw_dir
    except KeyError:
        home = ""
    return home or os.environ.get("HOME", "")


def report_files(o: Options, fmt: str, t: Texts, host: str, now: float) -> Tuple[str, str]:
    """(Markdown file, HTML file or ""): -o, else ~/srvsscanner-reports/report-HOS-DATE.md. For "html" alone the
    Markdown is not kept: "" (the HTML page is made from it)."""
    if o.output:
        file = o.output
    else:
        d = os.path.join(real_home(), t("report_dir"))
        try:
            os.makedirs(d, exist_ok=True)
            os.chmod(d, 0o700)
        except OSError:
            pass
        stamp = time.strftime("%Y-%m-%d-%H%M", time.localtime(now))
        file = os.path.join(d, f"{t('report_prefix')}-{host[:3]}-{stamp}.md")
    if fmt == "html":
        return "", file if o.output else (file[:-3] if file.endswith(".md") else file) + ".html"
    if fmt == "both":
        b = file[:file.rfind(".")] if re.search(r"\.(md|html?)$", file.lower()) else file
        return b + ".md", b + ".html"
    return file, ""


def write_private(path: str, text: str) -> bool:
    """TEXT to PATH (mode 600), through PATH.tmp: never a half-written report under the real name."""
    tmp = path + ".tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
            f.write(text)
        os.replace(tmp, path)
        os.chmod(path, 0o600)
        return True
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return False


@dataclass
class Scan:
    """What main needs besides the options; the tests replace parts of it."""
    environ: dict = field(default_factory=lambda: dict(os.environ))
    err: TextIO = sys.stderr
    out: TextIO = sys.stdout
    ask: Callable[[], bool] = interactive
    readline: Callable[[], bytes] = sys.stdin.buffer.readline
    host: str = ""
    sections: Optional[List[str]] = None   # default: all, in the report's order


def with_sbin(path: str) -> str:
    """Debian's default PATH for normal users has no sbin directories (sysctl, nginx, iptables…): added at the end."""
    dirs = path.split(":")
    return ":".join(dirs + [d for d in SBIN_DIRS if d not in dirs])


def main(argv: List[str], scan: Optional[Scan] = None) -> int:
    s = scan or Scan()
    if scan is None:
        os.umask(0o077)
        for stream in (sys.stdout, sys.stderr):   # UTF-8 whatever the locale, as the Bash version writes
            stream.reconfigure(encoding="utf-8", errors="surrogateescape")   # type: ignore[attr-defined]
        os.environ["PATH"] = with_sbin(os.environ.get("PATH", "/usr/bin:/bin"))
    try:
        o, t = parse_args(argv, s.environ, s.err, sys.argv[0] if scan is None else "srvsscanner.py")
        if o.help:
            s.out.write(t("usage"))
            return 0
        fmt = choose_format(o, t, s.err, s.ask(), s.readline)   # before the sudo password: then the scan needs nobody
        start = time.time()
        c = run_collector(o, t, s.err)
        try:
            return scan_and_report(o, fmt, t, c, s, start)
        finally:
            cleanup(c)
    except Exit as e:
        return e.code


def scan_and_report(o: Options, fmt: str, t: Texts, c: Collected, s: Scan, start: float) -> int:
    host = s.host or socket.gethostname().split(".", 1)[0]
    ctx = Context(collected=c.path, host=host, search_dirs=o.search_dirs, no_containers=o.no_containers)
    mode = t("mode_full") if c.path is not None else t("mode_partial")

    def progress(line: str) -> None:
        s.err.write(f"==> {line}\n")
        s.err.flush()
    report = Report(t, progress=progress)
    progress(f"{SCANNER_NAME} {VERSION} — {mode}")
    section("05-network").detect_ssh_ports(ctx)
    ctx.ask_shares()   # before anything touches a network share that may not answer
    for name in s.sections if s.sections is not None else SECTIONS:
        section_function(name)(report, ctx)
    appendix_packages(report, ctx)
    secs = int(time.time() - start)

    mdf, htmlf = report_files(o, fmt, t, host, time.time())
    text, summary = report.build(host=host, scanner=f"{SCANNER_NAME} {VERSION}", full=c.path is not None,
                                 seconds=secs, notice=t("report_notice"), anon=anonymization(ctx, host))
    files = [(mdf, lambda: text), (htmlf, lambda: md_to_html(   # the HTML page: made from the finished Markdown
        text, t, {lv: report.count(lv) for lv in LEVELS}, bool(report.skipped_list), c.path is None))]
    for path, content in files:
        if path and not write_private(path, content()):
            s.err.write(t("err_write", path))   # never "Report: …" for a file that is not there
            return 1
    counts = ", ".join(f"{t('lvl_' + lv)}: {report.count(lv)}" for lv in LEVELS)
    s.err.write("\n" + f"{t('done_fmt', str(secs))} — {counts}\n" + "".join(x + "\n" for x in summary))
    if mdf:
        s.err.write(t("report_path", mdf) + "\n")
    if htmlf:
        s.err.write(t("report_path", htmlf) + "\n")
    if c.path is None:
        s.err.write(t("partial_hint"))
    s.err.write(t("delete_hint"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
