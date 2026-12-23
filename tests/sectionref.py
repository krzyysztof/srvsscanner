"""One section in both versions on the same scenarios, for comparing byte for byte.

A scenario is a directory:
  collected/   collect-root.sh's data (none: a run without root data)
  root/        SYSROOT, the system's files (none: this machine's)
  run/KEY      what a command prints — KEY is its words joined by "_", other characters than [A-Za-z0-9._-] as "_"
               (over 200 characters: the first 100, "_" and the MD5 of the whole);
  rc/KEY       … and its exit status (default 0). A command without run/KEY prints nothing and fails (1).
  has/NAME     "1" or "0": whether has NAME finds it (none: as on this machine)
  bin/         programs that command -v finds (only these; none: as on this machine)
  detect_ssh   (a file) detect_ssh_ports before the section, as main does (it copies sshd.txt for section 6)
  ask_shares   (a file) ask the network shares before the section, as main does (df must be one of the commands)
  no_containers (a file) as --no-containers
  search_dirs  (a file) SEARCH_DIRS, the directories section 12 searches (none: the default)
  webroots     (a file) the web roots section 10 found, one per line (for section 12)
  dead_shares  (a file) network shares that did not answer, one per line
The commands systemctl, getent, crontab and id are always the scenario's, and those a test adds (Scenarios(faked=…)).
t (the time limit) runs them without one: a time limit that ran out is rc/KEY 124. Bash runs the scenarios in a few
processes; both versions get the same time (NOW) and host name.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union

from lib import section as lib_section
from lib.context import DEFAULT_TIMEOUT, Context, Result, command_v
from lib.report import Report
from lib.texts import Texts
from tests.bashref import GNU, LANG_DIR, bash

FAKED = ("systemctl", "getent", "crontab", "id")
NOW = 1797854400                        # one time for both versions, fixed: 2026-12-21 12:00 UTC (saved results)
HOST = "testhost"
Output = Tuple[bytes, bytes, bytes, bytes, bytes, bytes, bytes]
# findings (as Bash's FINDINGS file), body, skipped, appendix, domains to shorten (DOMAINS), web roots (WEBROOTS),
# package inventory (INVENTORY)
PARTS = 7
Data = Union[str, bytes]

BATCH = r'''
LANG_CODE="$1"; FN="$2"; SEP="$3"; shift 3; load_lang
NOW="$FIXED_NOW"; HOST="$FIXED_HOST"; DEFAULT_DIRS="$SEARCH_DIRS"
t() { shift; "$@" < /dev/null; }   # the scenario's commands are functions, which timeout cannot run
# sysglob PATTERN: the files PATTERN finds under SYSROOT, as G=(…) without SYSROOT (for PATCH)
sysglob() { local p; G=(); for p in "$SYSROOT"$1; do G+=("${p#"$SYSROOT"}"); done; }
[[ -n "$PATCH" ]] && for f in "$FN" $PATCH_ALSO; do eval "$(declare -f "$f" | sed -E "$PATCH")"; done
fake() {
  local IFS=_ k; k="$*"; k="${k//[^A-Za-z0-9._-]/_}"
  ((${#k} > 200)) && k="${k:0:100}_$(printf '%s' "$k" | md5sum | cut -c1-32)"
  [[ -f "$S/run/$k" ]] || return 1
  cat "$S/run/$k"; return "$(cat "$S/rc/$k" 2>/dev/null || echo 0)"
}
for c in $FAKED; do eval "$c() { fake $c \"\$@\"; }"; done
has() { [[ -f "$S/has/$1" ]] && { [[ "$(cat "$S/has/$1")" == 1 ]]; return; }; command -v "$1" >/dev/null 2>&1; }
for S; do
  C=""; [[ -d "$S/collected" ]] && C="$S/collected"
  SYSROOT=""; [[ -d "$S/root" ]] && SYSROOT="$S/root"
  OS_ID=""; OS_VERSION=""; OS_NAME=""; OS_CODENAME=""
  CRON_JOBS=0; reset_state; : > "$APPENDIX"; : > "$DOMAINS"; : > "$INVENTORY"; WEBROOTS=()
  rm -f "$TMPD/sshd.txt" "$TMPD/nginx.txt"; MY_N=0; NO_CONTAINERS=0; [[ -f "$S/no_containers" ]] && NO_CONTAINERS=1
  ROOTS=(); GROUP_PRIVATE=(); SEARCH_DIRS="$DEFAULT_DIRS"
  [[ -f "$S/search_dirs" ]] && SEARCH_DIRS="$(cat "$S/search_dirs")"
  [[ -f "$S/webroots" ]] && mapfile -t WEBROOTS < "$S/webroots"
  [[ -f "$S/dead_shares" ]] && mapfile -t DEAD_SHARES < "$S/dead_shares"
  [[ -f "$S/detect_ssh" ]] && detect_ssh_ports; [[ -f "$S/ask_shares" ]] && ask_shares
  "$FN" 2>/dev/null; close_section
  cat "$FINDINGS"; printf '%s' "$SEP"; cat "$BODY"; printf '%s' "$SEP"; cat "$SKIPPED"; printf '%s' "$SEP"
  cat "$APPENDIX"; printf '%s' "$SEP"; cat "$DOMAINS"; printf '%s' "$SEP"
  for w in "${WEBROOTS[@]}"; do printf '%s\n' "$w"; done; printf '%s' "$SEP"; cat "$INVENTORY"; printf '%s' "$SEP"
done
'''


def key(cmd: Sequence[str]) -> str:
    k = re.sub(r"[^A-Za-z0-9._-]", "_", "_".join(cmd))
    return k if len(k) <= 200 else k[:100] + "_" + hashlib.md5(k.encode()).hexdigest()


def write(path: Path, data: Data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8", "surrogateescape"))


class Scenario:
    """A scenario directory, filled by its methods. Remove the whole lot with Scenarios.close()."""

    def __init__(self, d: Path, faked: Sequence[str] = FAKED):
        self.d = d
        self.faked = tuple(faked)

    def command(self, cmd: Sequence[str], out: Data = "", rc: int = 0) -> "Scenario":
        write(self.d / "run" / key(cmd), out)
        if rc:
            write(self.d / "rc" / key(cmd), str(rc))
        return self

    def has(self, name: str, found: bool) -> "Scenario":
        write(self.d / "has" / name, "1" if found else "0")
        return self

    def collected(self, files: Optional[Dict[str, Data]] = None) -> Path:
        c = self.d / "collected"
        c.mkdir(exist_ok=True)
        write(c / "complete", "ok\n")
        for name, data in (files or {}).items():
            write(c / name, data)
        return c

    def root(self, files: Optional[Dict[str, Data]] = None) -> Path:
        r = self.d / "root"
        r.mkdir(exist_ok=True)
        for name, data in (files or {}).items():
            write(r / name.lstrip("/"), data)
        return r

    def program(self, name: str, script: str) -> Path:
        """A program in bin/ (found by command -v): a shell script."""
        f = self.d / "bin" / name
        write(f, "#!/bin/sh\n" + script)
        f.chmod(0o755)
        return f

    # --- Python ---
    def context(self) -> Context:
        c, r = self.d / "collected", self.d / "root"
        ctx = Context(collected=c if c.is_dir() else None, sysroot=str(r) if r.is_dir() else "", now=NOW, host=HOST,
                      extra_path=[GNU] if GNU else [])
        real_has = ctx.has

        def run(cmd: Sequence[str], timeout: Optional[float] = DEFAULT_TIMEOUT, **kw) -> Result:
            if cmd[0] not in self.faked:
                return Context.run(ctx, cmd, timeout=timeout, **kw)
            f = self.d / "run" / key(cmd)
            if not f.is_file():
                return Result(1, "")
            rc = self.d / "rc" / key(cmd)
            return Result(int(rc.read_text()) if rc.is_file() else 0, f.read_bytes().decode("utf-8", "surrogateescape"))

        def has(name: str) -> bool:
            h = self.d / "has" / name
            return h.read_text() == "1" if h.is_file() else (name in self.faked or real_has(name))

        ctx.run = run          # type: ignore[method-assign]
        ctx.has = has          # type: ignore[method-assign]
        if (self.d / "bin").is_dir():
            ctx.which = lambda name: command_v(name, str(self.d / "bin"))   # type: ignore[method-assign]
        return ctx

    def python(self, section: Callable[[Report, Context], None], lang: str = "en") -> Output:
        r = Report(Texts(LANG_DIR, lang))
        ctx = self.context()
        if (self.d / "detect_ssh").is_file():
            lib_section("05-network").detect_ssh_ports(ctx)
        if (self.d / "ask_shares").is_file():
            ctx.ask_shares()
        ctx.no_containers = (self.d / "no_containers").is_file()
        for name in ("webroots", "dead_shares"):
            f = self.d / name
            if f.is_file():
                setattr(ctx, name, f.read_bytes().decode("utf-8", "surrogateescape").split("\n")[:-1])
        if (self.d / "search_dirs").is_file():
            ctx.search_dirs = (self.d / "search_dirs").read_bytes().decode("utf-8", "surrogateescape").rstrip("\n")
        here = os.getcwd()
        os.chdir(cwd(self.d.parent))
        try:
            section(r, ctx)
        finally:
            os.chdir(here)
        r.close_section()
        enc = lambda s: s.encode("utf-8", "surrogateescape")   # noqa: E731
        return (enc("".join(f"{f.level}\t{f.section}\t{f.text}\n" for f in r.findings)),
                enc("".join(line + "\n" for line in r.body)), enc("".join(s + "\n" for s in r.skipped_list)),
                enc("".join(line + "\n" for line in r.appendix)), enc("".join(d + "\n" for d in ctx.domains)),
                enc("".join(w + "\n" for w in ctx.webroots)), enc("".join(x + "\n" for x in ctx.inventory)))


PYTHON_LOCK = threading.Lock()


def python_section(fn: str) -> Callable[[Report, Context], None]:
    """The Python function FN (section_updates…) in lib/NN-*.py: the same name as in the Bash version."""
    for f in sorted((Path(__file__).resolve().parents[1] / "lib").glob("[0-9][0-9]-*.py")):
        mod = lib_section(f.stem)
        if hasattr(mod, fn):
            return getattr(mod, fn)
    raise LookupError(f"no Python {fn} in lib/")


def cwd(top: Path) -> Path:
    """The working directory of both versions: empty, the same for all scenarios under TOP — a relative directory name
    (-d, search_dirs) means the same, nothing, on every machine."""
    d = top / "cwd"
    d.mkdir(exist_ok=True)
    return d


class Scenarios:
    """Scenario directories under one temporary directory."""

    def __init__(self, faked: Sequence[str] = FAKED) -> None:
        self.top = Path(tempfile.mkdtemp())
        self.all: List[Scenario] = []
        self.faked = tuple(faked)

    def new(self) -> Scenario:
        d = self.top / str(len(self.all))
        d.mkdir()
        s = Scenario(d, self.faked)
        self.all.append(s)
        return s

    def close(self) -> None:
        shutil.rmtree(self.top, ignore_errors=True)

    def bash(self, fn: str, lang: str = "en", patch: str = "", scenarios: Optional[List[Scenario]] = None,
             also: Sequence[str] = ()) -> List[Output]:
        """Bash's FN on each scenario. PATCH: a sed -E script for FN's text, e.g. to read /etc under SYSROOT — and
        for the functions in ALSO (those FN calls)."""
        todo = self.all if scenarios is None else scenarios
        sep = b"\x1e-srvsscanner-scenario-\x1e"   # the same every run: part of what the saved results are kept under
        jobs = max(1, min(8, len(todo) // 20))   # so is the split into chunks: not by this machine's processors

        def one(chunk: List[Scenario]) -> List[Output]:
            env = {"PATCH": patch, "PATCH_ALSO": " ".join(also), "FAKED": " ".join(self.faked),
                   "FIXED_NOW": str(NOW), "FIXED_HOST": HOST}
            def python() -> bytes:   # SRVS_GOLDEN=update: the Python section of the same name, in Bash's form
                with PYTHON_LOCK:   # Scenario.python changes the working directory
                    return b"".join(part + sep for s in chunk for part in s.python(python_section(fn), lang))
            out = bash(BATCH, lang, fn, sep.decode(), *(str(s.d) for s in chunk), env_extra=env, timeout=600,
                       cwd=str(cwd(self.top)), python=python)
            parts = out.split(sep)[:-1]
            assert len(parts) == PARTS * len(chunk), (len(parts), len(chunk))
            return [tuple(parts[PARTS * i:PARTS * (i + 1)]) for i in range(len(chunk))]   # type: ignore[misc]

        chunks = [todo[i::jobs] for i in range(jobs)]   # every jobs-th: each chunk gets a share of every kind
        with ThreadPoolExecutor(max(1, min(jobs, os.cpu_count() or 1))) as pool:
            done = list(pool.map(one, chunks))
        result: List[Output] = [None] * len(todo)   # type: ignore[list-item]
        for i, outs in enumerate(done):
            result[i::jobs] = outs
        return result
