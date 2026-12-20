"""One section in both versions on the same scenarios, for comparing byte for byte.

A scenario is a directory:
  collected/   collect-root.sh's data (none: a run without root data)
  root/        SYSROOT, the system's files (none: this machine's)
  run/KEY      what a command prints — KEY is its words joined by "_", other characters than [A-Za-z0-9._-] as "_";
  rc/KEY       … and its exit status (default 0). A command without run/KEY prints nothing and fails (1).
  has/NAME     "1" or "0": whether has NAME finds it (none: as on this machine)
The commands systemctl, getent, crontab and id are always the scenario's. Bash runs every scenario in one process.
"""
from __future__ import annotations

import os
import re
import secrets
import shutil
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union

from lib.context import DEFAULT_TIMEOUT, Context, Result
from lib.report import Report
from lib.texts import Texts
from tests.bashref import LANG_DIR, bash

FAKED = ("systemctl", "getent", "crontab", "id")
Output = Tuple[bytes, bytes, bytes]   # findings (as Bash's FINDINGS file), body, skipped
Data = Union[str, bytes]

BATCH = r'''
LANG_CODE="$1"; FN="$2"; SEP="$3"; shift 3; load_lang
[[ -n "$PATCH" ]] && eval "$(declare -f "$FN" | sed -E "$PATCH")"
fake() {
  local IFS=_ k; k="$*"; k="${k//[^A-Za-z0-9._-]/_}"
  [[ -f "$S/run/$k" ]] || return 1
  cat "$S/run/$k"; return "$(cat "$S/rc/$k" 2>/dev/null || echo 0)"
}
for c in systemctl getent crontab id; do eval "$c() { fake $c \"\$@\"; }"; done
has() { [[ -f "$S/has/$1" ]] && { [[ "$(cat "$S/has/$1")" == 1 ]]; return; }; command -v "$1" >/dev/null 2>&1; }
for S; do
  C=""; [[ -d "$S/collected" ]] && C="$S/collected"
  SYSROOT=""; [[ -d "$S/root" ]] && SYSROOT="$S/root"
  CRON_JOBS=0; reset_state; "$FN" 2>/dev/null; close_section
  cat "$FINDINGS"; printf '%s' "$SEP"; cat "$BODY"; printf '%s' "$SEP"; cat "$SKIPPED"; printf '%s' "$SEP"
done
'''


def key(cmd: Sequence[str]) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", "_".join(cmd))


def write(path: Path, data: Data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8", "surrogateescape"))


class Scenario:
    """A scenario directory, filled by its methods. Remove the whole lot with Scenarios.close()."""

    def __init__(self, d: Path):
        self.d = d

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

    # --- Python ---
    def context(self) -> Context:
        c, r = self.d / "collected", self.d / "root"
        ctx = Context(collected=c if c.is_dir() else None, sysroot=str(r) if r.is_dir() else "")
        real_has = ctx.has

        def run(cmd: Sequence[str], timeout: Optional[float] = DEFAULT_TIMEOUT,
                merge_stderr: bool = False) -> Result:
            if cmd[0] not in FAKED:
                return Context.run(ctx, cmd, timeout=timeout, merge_stderr=merge_stderr)
            f = self.d / "run" / key(cmd)
            if not f.is_file():
                return Result(1, "")
            rc = self.d / "rc" / key(cmd)
            return Result(int(rc.read_text()) if rc.is_file() else 0, f.read_bytes().decode("utf-8", "surrogateescape"))

        def has(name: str) -> bool:
            h = self.d / "has" / name
            return h.read_text() == "1" if h.is_file() else (name in FAKED or real_has(name))

        ctx.run = run          # type: ignore[method-assign]
        ctx.has = has          # type: ignore[method-assign]
        return ctx

    def python(self, section: Callable[[Report, Context], None], lang: str = "en") -> Output:
        r = Report(Texts(LANG_DIR, lang))
        section(r, self.context())
        r.close_section()
        enc = lambda s: s.encode("utf-8", "surrogateescape")   # noqa: E731
        return (enc("".join(f"{f.level}\t{f.section}\t{f.text}\n" for f in r.findings)),
                enc("".join(line + "\n" for line in r.body)), enc("".join(s + "\n" for s in r.skipped_list)))


class Scenarios:
    """Scenario directories under one temporary directory."""

    def __init__(self) -> None:
        self.top = Path(tempfile.mkdtemp())
        self.all: List[Scenario] = []

    def new(self) -> Scenario:
        d = self.top / str(len(self.all))
        d.mkdir()
        s = Scenario(d)
        self.all.append(s)
        return s

    def close(self) -> None:
        shutil.rmtree(self.top, ignore_errors=True)

    def bash(self, fn: str, lang: str = "en", patch: str = "", scenarios: Optional[List[Scenario]] = None
             ) -> List[Output]:
        """Bash's FN on each scenario. PATCH: a sed -E script for FN's text, e.g. to read /etc under SYSROOT."""
        todo = self.all if scenarios is None else scenarios
        sep = ("\x1e" + secrets.token_hex(8) + "\x1e").encode()
        jobs = max(1, min(8, os.cpu_count() or 1, len(todo) // 20))

        def one(chunk: List[Scenario]) -> List[Output]:
            out = bash(BATCH, lang, fn, sep.decode(), *(str(s.d) for s in chunk), env_extra={"PATCH": patch},
                       timeout=600)
            parts = out.split(sep)[:-1]
            assert len(parts) == 3 * len(chunk), (len(parts), len(chunk))
            return [(parts[3 * i], parts[3 * i + 1], parts[3 * i + 2]) for i in range(len(chunk))]

        chunks = [todo[i::jobs] for i in range(jobs)]   # every jobs-th: each chunk gets a share of every kind
        with ThreadPoolExecutor(jobs) as pool:
            done = list(pool.map(one, chunks))
        result: List[Output] = [None] * len(todo)   # type: ignore[list-item]
        for i, outs in enumerate(done):
            result[i::jobs] = outs
        return result
