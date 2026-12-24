"""The reference results, saved: the tests compare with them, without Bash. Saved from the Bash version (v0.2.2);
since then, where the report is meant to change, from the Python version (update).

Each call to the reference (bash() in bashref.py, the old scanner in test_cli.py) is saved under its test and its
inputs, in tests/golden/MODULE.json.xz. The names of temporary directories (made anew each run) are replaced by
placeholders, in the inputs and in what was saved, and put back for the run that reads it.

SRVS_GOLDEN=check   (the default without SRVS_BASH_ROOT) read the saved results, never run Bash;
SRVS_GOLDEN=record  run the reference and save what it gives: the Bash version in $SRVS_BASH_ROOT, a checkout of tag
                    v0.2.2 (git worktree add ../srvsscanner-bash v0.2.2), changed where the report is meant to change;
SRVS_GOLDEN=live    run the reference and compare, save nothing;
SRVS_GOLDEN=update  save what the Python version gives now, where the test has it to give (the scenarios of the
                    sections, the package appendix, the HTML page); any other call is read as in check mode. For a
                    change made on purpose: the tests then pass, and what changed is in git diff (see text below).

What changed, readable: python3 tests/golden.py text FILE prints a saved file as text. For git diff, once:
  git config diff.golden.textconv "python3 tests/golden.py text"   (.gitattributes names the files)

Recorded with the time and the test data fixed (tests/sectionref.py: NOW), so the saved results hold on any day.
The account that records: one whose name and group are words of their own (not "users"), as they become
placeholders wherever they stand; its home directory never shows up.
"""
from __future__ import annotations

import atexit
import base64
import grp
import hashlib
import json
import lzma
import os
import pwd
import re
import sys
import tempfile
import threading
import unittest
from collections import defaultdict
from pathlib import Path
from types import FrameType
from typing import Callable, Dict, List, Optional, Sequence, Union

DIR = Path(__file__).resolve().parent / "golden"
_TMP = re.compile(re.escape(os.fsencode(tempfile.gettempdir())) + rb"/[A-Za-z0-9_.-]+")
# The files the tests make belong to the account that runs them: its name, its group and the group's number are in the
# report ("user:group", "readable by group G (GID)"). Saved as placeholders, filled in with this machine's.
USER = os.fsencode(pwd.getpwuid(os.geteuid()).pw_name)
GROUP = os.fsencode(grp.getgrgid(os.getegid()).gr_name)
GID = str(os.getegid()).encode()
HOME = os.fsencode(os.path.expanduser("~"))


def _name(n: bytes, after: bytes = b"") -> "re.Pattern[bytes]":
    return re.compile(rb"(?<![A-Za-z0-9_.@-])" + re.escape(n) + after + rb"(?![A-Za-z0-9_.@-])")


def _hide_owner(p: bytes) -> bytes:
    p = _name(USER, b":").sub(b"@@USER@@:", p)
    p = _name(GROUP).sub(b"@@GROUP@@", p)
    p = p.replace(b"@@GROUP@@ (" + GID + b")", b"@@GROUP@@ (@@GID@@)")
    for private in (USER, HOME):   # nothing about this machine's account may stay in what is saved (and published)
        if private in p:
            i = p.index(private)
            raise RuntimeError(f"golden: {private!r} left in a saved result: {p[max(0, i - 80):i + 80]!r}")
    return p


def _show_owner(p: bytes) -> bytes:
    return p.replace(b"@@USER@@", USER).replace(b"@@GROUP@@", GROUP).replace(b"@@GID@@", GID)
Data = Union[str, bytes]


class Missing(AssertionError):
    pass


def mode(bash_present: bool) -> str:
    m = os.environ.get("SRVS_GOLDEN", "")
    if m not in ("", "record", "check", "live", "update"):
        raise SystemExit(f"SRVS_GOLDEN={m}: record, check, live or update")
    return m or ("live" if bash_present else "check")


def _b(x: Data) -> bytes:
    return x if isinstance(x, bytes) else os.fsencode(x)


def _test_id() -> str:
    """The running test (TestCase.id()), from the call stack — of the main thread when called from a worker."""
    frames = [sys._getframe(2)]
    main = sys._current_frames().get(threading.main_thread().ident)
    if main is not None and threading.current_thread() is not threading.main_thread():
        frames.append(main)
    for frame in frames:
        fallback = ""
        f: Optional[FrameType] = frame
        while f is not None:
            me = f.f_locals.get("self")
            if isinstance(me, unittest.TestCase):
                return me.id()
            mod = f.f_globals.get("__name__", "")
            if mod.startswith("tests.test_"):
                fallback = f"{mod}.{f.f_code.co_name}"
            f = f.f_back
        if fallback:
            return fallback
    raise RuntimeError("golden: called outside a test")


class Store:
    def __init__(self) -> None:
        self.loaded: Dict[str, Dict[str, Dict[str, List[List[str]]]]] = {}
        self.recorded: Dict[str, Dict[str, Dict[str, List[List[str]]]]] = defaultdict(dict)
        self.taken: Dict[tuple, int] = defaultdict(int)
        self.by_call = False   # update: replace the calls made now, keep the rest of each test
        atexit.register(self.save)

    def module(self, name: str) -> Dict[str, Dict[str, List[List[str]]]]:
        if name not in self.loaded:
            f = DIR / f"{name}.json.xz"
            self.loaded[name] = json.loads(lzma.decompress(f.read_bytes())) if f.is_file() else {}
        return self.loaded[name]

    def save(self) -> None:
        for name, tests in self.recorded.items():
            data = dict(self.module(name))
            for tid, calls in tests.items():   # the tests run now replace their old results; the others stay
                data[tid] = {**data.get(tid, {}), **calls} if self.by_call else calls
            DIR.mkdir(exist_ok=True)
            text = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
            tmp = DIR / f".{name}.json.xz.tmp"
            tmp.write_bytes(lzma.compress(text, preset=9 | lzma.PRESET_EXTREME))
            tmp.replace(DIR / f"{name}.json.xz")


STORE = Store()
LOCK = threading.Lock()


def reference(how: str, inputs: Sequence[Data], run: Callable[[], List[bytes]],
              python: Optional[Callable[[], List[bytes]]] = None) -> List[bytes]:
    """What the reference gives for INPUTS: RUN() in record and live mode (record also saves it), the saved result in
    check mode. PYTHON: what the Python version gives for the same call, saved in its place in update mode."""
    if how == "live":
        return run()
    raw = [_b(x) for x in inputs]
    roots: List[bytes] = []
    for x in raw:
        for m in _TMP.finditer(x):
            if m.group(0) not in roots:
                roots.append(m.group(0))
    token = {r: b"@@TMP%d@@" % i for i, r in enumerate(roots)}
    norm = [_TMP.sub(lambda m: token.get(m.group(0), m.group(0)), x) for x in raw]
    key = hashlib.sha256(b"\0".join(hashlib.sha256(x).digest() for x in norm)).hexdigest()[:32]
    tid = _test_id()
    module = tid.split(".")[1]
    if how == "update":
        STORE.by_call = True
    if how == "check" or (how == "update" and python is None):
        with LOCK:
            n = STORE.taken[(tid, key)]
            STORE.taken[(tid, key)] += 1
        saved = STORE.module(module).get(tid, {}).get(key, [])
        if n >= len(saved):
            raise Missing(f"no saved result for this call in {tid} ({key}): its inputs changed? "
                          "record again with SRVS_GOLDEN=record (see tests/golden.py)")
        if how == "update":   # kept as it is: a test's calls are saved together
            with LOCK:
                STORE.recorded[module].setdefault(tid, {}).setdefault(key, []).append(saved[n])
        back = {v: k for k, v in token.items()}
        return [re.sub(rb"@@TMP[0-9]+@@", lambda m: back.get(m.group(0), m.group(0)), _show_owner(base64.b64decode(p)))
                for p in saved[n]]
    out = python() if how == "update" and python is not None else run()
    if how in ("record", "update"):
        parts = [_hide_owner(_TMP.sub(lambda m: token.get(m.group(0), m.group(0)), p)) for p in out]
        with LOCK:
            STORE.recorded[module].setdefault(tid, {}).setdefault(key, []).append(
                [base64.b64encode(p).decode() for p in parts])
    return out


def as_text(path: str) -> str:
    """A saved file as text, a line per line of each saved output: for reading, and for git diff (textconv)."""
    data = json.loads(lzma.decompress(Path(path).read_bytes()))
    out: List[str] = []
    for tid in sorted(data):
        for key in sorted(data[tid]):
            for n, parts in enumerate(data[tid][key]):
                for i, p in enumerate(parts):
                    out.append(f"=== {tid} {key} #{n} part {i}")
                    out.extend(base64.b64decode(p).decode("utf-8", "backslashreplace").split("\n"))
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "text":
        raise SystemExit("usage: python3 tests/golden.py text FILE")
    sys.stdout.write(as_text(sys.argv[2]))
