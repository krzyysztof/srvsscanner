"""Lockfiles are read in the scanner's own process (in the Bash version: a python3 child with a time limit): a named
pipe, a device or a huge file in a project directory must never hold the scan or fill the memory."""

from __future__ import annotations

import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lib import section  # noqa: E402
from lib.context import Context  # noqa: E402
from lib.report import Report  # noqa: E402
from lib.texts import Texts  # noqa: E402
from tests.bashref import LANG_DIR  # noqa: E402

proj = section("12-projects")
COMPOSER = '{"packages": [{"name": "a/b", "version": "v1.2.3"}], "packages-dev": [{"name": "c/d", "version": "2"}]}'


def in_time(test: unittest.TestCase, fn, *args, seconds: float = 10):
    """FN(*ARGS), which must return within SECONDS (a hang is the bug); a stuck thread is a daemon, left behind."""
    box = {}

    def run() -> None:
        try:
            box["ok"] = fn(*args)
        except BaseException as e:   # noqa: BLE001 - handed to the test
            box["err"] = e
    th = threading.Thread(target=run, daemon=True)
    th.start()
    th.join(seconds)
    test.assertFalse(th.is_alive(), f"{fn.__name__} still waiting after {seconds} s")
    if "err" in box:
        raise box["err"]
    return box["ok"]


class Locks(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = Path(tmp.name)

    def section(self, *files: str, lang: str = "en") -> str:
        r = Report(Texts(LANG_DIR, lang))
        found = [(f, os.lstat(f)) for f in files]
        in_time(self, proj.section_locks, r, Context(), found)
        return "\n".join(r.body)

    def test_regular(self) -> None:
        (self.d / "composer.lock").write_text(COMPOSER)
        (self.d / "composer.json").write_text('{"require": {"a/b": "^1"}}')
        self.assertEqual(proj.lock_lines(str(self.d / "composer.lock")),
                         "S|1|1\nD|a/b|v1.2.3\nA|a/b|v1.2.3|prod\nA|c/d|2|dev")

    def test_link_to_regular_is_read(self) -> None:   # as in v0.2.2
        (self.d / "real.json").write_text('{"require": {"a/b": "^1"}}')
        (self.d / "composer.json").symlink_to("real.json")
        (self.d / "composer.lock").write_text(COMPOSER)
        self.assertIn("D|a/b|v1.2.3", proj.lock_lines(str(self.d / "composer.lock")))

    def test_pipe_next_to_lockfile(self) -> None:
        """composer.json / package.json beside the lockfile is opened by name: a pipe there, or a link to one."""
        os.mkfifo(self.d / "composer.json")
        (self.d / "composer.lock").write_text(COMPOSER)
        res = in_time(self, proj.lock_lines, str(self.d / "composer.lock"))
        self.assertIn("S|1|1", res)
        self.assertNotIn("D|", res)
        os.mkfifo(self.d / "fifo")
        os.mkdir(self.d / "n")
        (self.d / "n/package.json").symlink_to("../fifo")
        (self.d / "n/package-lock.json").write_text('{"dependencies": {"x": {"version": "1"}}}')
        self.assertEqual(in_time(self, proj.lock_lines, str(self.d / "n/package-lock.json")), "S|1|0\nA|x|1|prod")

    def test_lockfile_swapped_for_pipe(self) -> None:
        """Found as a regular file, then replaced by a pipe before it is read."""
        f = self.d / "package-lock.json"
        f.write_text("{}")
        found = [(str(f), os.lstat(f))]
        f.unlink()
        os.mkfifo(f)
        r = Report(Texts(LANG_DIR, "en"))
        in_time(self, proj.section_locks, r, Context(), found)
        self.assertIn("production: 0, development: 0", "\n".join(r.body))

    def test_devices_and_directories(self) -> None:
        for target in ("/dev/zero", "/dev/null", str(self.d)):
            with self.subTest(target=target):
                with self.assertRaises(proj.NotRead):
                    in_time(self, proj.read_regular, target)
                self.assertEqual(proj._load(target), {})

    def test_too_big(self) -> None:
        f = self.d / "composer.lock"
        f.write_text(COMPOSER)
        with mock.patch.object(proj, "LOCK_MAX", len(COMPOSER) - 1):
            with self.assertRaises(proj.NotRead):
                proj.read_regular(str(f), proj.LOCK_MAX)
            self.assertIn("not read: larger than 0 MiB", self.section(str(f)))
            self.assertIn("nie odczytano: większy niż 0 MiB", self.section(str(f), lang="pl"))
        with mock.patch.object(proj, "LOCK_MAX", len(COMPOSER)):
            self.assertIn("production: 1, development: 1", self.section(str(f)))

    def test_grows_after_check(self) -> None:
        """Larger than the limit by the time it is read: the read stops at the limit, nothing of it is used."""
        f = self.d / "composer.lock"
        f.write_text(COMPOSER)
        real = os.fstat

        def small(fd: int) -> os.stat_result:
            st = real(fd)
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, st.st_uid, st.st_gid, 1,
                                   st.st_atime, st.st_mtime, st.st_ctime))
        with mock.patch.object(proj.os, "fstat", small):
            with self.assertRaises(proj.NotRead):
                proj.read_regular(str(f), 10)
        self.assertEqual(proj.read_regular(str(f), len(COMPOSER)), COMPOSER.encode())

    def test_limit_holds_real_lockfiles(self) -> None:
        self.assertGreaterEqual(proj.LOCK_MAX, 32 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
