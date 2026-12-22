"""The context: commands with a time limit, dates, network shares — the same results as the Bash version."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.context import Context, run  # noqa: E402
from lib.report import Report  # noqa: E402
from lib.texts import Texts  # noqa: E402
from tests.bashref import GNU, LANG_DIR, bash, fake_bin  # noqa: E402

NOW = 1766232000   # 2025-12-20 12:00 UTC


class CollectedTest(unittest.TestCase):
    def test_collected_files_as_bash(self):
        d = Path(tempfile.mkdtemp())
        try:
            (d / "complete").write_text("ok\n")
            (d / "ufw.txt").write_text("Status: active\n")
            (d / "empty.txt").write_text("")
            (d / "dangling.txt").symlink_to(d / "nowhere")
            (d / "certs").mkdir()
            names = ["ufw.txt", "empty.txt", "dangling.txt", "certs", "missing.txt"]
            ref = bash('C="$1"; shift; for n in "$@"; do cf "$n" && printf 1 || printf 0; done', str(d), *names)
            ctx = Context(collected=d)
            self.assertEqual("".join("1" if ctx.cf(n) else "0" for n in names), ref.decode())
            self.assertEqual((ctx.read("ufw.txt"), ctx.read("empty.txt"), ctx.read("missing.txt")),
                             ("Status: active\n", "", None))
            none = Context()
            self.assertEqual((none.has_root, none.cf("ufw.txt"), none.read("ufw.txt")), (False, False, None))
        finally:
            shutil.rmtree(d)


class RunTest(unittest.TestCase):
    def test_output_and_exit_codes(self):
        self.assertEqual(run(["sh", "-c", "echo out; echo err >&2"]), run(["sh", "-c", "echo out"]))
        self.assertEqual(run(["sh", "-c", "echo out; echo err >&2"], merge_stderr=True).out, "out\nerr\n")
        self.assertEqual(run(["sh", "-c", "exit 3"]).rc, 3)
        self.assertEqual(run(["no-such-command-srvsscanner"]).rc, 127)
        self.assertEqual(run(["sh", "-c", "kill -USR1 $$"]).rc, 138)   # 128 + signal
        self.assertEqual(run(["cat"]).out, "")                          # no input: does not wait for one

    def test_same_codes_as_timeout(self):
        ref = bash('for c in "exit 3" "echo out; echo err >&2" "sleep 5"; do r="$(t 1 sh -c "$c" 2>/dev/null)"; '
                   'printf "%s|%s\\0" "$?" "$r"; done; t 1 no-such-command-srvsscanner 2>/dev/null; echo "$?"')
        *cmds, missing = ref.decode().split("\0")
        py = [run(["sh", "-c", c], timeout=1) for c in ("exit 3", "echo out; echo err >&2", "sleep 5")]
        self.assertEqual([f"{r.rc}|{r.out.rstrip(chr(10))}" for r in py], cmds)
        self.assertEqual(str(run(["no-such-command-srvsscanner"], timeout=1).rc), missing.strip())

    def test_time_limit_stops_the_whole_group(self):
        start = time.monotonic()
        r = run(["sh", "-c", "sleep 30 & echo started; wait"], timeout=0.5)
        self.assertEqual((r.rc, r.out), (124, "started\n"))
        self.assertLess(time.monotonic() - start, 5)

    def test_kill_when_term_is_ignored(self):
        start = time.monotonic()
        r = run(["sh", "-c", 'trap "" TERM; sleep 30'], timeout=0.5)
        self.assertEqual(r.rc, 137)
        self.assertLess(time.monotonic() - start, 8)


DATES = ["2029-05-31", "2026-03-29", "2025-10-26", "2025-02-30", "Mar  1 12:00:00 2026 GMT",
         "Dec 31 23:59:59 2030 GMT", "Feb 29 00:00:00 2028 GMT", "2024-05-01T12:34:56.123456789Z",
         "2024-05-01T12:34:56+02:00", "2024-05-01T12:34:56-0530", "2024-05-01 12:34:56", "2024-05-01T12:34:56",
         "1970-01-01T00:00:00Z", "2038-01-19T03:14:08Z", "", "garbage", "1 Jan 2020", "2025-12-21"]


class DatesTest(unittest.TestCase):
    def setUp(self):
        self.tz = os.environ.get("TZ")
        os.environ["TZ"] = "Europe/Warsaw"   # local time with summer time: dates without a zone
        time.tzset()

    def tearDown(self):
        if self.tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = self.tz
        time.tzset()

    def ctx(self) -> Context:
        return Context(now=NOW, extra_path=[GNU] if GNU else [])

    def test_days_as_bash(self):
        ref = bash('NOW="$1"; shift; for v in "$@"; do a="$(days_since "$v")" || a=FAIL; '
                   'b="$(days_until "$v")" || b=FAIL; printf "%s %s\\0" "$a" "$b"; done', str(NOW), *DATES)
        ctx = self.ctx()
        py = []
        for d in DATES:
            a, b = ctx.days_since(d), ctx.days_until(d)
            py.append(f"{'FAIL' if a is None else a} {'FAIL' if b is None else b}")
        ref = ref.decode().split("\0")[:-1]
        # date -d "" is today's midnight by the clock, not NOW: the saved result holds only on the day it was saved
        empty = DATES.index("")
        midnight = int(time.mktime(time.localtime()[:3] + (0, 0, 0, 0, 0, -1)))
        days = (NOW - midnight) // 86400 if NOW >= midnight else -((midnight - NOW) // 86400)
        self.assertEqual(py.pop(empty), f"{days} {-days}")
        ref.pop(empty)
        self.assertEqual(py, ref)

    def test_file_age_as_bash(self):
        d = Path(tempfile.mkdtemp())
        try:
            old, new, link = d / "old", d / "new", d / "link"
            old.write_text("x")
            new.write_text("x")
            link.symlink_to(old)
            os.utime(old, ns=((NOW - 10 * 86400 - 5) * 10 ** 9,) * 2)
            os.utime(new, ns=((NOW + 86400 + 7) * 10 ** 9,) * 2)
            os.utime(link, ns=((NOW - 3 * 86400) * 10 ** 9,) * 2, follow_symlinks=False)   # the link's own time
            files = [old, new, link, d / "missing"]
            ref = bash('NOW="$1"; shift; for f in "$@"; do r="$(file_age_days "$f")" || r=FAIL; printf "%s\\0" "$r"; '
                       'done', str(NOW), *map(str, files))
            ctx = self.ctx()
            py = ["FAIL" if (a := ctx.file_age_days(f)) is None else str(a) for f in files]
            self.assertEqual(py, ref.decode().split("\0")[:-1])
            self.assertEqual(py[:3], ["10", "-1", "3"])
        finally:
            shutil.rmtree(d)


MOUNTS = """/dev/sda1 / ext4 rw 0 0
srv1:/export /mnt/nfs nfs4 rw 0 0
srv2:/dead /mnt/dead\\040share nfs rw 0 0
//nas/data /mnt/smb cifs rw 0 0
//nas/other /mnt/sshfs fuse.sshfs rw 0 0
AFS /afs afs rw 0 0
tmpfs /run tmpfs rw 0 0
"""
FAKE_DF = """case "$3" in *dead*) sleep 30 ;; esac
echo "Filesystem Type Size Used Avail Use% Mounted on"
echo "share $3 1.0T 10G 990G 1% $3"
"""
ASK = r'''SYSROOT="$1"; DF_SHARE_WAIT=1; ask_shares
printf '%s\0' "${DEAD_SHARES[@]}"; printf '\036'; printf '%s\0' "${SHARE_MNT[@]}"; printf '\036'
printf '%s\0' "${SHARE_DF[@]}"'''
SKIP = r'''LANG_CODE=pl; load_lang; reset_state; SECTION="7. Test"; DEAD_SHARES=("/mnt/dead share" "/net/x")
while [[ $# -gt 0 ]]; do share_skip "$1" $2; printf '%s\0' "$?"; shift 2; done
printf '\036'; cat "$BODY"; printf '\036'; cat "$SKIPPED"'''
CHECKS = [("/mnt/dead share", ""), ("/mnt/dead share/sub", ""), ("/mnt/dead share/", ""), ("/mnt", "in"),
          ("/mnt", ""), ("/", "in"), ("/srv", "in"), ("/net/x/y", "in"), ("/mnt/dead share", ""), ("/mnt", "in"),
          ("/mnt/dead", "in")]


class SharesTest(unittest.TestCase):
    def test_ask_shares_as_bash(self):
        root, fake = Path(tempfile.mkdtemp()), fake_bin({"df": FAKE_DF})
        try:
            (root / "proc/self").mkdir(parents=True)
            (root / "proc/self/mounts").write_text(MOUNTS)
            ref = bash(ASK, str(root), path=[str(fake)]).decode().split("\x1e")
            ctx = Context(sysroot=str(root), share_wait=1, extra_path=[str(fake)])
            ctx.ask_shares()
            ctx.ask_shares()   # once only
            py = ["".join(x + "\0" for x in lst) for lst in (ctx.dead_shares, ctx.share_mounts, ctx.share_df)]
            self.assertEqual(py, ref)
            self.assertEqual(ctx.dead_shares, ["/mnt/dead share"])
        finally:
            shutil.rmtree(root)
            shutil.rmtree(fake)

    def test_share_skip_as_bash(self):
        rcs, body, skipped = bash(SKIP, *[x for c in CHECKS for x in c]).decode().split("\x1e")
        ctx = Context(dead_shares=["/mnt/dead share", "/net/x"])
        r = Report(Texts(LANG_DIR, "pl"))
        r.section = "7. Test"
        py_rcs = ["0" if ctx.share_skip(r, p, inside == "in") else "1" for p, inside in CHECKS]
        self.assertEqual("".join(x + "\0" for x in py_rcs), rcs)
        self.assertEqual("".join(x + "\n" for x in r.body), body)
        self.assertEqual("".join(x + "\n" for x in r.skipped_list), skipped)


if __name__ == "__main__":
    unittest.main()
