#!/usr/bin/env python3
"""srvsscanner in Python (in progress): the sections ported so far.

  python3 srvsscanner.py                      without root data (other accounts' processes not visible)
  python3 srvsscanner.py --from DIRECTORY     with the data of a manual "sudo bash offline/collect-root.sh"
  python3 srvsscanner.py --lang pl -o FILE    report language and path (default: report-python.md, mode 600)

Runs as a normal user and only reads. The texts come from offline/lang/*.sh, shared with the Bash version.
"""
from __future__ import annotations

import argparse
import os
import socket
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from lib import VERSION, ported, section, section_function  # noqa: E402
from lib.anon import anonymization  # noqa: E402
from lib.context import Context  # noqa: E402
from lib.report import Report  # noqa: E402
from lib.texts import Texts  # noqa: E402

LANG_DIR = HERE.parent / "offline" / "lang"

# Texts of the version in progress only: the shared language files stay as the Bash version uses them.
NOTICE = {
    "en": "> Python version in progress: not every section is ported yet — this report is for comparing with the "
          "Bash version, not for sharing.",
    "pl": "> Wersja w Pythonie w budowie: nie wszystkie sekcje są jeszcze przeniesione — ten raport służy do "
          "porównania z wersją w Bashu, nie do przekazywania dalej.",
}


def main(argv: list) -> int:
    ap = argparse.ArgumentParser(description="srvsscanner in Python (in progress)")
    ap.add_argument("--from", dest="collected", metavar="DIRECTORY",
                    help='data of a manual "sudo bash offline/collect-root.sh"')
    ap.add_argument("--lang", default=(os.environ.get("LANG", "en")[:2] or "en"), help="report language (en, pl)")
    ap.add_argument("-o", "--output", default="report-python.md", help="report file (default: report-python.md)")
    args = ap.parse_args(argv)

    collected = None
    if args.collected:
        collected = Path(args.collected)
        if not (collected / "complete").is_file():
            print(f"Not a collect-root.sh directory: {collected}", file=sys.stderr)
            return 2

    start = time.time()
    t = Texts(LANG_DIR, args.lang)
    host = socket.gethostname().split(".")[0]
    ctx = Context(collected=collected, host=host)
    report = Report(t, progress=lambda s: print(f"==> {s}", file=sys.stderr))
    section("05-network").detect_ssh_ports(ctx)   # as main: SSH's ports, then one question to each network share
    ctx.ask_shares()
    for name in ported():
        section_function(name)(report, ctx)

    text, summary = report.build(host=host, scanner=f"srvsscanner.py {VERSION}", full=collected is not None,
                                 seconds=int(time.time() - start), notice=NOTICE.get(t.code, NOTICE["en"]),
                                 anon=anonymization(ctx, host))
    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(text)
    os.chmod(args.output, 0o600)

    print("", f"{report.counts_line()}", *summary, f"Report: {args.output}", sep="\n",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
