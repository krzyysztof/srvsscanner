"""The Bash version as the reference: run its functions on the same input and compare."""
from __future__ import annotations

import atexit
import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, Optional, Sequence

REPO = Path(__file__).resolve().parents[2]
LANG_DIR = REPO / "offline" / "lang"

# This machine may run other coreutils than the servers do (Ubuntu 26.04: uutils, written in Rust; they differ in
# details: cut -c counts characters, numfmt rounds big numbers, date reads other forms). Servers run GNU's, so the
# reference uses GNU's where they are installed beside them (/usr/bin/gnucut…).
COREUTILS = """arch b2sum base32 base64 basename basenc cat chcon chgrp chmod chown chroot cksum comm cp csplit cut date
dd df dir dircolors dirname du echo env expand expr factor false fmt fold groups head hostid id install join link ln
logname ls md5sum mkdir mkfifo mknod mktemp mv nice nl nohup nproc numfmt od paste pathchk pinky pr printenv printf
ptx pwd readlink realpath rm rmdir runcon seq sha1sum sha224sum sha256sum sha384sum sha512sum shred shuf sleep sort
split stat stdbuf stty sum sync tac tail tee test timeout touch tr true truncate tsort tty uname unexpand uniq unlink
users vdir wc who whoami yes""".split()


def _gnu_dir() -> Optional[str]:
    found = [(n, Path("/usr/bin/gnu" + n)) for n in COREUTILS if Path("/usr/bin/gnu" + n).is_file()]
    if not found:
        return None
    d = Path(tempfile.mkdtemp(prefix="gnu-coreutils-"))
    atexit.register(shutil.rmtree, str(d), True)
    for name, target in found:
        (d / name).symlink_to(target)
    return str(d)


GNU = _gnu_dir()


def bash(script: str, *args: str, stdin: bytes = b"", path: Sequence[str] = (),
         env_extra: Optional[Dict[str, str]] = None, timeout: float = 120) -> bytes:
    """Run SCRIPT with the Bash engine loaded (as tests/lib.sh loads it); ARGS are $1, $2…; PATH: directories put
    before PATH (fake commands); ENV_EXTRA: more environment variables."""
    full = 'source "$ROOT/tests/lib.sh"; load_engine\n' + script
    env = dict(os.environ, ROOT=str(REPO), LC_ALL="C.UTF-8", **(env_extra or {}))
    env["PATH"] = ":".join([*path, *([GNU] if GNU else []), env.get("PATH", "/usr/bin:/bin")])
    res = subprocess.run(["bash", "-c", full, "bashref", *args], input=stdin, capture_output=True,
                         env=env, timeout=timeout, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"bash failed ({res.returncode}): {res.stderr.decode(errors='replace')[-500:]}")
    return res.stdout


def fake_bin(scripts: Dict[str, str]) -> Path:
    """A directory of fake commands: name → shell script body. The caller removes it."""
    d = Path(tempfile.mkdtemp())
    for name, body in scripts.items():
        f = d / name
        f.write_text("#!/bin/sh\n" + body)
        f.chmod(f.stat().st_mode | stat.S_IXUSR)
    return d


NETWORK = r'''
C="$1"; SSH_PORTS="$2"; API="$3"; LANG_CODE="${4:-en}"; load_lang
docker_api_ports() { printf '%s' "$API"; }
reset_state; section_network 2>/dev/null; close_section
cat "$FINDINGS"; printf '\036'; cat "$BODY"
'''


def bash_network(collected: Path, ssh_ports: str = "22", api_ports: str = "", lang: str = "en"):
    """Bash's section 5 on COLLECTED → (findings file, body), as bytes."""
    out = bash(NETWORK, str(collected), ssh_ports, api_ports, lang)
    findings, _, body = out.partition(b"\x1e")
    return findings, body
