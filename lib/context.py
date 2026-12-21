"""What the sections read and run: the data collect-root.sh wrote as root, this system's files, commands with a time
limit, and the network shares that do not answer. The Python form of the shared state of offline/srvsscanner.sh and
of the helpers in offline/lib/core.sh that touch the system."""
from __future__ import annotations

import os
import re
import signal
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set

from .helpers import parse_date, tdiv
from .report import Report, md
from .shell import cmdsub, read_lines, read_ws

SBIN_DIRS = ("/usr/local/sbin", "/usr/sbin", "/sbin")   # Debian's PATH for normal users has none of them
SHARE_WAIT = 10.0      # seconds a network share has to answer df; one that does not is skipped everywhere
# Every command gets a limit, also those the Bash version runs without one: a command that hangs must not hang the
# whole scan.
DEFAULT_TIMEOUT = 120.0


def command_env(extra_path: Sequence[str] = ()) -> Dict[str, str]:
    """The environment for commands: C.UTF-8 (output in a form we can parse), sbin directories in PATH, and
    EXTRA_PATH first (tests: fake commands)."""
    env = dict(os.environ, LC_ALL="C.UTF-8", LANG="C.UTF-8")
    path = env.get("PATH", "/usr/bin:/bin").split(":")
    path += [d for d in SBIN_DIRS if d not in path]
    env["PATH"] = ":".join([*extra_path, *path])
    return env


def _text(b: Optional[bytes]) -> str:
    return (b or b"").decode("utf-8", "surrogateescape")   # bytes that are not UTF-8 stay, and strip_ctl drops them


@dataclass(frozen=True)
class Result:
    rc: int
    out: str

    @property
    def ok(self) -> bool:
        return self.rc == 0


def _signal_group(p: subprocess.Popen, sig: int) -> None:
    try:
        os.killpg(p.pid, sig)
    except OSError:
        pass


def run(cmd: Sequence[str], timeout: Optional[float] = DEFAULT_TIMEOUT, merge_stderr: bool = False,
        env: Optional[Dict[str, str]] = None, cwd: Optional[str] = None) -> Result:
    """CMD with no input and a time limit, as "timeout -k 3 SECONDS CMD </dev/null" (t in core.sh): when the limit
    runs out, its whole process group gets TERM, and KILL 3 s later. stderr is dropped, or with MERGE_STDERR joins
    the output (2>&1). rc as timeout's and the shell's: 124 the limit ran out, 137 KILL was needed, 127 no such
    command, 126 cannot be run, 128+N killed by signal N. CWD: the directory to start it in."""
    try:
        p = subprocess.Popen(list(cmd), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT if merge_stderr else subprocess.DEVNULL,
                             env=env, cwd=cwd, start_new_session=True)
    except FileNotFoundError:
        return Result(127, "")
    except OSError:
        return Result(126, "")
    try:
        out, _ = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _signal_group(p, signal.SIGTERM)
        try:
            out, _ = p.communicate(timeout=3)
            return Result(124, _text(out))
        except subprocess.TimeoutExpired:
            _signal_group(p, signal.SIGKILL)
            out, _ = p.communicate()
            return Result(137, _text(out))
    rc = p.returncode
    return Result(128 - rc if rc < 0 else rc, _text(out))


def command_v(name: str, path: str) -> Optional[str]:
    """command -v NAME, as Bash searches PATH: the first executable file (an empty entry is the current directory:
    ./NAME). None executable: the first file that is not a directory — Bash names that one, though it cannot run it
    (PLAN-PYTHON.md §9)."""
    first = None
    for d in path.split(":"):
        p = (d + ("" if d.endswith("/") else "/") if d else "./") + name
        if not os.path.exists(p) or os.path.isdir(p):
            continue
        if os.access(p, os.X_OK, effective_ids=os.access in os.supports_effective_ids):
            return p
        first = first or p
    return first


_OCTAL = re.compile(r"\\(0[0-7]{0,3}|[1-7][0-7]{0,2})")


def unescape_mount(s: str) -> str:
    """/proc/mounts writes a space as \\040 (also tab, newline and backslash this way): back to the name, as
    printf %b does. A backslash itself is always \\134 there, so no other escapes occur."""
    s = _OCTAL.sub(lambda m: bytes([int(m.group(1), 8) & 0xFF]).decode("utf-8", "surrogateescape"), s)
    return s.replace("\0", "")   # as the shell's $(…), which drops NUL


@dataclass
class Context:
    """COLLECTED: the directory collect-root.sh wrote (None: no root data, a partial report). SYSROOT: a prefix for
    the system's files — empty is this machine; only tests set it. EXTRA_PATH: directories searched for commands
    before PATH — only tests set it (fake commands)."""
    collected: Optional[Path] = None
    sysroot: str = ""
    host: str = ""                                                  # this server's short name (hostname -s)
    now: int = field(default_factory=lambda: int(time.time()))
    share_wait: float = SHARE_WAIT
    extra_path: Sequence[str] = ()
    ssh_ports: List[str] = field(default_factory=lambda: ["22"])     # as ss prints ports: text
    domains: List[str] = field(default_factory=list)   # of this server's sites and certificates: always shortened
    search_dirs: str = "/var/www /srv /opt"                         # --dirs adds to it (section 12)
    webroots: List[str] = field(default_factory=list)  # the web servers' document roots (section 10, for section 12)
    docker_api_ports: Optional[List[str]] = None                    # None: read from Docker's configuration
    no_containers: bool = False                                     # --no-containers: no docker exec (section 9)
    inventory: List[str] = field(default_factory=list)  # ecosystem|name|version|where — for the online version (OSV)
    # from /etc/os-release, set by section 1 (OS_ID, OS_VERSION, OS_NAME, OS_CODENAME in the Bash version)
    os_id: str = ""
    os_version: str = ""
    os_name: str = ""
    os_codename: str = ""
    # network shares, filled by ask_shares
    share_mounts: List[str] = field(default_factory=list)
    share_df: List[str] = field(default_factory=list)
    dead_shares: List[str] = field(default_factory=list)
    shares_asked: bool = False
    _share_noted: Set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        self.env = command_env(self.extra_path)

    # --- commands ---
    def which(self, name: str) -> Optional[str]:
        return command_v(name, self.env["PATH"])

    def has(self, name: str) -> bool:
        return self.which(name) is not None

    def run(self, cmd: Sequence[str], timeout: Optional[float] = DEFAULT_TIMEOUT, merge_stderr: bool = False,
            cwd: Optional[str] = None, env_extra: Optional[Dict[str, str]] = None) -> Result:
        """CMD as run() does it; ENV_EXTRA: variables added to its environment."""
        env = dict(self.env, **env_extra) if env_extra else self.env
        return run(cmd, timeout=timeout, merge_stderr=merge_stderr, env=env, cwd=cwd)

    # --- collect-root.sh's data ---
    @property
    def has_root(self) -> bool:
        return self.collected is not None

    def cf(self, name: str) -> bool:
        """A file collect-root.sh wrote exists (as [[ -e ]]: a link only if what it points to exists)."""
        return self.collected is not None and os.path.exists(self.collected / name)

    def read(self, name: str) -> Optional[str]:
        """A file collect-root.sh wrote, or None (no root data, or not there)."""
        if self.collected is None:
            return None
        try:
            return _text((self.collected / name).read_bytes())
        except OSError:
            return None

    # --- this system's files ---
    def sys(self, path: str) -> Path:
        """PATH (absolute) on the system being scanned: under SYSROOT in tests."""
        return Path(self.sysroot + path)

    def read_sys(self, path: str) -> Optional[str]:
        try:
            return _text(self.sys(path).read_bytes())
        except OSError:
            return None

    # --- dates (core.sh: days_since, days_until, file_age_days) ---
    def epoch(self, when: str) -> Optional[int]:
        """A date → seconds since 1970, as date -d reads it: the forms the sections pass are read here, any other
        is given to date itself."""
        known = parse_date(when)
        if known is not None:
            return known
        r = self.run(["date", "-d", when, "+%s"], timeout=10)
        s = r.out.strip()
        return int(s) if r.ok and re.fullmatch(r"-?[0-9]+", s) else None

    def days_since(self, when: str) -> Optional[int]:
        s = self.epoch(when)
        return None if s is None else tdiv(self.now - s, 86400)

    def days_until(self, when: str) -> Optional[int]:
        s = self.epoch(when)
        return None if s is None else tdiv(s - self.now, 86400)

    def file_age_days(self, path: Path) -> Optional[int]:
        try:
            mtime = os.lstat(path).st_mtime_ns // 1_000_000_000   # as stat -c %Y: the link itself, whole seconds
        except OSError:
            return None
        return tdiv(self.now - mtime, 86400)

    # --- network shares (NFS, SMB…) ---
    # One that stopped answering makes whatever touches it wait forever: df, find, stat, even a check whether a
    # directory exists. ask_shares (before the sections) asks each one once, by a df of its own with a time limit;
    # after that the checks only compare names. Shares are what df -l leaves out: host:path, //host/share for SMB,
    # AFS (as in collect-root.sh).
    def ask_shares(self) -> None:
        if self.shares_asked:
            return
        self.shares_asked = True
        for line in read_lines(self.read_sys("/proc/self/mounts")):   # while read -r fs mnt typ _
            fs, mnt, typ, _ = read_ws(line, 4)
            if not (":" in fs or (fs.startswith("//") and typ in ("smbfs", "smb3", "cifs"))
                    or typ in ("afs", "auristorfs")):
                continue
            mnt = unescape_mount(mnt)
            r = self.run(["df", "-hPT", "--", mnt], timeout=self.share_wait)
            if r.rc in (124, 137):
                self.dead_shares.append(mnt)
            else:
                self.share_mounts.append(mnt)
                self.share_df.append(cmdsub("\n".join(cmdsub(r.out).split("\n")[1:])))   # $(tail -n +2 <<<"$l")

    def dead_share(self, path: str, inside: bool = False) -> Optional[str]:
        """The share that did not answer which PATH lies on; with INSIDE also one inside PATH (a search through PATH
        would reach it). Compares names only: nothing is touched."""
        p = path[:-1] if path.endswith("/") else path
        for d in self.dead_shares:
            if p == d or p.startswith(d + "/") or (inside and d.startswith(p + "/")):
                return d
        return None

    def share_skip(self, r: Report, path: str, inside: bool = False) -> bool:
        """As dead_share, and a note on what is left out (once per section). Never inside a table."""
        d = self.dead_share(path, inside)
        if d is None:
            return False
        p = path[:-1] if path.endswith("/") else path
        if p == d or p.startswith(d + "/"):
            key = f"{r.section}|{d}"
            if key not in self._share_noted:
                self._share_noted.add(key)
                r.skipped("sk_share_dead", md(d))
        else:
            key = f"{r.section}|{p}|{d}"
            if key not in self._share_noted:
                self._share_noted.add(key)
                r.skipped("sk_share_inside", md(p or "/"), md(d))
        return True
