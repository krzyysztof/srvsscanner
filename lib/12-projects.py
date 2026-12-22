"""Section 12: git repositories, lockfiles, .env files and private keys in the project directories — ported from
offline/lib/12-projects.sh (v0.2.2).

Git: a repository's own config can make git run commands (core.fsmonitor, filters, hooks), so branch, commit and
origin are read from .git as plain text; git itself runs only where no other account can change what it reads, and
even there with fsmonitor and hooks off. Lockfiles are read here (json), not by a python3 started for them."""
from __future__ import annotations

import fnmatch
import grp
import io
import json
import os
import pwd
import re
import stat
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

from . import section
from .anon import mask_name
from .context import Context
from .report import Report, code, md
from .sed import ere
from .helpers import lines_of
from .shell import arith, awk_fields, awk_v, c_order, cmdsub, count_lines, glob, grep, grep_c, grep_m1, read_sep, words

SEARCH_DIRS = "/var/www /srv /opt"
PRUNE = {"node_modules", "vendor", ".cache", "__pycache__"}
LOCK_NAMES = {"composer.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock",
              "requirements.txt", "go.sum", "Cargo.lock", "Gemfile.lock"}
KEY_NAMES = ["*.key", "*.p12", "*.pfx", "*.jks", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_*_sk",
             "*privkey*.pem", "*private*.pem"]
NOT_SSH_KEYS = ["*.pub", "known_hosts*", "authorized_keys*", "config", "environment", "rc"]
ENV_NOT = ["*.example", "*.sample", "*.dist", "*.template"]
KEY_PLACES = ["/etc/nginx/ssl", "/etc/ssl/private", "/etc/letsencrypt/archive"]


def name_is(name: str, patterns: Sequence[str]) -> bool:
    """find -name (fnmatch: a leading "." is nothing special)."""
    return any(fnmatch.fnmatchcase(name, p) for p in patterns)


# --- find ------------------------------------------------------------------------------------------------------

def find(starts: Sequence[str], maxdepth: int, prune: bool = True, xdev: bool = True
         ) -> Iterator[Tuple[str, os.stat_result]]:
    """find STARTS [-xdev] -maxdepth N [( -name node_modules -o … ) -prune -o] …: each path (not followed when it is
    a link) with its lstat, the pruned ones left out; a directory that cannot be read is not entered."""
    for start in starts:
        try:
            st = os.lstat(start)
        except OSError:
            continue
        dev = st.st_dev
        todo = [(start, st, 0)]
        while todo:
            path, st, depth = todo.pop()
            name = path.rstrip("/").rsplit("/", 1)[-1] if path.rstrip("/") else "/"
            if prune and name in PRUNE:
                continue
            yield path, st
            if not stat.S_ISDIR(st.st_mode) or depth >= maxdepth or (xdev and st.st_dev != dev):
                continue
            try:
                entries = os.listdir(path)
            except OSError:
                continue
            for n in entries:
                p = path.rstrip("/") + "/" + n if path != "/" else "/" + n
                try:
                    todo.append((p, os.lstat(p), depth + 1))
                except OSError:
                    continue


def sorted_lines(paths: Sequence[str]) -> List[str]:
    """find … -print | sort, read by mapfile: a name with a newline in it is two lines."""
    text = "".join(p + "\n" for p in paths)
    return sorted(lines_of(text), key=c_order)


def base(path: str) -> str:
    return path.rstrip("/").rsplit("/", 1)[-1]


# --- who may write, who gets in ----------------------------------------------------------------------------------

def readlink_f(path: str) -> str:
    """readlink -f: the real path; "" when a directory on the way does not exist."""
    real = os.path.realpath(path)
    return real if os.path.isdir(os.path.dirname(real) or "/") else ""


def readlink_m(path: str) -> str:
    """readlink -m: the real path, missing parts allowed."""
    return os.path.realpath(path) if path else ""


def owner_names(st: os.stat_result) -> Tuple[str, str]:
    try:
        u = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        u = "UNKNOWN"
    try:
        g = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        g = "UNKNOWN"
    return u, g


def mode_of(st: os.stat_result) -> str:
    """stat -c %a"""
    return "%o" % stat.S_IMODE(st.st_mode)


class Access:
    """group_private, only_owner_writes, path_gate — with the cache of group_private for one scan."""

    def __init__(self, ctx: Context) -> None:
        self.ctx = ctx
        self.private: Dict[str, bool] = {}

    def group_private(self, gid: str, uid: str) -> bool:
        """No account other than UID can be in group GID (Ubuntu: umask 002, private groups)."""
        key = f"{gid}:{uid}"
        if key not in self.private:
            run = self.ctx.run
            name = cmdsub("".join(x.split(":")[0] + "\n" for x in lines_of(run(["getent", "passwd", uid]).out)))
            mem = cmdsub("".join((x.split(":")[3] if x.count(":") >= 3 else ("" if ":" in x else x)) + "\n"
                                 for x in lines_of(run(["getent", "group", gid]).out)))
            ok = bool(name) and (not mem or mem == name)
            awk_eq = section("10-web").awk_eq
            g, u = awk_v(gid), awk_v(uid)
            for line in lines_of(run(["getent", "passwd"]).out):
                f = line.split(":")
                if awk_eq(f[3] if len(f) > 3 else "", g) and not awk_eq(f[2] if len(f) > 2 else "", u):
                    ok = False
                    break
            self.private[key] = ok
        return self.private[key]

    def only_owner_writes(self, path: str) -> bool:
        """Owned by us or root, and no other account can write to it."""
        try:
            st = os.lstat(path)
        except OSError:
            return False
        if st.st_uid not in (os.geteuid(), 0):
            return False
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o002:
            return False
        if mode & 0o020 and not self.group_private(str(st.st_gid), str(st.st_uid)):
            return False
        return True

    def path_gate(self, f: str) -> Tuple[str, str, str]:
        """(GATE, DIR, MODE): GATE "" = everyone gets to F (each directory lets others pass), a group name = only that
        group, "-" = nobody else. DIR, MODE: the first directory that keeps others out."""
        p = readlink_m(f) or f
        parent = (p[:p.rfind("/")] if "/" in p else p).split("\n", 1)[0]   # read: one line
        dirs = ["/"]
        d = ""
        for s in parent.split("/"):
            if s:
                d += "/" + s
                dirs.append(d)
        gate = first = ""
        for d in dirs:
            try:
                st = os.lstat(d)
            except OSError:
                break
            a = stat.S_IMODE(st.st_mode)
            if a & 0o001:
                continue
            if not first:
                first = f"{d}|{a:o}"
            gn = owner_names(st)[1]
            if a & 0o010 and not self.group_private(str(st.st_gid), str(st.st_uid)) and gate in ("", gn):
                gate = gn
            else:
                gate = "-"
                break
        return tuple(read_sep(f"{gate}|{first}", "|", 3))   # type: ignore[return-value]


def gate_note(t, gate: str, d: str, mode: str) -> str:
    return t("note_dir_closed", d, mode) if gate == "-" else t("note_dir_group", d, mode, gate)


# --- git -------------------------------------------------------------------------------------------------------

_INCLUDE = re.compile(ere(r"^[[:space:]]*\[[[:space:]]*include", True))


def git_trusted(acc: Access, d: str) -> bool:
    """Git may run here: work tree, .git and .git/config writable only by their owner (us or root), no [include]."""
    g = d + "/.git"
    if not (os.path.isdir(g) and not os.path.islink(g) and os.path.isfile(g + "/config")
            and not os.path.islink(g + "/config")):
        return False
    if not all(acc.only_owner_writes(p) for p in (d, g, g + "/config")):
        return False
    text = read_small(g + "/config", None)
    return not grep_c(text or "", lambda line: _INCLUDE.search(line) is not None)


def git_safe(ctx: Context, d: str, *args: str) -> Tuple[bool, str]:
    """git in a trusted repository: no fsmonitor, hooks, signature checks, lazy fetch or index writes."""
    r = ctx.run(["git", "-C", d, "-c", "safe.directory=" + readlink_f(d), "-c", "core.fsmonitor=false",
                 "-c", "core.hooksPath=/dev/null", "-c", "log.showSignature=false", *args], timeout=15,
                env_extra={"GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"})
    return r.ok, cmdsub(r.out)


def read_small(path: str, limit: Optional[int] = 4096) -> Optional[str]:
    """A regular file (not a link), size-capped."""
    if not (os.path.isfile(path) and not os.path.islink(path)):
        return None
    try:
        with open(path, "rb") as f:
            data = f.read() if limit is None else f.read(limit)
    except OSError:
        return None
    return data.decode("utf-8", "surrogateescape")


def head1(text: Optional[str]) -> str:
    """… | head -n1, as $(…) gives it."""
    return cmdsub((text or "").split("\n", 1)[0])


_GITDIR = re.compile(ere(r"^gitdir:[[:space:]]*"))
_HEAD_REF = re.compile(r"ref: (refs/heads/([A-Za-z0-9._/@+-]+))")
_SHA = re.compile(r"[0-9a-f]{40}([0-9a-f]{24})?")
_SECTION = re.compile(r"[ \t\n\v\f\r]*\[")
_ORIGIN = re.compile(r'[ \t\n\v\f\r]*\[[ \t\n\v\f\r]*[Rr][Ee][Mm][Oo][Tt][Ee][ \t\n\v\f\r]+"origin"[ \t\n\v\f\r]*\]')
_URL = re.compile(r"[ \t\n\v\f\r]*url[ \t\n\v\f\r]*=")
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def git_text(d: str) -> str:
    """branch|commit|origin read from the files in .git (plain text: runs nothing)."""
    gd = d + "/.git"
    if os.path.isfile(gd):   # submodule / linked work tree: ".git" is a file "gitdir: PATH"
        first = (read_small(gd) or "").split("\n", 1)[0]
        m = _GITDIR.match(first)
        gd = cmdsub(first[m.end():]) if m else ""
        if not gd:
            return ""
        if not gd.startswith("/"):
            gd = d + "/" + gd
    common = gd
    if os.path.isfile(gd + "/commondir"):
        common = head1(read_small(gd + "/commondir"))
        if not common.startswith("/"):
            common = gd + "/" + common
    hd = head1(read_small(gd + "/HEAD"))
    br = sha = ""
    m = _HEAD_REF.fullmatch(hd)
    if m and ".." not in hd:
        ref, br = m.group(1), m.group(2)
        sha = head1(read_small(f"{common}/{ref}", 128))
        if not sha:
            r = awk_v(ref)
            for line in lines_of(read_small(common + "/packed-refs", 4194304) or ""):
                f = awk_fields(line)
                if len(f) > 1 and f[1] == r:
                    sha = f[0]
                    break
    elif _SHA.fullmatch(hd):
        br, sha = "HEAD", hd   # detached, shown the way git rev-parse --abbrev-ref shows it
    if br == ".invalid":
        br = ""   # reftable repositories keep a placeholder HEAD
    sha = sha[:7] if _SHA.fullmatch(sha) else ""
    url = ""
    o = False
    for line in lines_of(read_small(common + "/config", 65536) or ""):
        if _SECTION.match(line):
            o = _ORIGIN.match(line) is not None
            continue
        if o and _URL.match(line.translate(_ASCII_LOWER)):
            url = line[line.index("=") + 1:].lstrip(" \t\n\v\f\r")
            url = re.sub("[ \t\n\v\f\r]+$", "", url)
            url = re.sub('^"|"$', "", url)
            break
    return cmdsub(f"{br}|{sha}|{url}\n")


# [[ =~ ]]: "." and [^…] also match a newline (no REG_NEWLINE), but not a byte that is not UTF-8
_C = "[^\udc80-\udcff]"
_NS = "[^/\udc80-\udcff]"
_URL_SCHEME = re.compile(f"([A-Za-z][A-Za-z0-9+.-]*://{_NS}+/)({_C}+)")
_URL_SCP = re.compile(f"([^/:\udc80-\udcff]+:)({_NS}{_C}*)")
_URL_PATH = re.compile(f"({_C}*/)({_NS}+)/({_NS}+)")


def mask_repo_url(u: str) -> str:
    """A repository's address with its owner and groups shortened (mask_repo_url in core.sh)."""
    m = _URL_SCHEME.fullmatch(u) or _URL_SCP.fullmatch(u)
    if m:
        rest = m.group(2).split("\n", 1)[0]   # IFS=/ read -ra: one line; a "/" at the end starts no field
        segs = rest.split("/")
        if rest.endswith("/"):
            segs.pop()
        return m.group(1) + "".join(mask_name(s) + "/" for s in segs[:-1]) + (segs[-1] if segs else "")
    m = _URL_PATH.fullmatch(u)
    if m:
        return f"{m.group(1)}{mask_name(m.group(2))}/{m.group(3)}"
    return u


# --- lockfiles -------------------------------------------------------------------------------------------------

# Lockfiles and composer.json / package.json lie in directories other accounts own, and are read in this process:
# only what is (or a link leads to) a regular file of at most LOCK_MAX bytes. Opened without waiting, so a named pipe
# never holds the scan; a pipe, a device or a directory is checked after opening and left unread.
LOCK_MAX = 32 * 1024 * 1024


class NotRead(Exception):
    """Not a regular file, or larger than LOCK_MAX."""


def read_regular(p: str, limit: int = LOCK_MAX) -> bytes:
    """The bytes of P if it is a regular file of at most LIMIT bytes, else NotRead (OSError: not there, no access)."""
    fd = os.open(p, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise NotRead(p)
        chunks, n = [], 0
        while n <= limit:   # the file may grow after fstat
            b = os.read(fd, min(1 << 20, limit + 1 - n))
            if not b:
                break
            chunks.append(b)
            n += len(b)
        if n > limit:
            raise NotRead(p)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _load(p: str):
    try:   # as json.load on open(p, encoding="utf-8"): the same text, newlines and errors
        return json.load(io.TextIOWrapper(io.BytesIO(read_regular(p)), encoding="utf-8"))
    except Exception:
        return {}


def lock_lines(path: str) -> str:
    """S|prod|dev, D|name|version (direct), A|name|version|prod/dev (all) — what PY_LOCK in the Bash version prints,
    as python3 prints it: a value it cannot write (a lone surrogate outside U+DC80–U+DCFF) ends the output there, and
    an error ends it too, with what was printed before it kept."""
    out: List[str] = []

    def emit(s: str) -> None:
        s.encode("utf-8", "surrogateescape")   # print's check: raises where python3 would stop
        out.append(s + "\n")

    try:
        name = os.path.basename(path)
        base_dir = os.path.dirname(path)
        data = _load(path)
        allp: list = []
        direct: list = []
        if name == "composer.lock":
            for p in data.get("packages", []) or []:
                allp.append((p.get("name", ""), p.get("version", ""), "prod"))
            for p in data.get("packages-dev", []) or []:
                allp.append((p.get("name", ""), p.get("version", ""), "dev"))
            ver = {n: v for n, v, _ in allp}
            req = _load(os.path.join(base_dir, "composer.json")).get("require", {}) or {}
            for n in sorted(req):
                direct.append((n, ver[n]) if n in ver else (n, str(req[n]) + " *"))
        elif name == "package-lock.json":
            pk = data.get("packages")
            if isinstance(pk, dict):
                for k, v in pk.items():
                    if k:
                        allp.append((k.split("node_modules/")[-1], v.get("version", ""),
                                     "dev" if v.get("dev") else "prod"))
                for n in sorted((pk.get("", {}) or {}).get("dependencies", {}) or {}):
                    direct.append((n, (pk.get("node_modules/" + n, {}) or {}).get("version", "?")))
            else:
                def walk(d):
                    for n, v in (d or {}).items():
                        allp.append((n, v.get("version", ""), "dev" if v.get("dev") else "prod"))
                        walk(v.get("dependencies"))
                walk(data.get("dependencies"))
                ver = {n: v for n, v, _ in allp}
                for n in sorted(_load(os.path.join(base_dir, "package.json")).get("dependencies", {}) or {}):
                    direct.append((n, ver.get(n, "?")))
        emit("S|%d|%d" % (sum(1 for x in allp if x[2] == "prod"), sum(1 for x in allp if x[2] == "dev")))
        for n, v in direct:
            emit("D|%s|%s" % (n, v))
        for n, v, t in sorted(set(allp)):
            emit("A|%s|%s|%s" % (n, v, t))
    except Exception:
        pass
    return cmdsub("".join(out))


# --- the section -----------------------------------------------------------------------------------------------

_S_LINE = re.compile(r"^S\|")
_D_LINE = re.compile(r"^D\|")
_A_LINE = re.compile(r"^A\|")


def _num(perm: str) -> Optional[int]:
    return int(perm, 8) if re.fullmatch("[0-7]+", perm) else None


def section_projects(r: Report, ctx: Context) -> None:
    t = r.t
    r.h2(t("s_projects"))
    roots: List[str] = []
    for k in words(ctx.search_dirs):
        if ctx.share_skip(r, k, inside=True):
            continue
        if os.path.isdir(k):
            roots.append(k)
    if not roots:
        r.out(t("no_dirs", ctx.search_dirs))
        return
    r.out(t("dirs_searched", " ".join(roots)))
    if ctx.collected is None:
        r.out(f"_{t('note_dirs_nosudo')}_")
    acc = Access(ctx)
    found = list(find(roots, 6))
    section_git(r, ctx, acc, found)
    section_locks(r, ctx, found)
    section_env(r, ctx, acc, found)
    section_keys(r, ctx, acc, roots)


def section_git(r: Report, ctx: Context, acc: Access, found) -> None:
    t = r.t
    r.h3(t("h3_git"))
    repos = sorted_lines([p for p, _ in found if base(p) == ".git"])
    if not repos:
        r.out(t("none"))
    else:
        r.header(t("h_directory"), t("h_branch"), "Commit", t("h_date"), t("h_changed"), "origin")
        untrusted = False
        has_git = ctx.has("git")
        for g in repos:
            d = g[:-len("/.git")] if g.endswith("/.git") else g
            br = co = dt = ch = rr = ""
            if not has_git:
                pass
            elif git_trusted(acc, d):
                br = git_safe(ctx, d, "rev-parse", "--abbrev-ref", "HEAD")[1]
                co = git_safe(ctx, d, "rev-parse", "--short", "HEAD")[1]
                dt = git_safe(ctx, d, "log", "-1", "--format=%cs")[1]
                rr = git_safe(ctx, d, "remote", "get-url", "origin")[1]
                ok, st = git_safe(ctx, d, "status", "--porcelain", "--untracked-files=no", "--ignore-submodules=all")
                if ok:
                    ch = str(count_lines(st))
            else:
                untrusted = True   # another account can change this repository: plain text only, git is not run
            tb, tc, tu = read_sep(git_text(d).split("\n", 1)[0], "|", 3)   # fills in what git did not give
            br, co, rr = br or tb, co or tc, rr or tu
            rr = mask_repo_url(rr)   # owner and groups shortened
            r.row(d, br, co, dt, ch, rr)
            if re.fullmatch("[0-9]+", ch):
                n = arith(ch)
                if n is not None and n > 0:
                    r.finding("INFO", "f_git_dirty", d, ch)
        if untrusted:
            r.out("", f"_{t('note_git_untrusted')}_")
    for w in ctx.webroots:
        if any(base(p) == ".git" for p, _ in find([w], 3, prune=False, xdev=False)):
            r.finding("WARN", "f_git_webroot", w)


def section_locks(r: Report, ctx: Context, found) -> None:
    t = r.t
    r.h3(t("h3_lockfiles"))
    locks = sorted_lines([p for p, st in found if stat.S_ISREG(st.st_mode) and base(p) in LOCK_NAMES])
    if not locks:
        r.out(t("none"))
    size = {p: st.st_size for p, st in found}
    for f in locks:
        if f.endswith(("/composer.lock", "/package-lock.json")) and size.get(f, 0) > LOCK_MAX:
            r.out(f"- `{code(f)}` — {t('lock_too_big', str(LOCK_MAX // (1024 * 1024)))}")
        elif f.endswith(("/composer.lock", "/package-lock.json")):
            res = lock_lines(f)
            if not res:
                r.out(f"- `{code(f)}` — {t('read_error')}")
                continue
            _, lp, ld = read_sep(grep_m1(res, _S_LINE) or "", "|", 3)
            r.out("", f"**`{code(f)}`** — {t('lock_counts', lp, ld)}", "")
            r.header(t("h_direct_dep"), t("h_version"))
            for line in grep(res, _D_LINE):
                _, n, v = read_sep(line, "|", 3)
                r.row(n, v)
            r.appx("", "### " + md(f), "")
            all_ = [line.split("|") for line in grep(res, _A_LINE)]

            def fld(x: List[str], i: int) -> str:
                return x[i - 1] if i <= len(x) else ""
            r.appx_block([f"{fld(x, 2)} {fld(x, 3)} ({fld(x, 4)})" for x in all_])
            eco = "npm" if f.endswith("/package-lock.json") else "Packagist"
            g = awk_v(f)
            for x in all_:
                if fld(x, 3) != "":
                    v = fld(x, 3)
                    v = v[1:] if v.startswith("v") else v
                    ctx.inventory.append(f"{eco}|{fld(x, 2)}|{v}|{g}" + (" (dev)" if fld(x, 4) == "dev" else ""))
        else:
            r.out(f"- `{code(f)}` — {t('lock_unsupported')}")


def _stat_l(path: str) -> Optional[os.stat_result]:
    try:
        return os.stat(path)
    except OSError:
        return None


def section_env(r: Report, ctx: Context, acc: Access, found) -> None:
    t = r.t
    r.h3(t("h3_env"))
    envs = sorted_lines([p for p, st in found if (stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode))
                         and fnmatch.fnmatchcase(base(p), ".env*") and not name_is(base(p), ENV_NOT)])
    if not envs:
        r.out(t("none"))
        return
    r.header(t("h_file"), t("h_owner"), t("h_mode"), t("h_notes"))
    for f in envs:
        note = ""
        if os.path.islink(f):
            try:
                note = "→ " + cmdsub(os.readlink(f))
            except OSError:
                note = "→ "
        st = _stat_l(f)
        own = "%s:%s" % owner_names(st) if st else ""
        perm = mode_of(st) if st else ""
        gate = ""
        n = _num(perm)
        if n is not None and n & 0o044:   # others or the group may read it: can they get there?
            gate, gd, gm = acc.path_gate(f)
            if gate:
                note += ("; " if note else "") + gate_note(t, gate, gd, gm)
        r.row(f, own or "?", perm or "?", note)
        if n is not None and n & 0o004 and not gate:
            r.finding("WARN", "f_env_world", f, perm)
        target = readlink_f(f)
        for w in ctx.webroots:
            if f.startswith(w + "/") or target.startswith(w + "/"):
                r.finding("CRIT", "f_env_webroot", f, w)


def section_keys(r: Report, ctx: Context, acc: Access, roots: List[str]) -> None:
    t = r.t
    r.h3(t("h3_keys"))
    places = list(roots)
    for s in KEY_PLACES:
        s = ctx.sysroot + s
        if not ctx.share_skip(r, s, inside=True) and os.path.isdir(s):
            places.append(s)
    sshd = []
    if not ctx.share_skip(r, ctx.sysroot + "/root"):
        sshd.append(ctx.sysroot + "/root/.ssh")
    if not ctx.share_skip(r, ctx.sysroot + "/home"):
        for s in glob(ctx.sysroot, "/home/*"):   # /home/*: names only
            s = ctx.sysroot + s
            if not ctx.share_skip(r, s):
                sshd.append(s + "/.ssh")
    files = [p for p, st in find(places, 6) if stat.S_ISREG(st.st_mode) and name_is(base(p), KEY_NAMES)]
    for s in sshd:
        if os.path.isdir(s):
            files += [p for p, st in find([s], 1, prune=False, xdev=False)
                      if stat.S_ISREG(st.st_mode) and not name_is(base(p), NOT_SSH_KEYS)]
    entries = ""
    for f in files:
        try:
            st = os.lstat(f)
            info = "%s:%s|%s" % (*owner_names(st), mode_of(st))
        except OSError:
            info = ""
        entries += re.sub("[\n|]", "?", f) + "|" + info + "\n"
    if ctx.cf("keys_perm.txt"):
        entries += ctx.read("keys_perm.txt") or ""
    best: Dict[str, str] = {}
    has_owner = re.compile(r"[|][^|]+[|]")
    for line in lines_of(entries):   # an entry with owner and mode wins
        k = line.split("|", 1)[0]
        if k not in best or not has_owner.search(best[k]):
            best[k] = line
    keys = sorted_lines(list(best.values()))
    if not keys:
        r.out(t("none_or_hidden"))
        return
    r.header(t("h_file"), t("h_owner"), t("h_mode"), t("h_notes"))
    for e in keys:
        f, own, perm = read_sep(e, "|", 3)
        gate = note = ""
        n = _num(perm)
        if n is not None and n & 0o044:
            gate, gd, gm = acc.path_gate(f)
            if gate:
                note = gate_note(t, gate, gd, gm)
        r.row(f, own or "?", perm or "?", note)
        if n is None:
            continue
        if n & 0o004 and not gate:
            r.finding("CRIT", "f_key_world", f, perm)
        else:   # who else reads it: the group that gets through the directories, or the key's group if it gets there
            g = ""
            group = own.split(":", 1)[1] if ":" in own else own
            if n & 0o004 and gate != "-":
                g = gate
            elif n & 0o040 and gate in ("", group):
                g = group
            if g and g != "ssl-cert":
                r.finding("WARN", "f_key_group", f, g, perm)

