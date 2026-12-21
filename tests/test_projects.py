"""Section 12 (projects): the same findings, body, skipped notes, appendix and package inventory as the Bash version —
the scenarios of tests/test_projects.sh, rebuilt as real directories (git repositories, lockfiles, .env files, keys,
directories that keep others out), and hundreds of generated ones. Git runs for real in both versions; every test
repository has a core.fsmonitor trap, which must never fire."""
from __future__ import annotations

import json
import os
import random
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib import section  # noqa: E402
from tests.bashref import bash  # noqa: E402
from tests.sectionref import NOW, Scenario, Scenarios, write  # noqa: E402

proj = section("12-projects")
PATCH = r'''s#([ (])/(etc|root|home)([/;) ]|$)#\1"$SYSROOT"/\2\3#g'''   # key places, /root and /home under SYSROOT
UID, GID = os.getuid(), os.getgid()
os.environ.update(GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")   # independent of the developer's config
GIT_DATE = f"@{NOW - 86400} +0000"   # the same commits every run (their hash and date are in the report)
os.environ.update(GIT_AUTHOR_DATE=GIT_DATE, GIT_COMMITTER_DATE=GIT_DATE)


def git(*args: str) -> None:
    subprocess.run(["git", "-c", "core.fsmonitor=false", "-c", "user.name=t", "-c", "user.email=t@t", "-c",
                    "commit.gpgsign=false", "-c", "init.defaultBranch=main", *args], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def mkrepo(d: Path, mark: Path, origin: str = "https://github.com/someowner/app.git", dirty: bool = True) -> None:
    """One commit, a locally modified file, origin, and the trap."""
    d.mkdir(parents=True, exist_ok=True)
    git("-C", str(d), "init", "-q")
    (d / "f").write_text("a\n")
    git("-C", str(d), "add", "f")
    git("-C", str(d), "commit", "-q", "-m", "init")
    if dirty:
        (d / "f").write_text("a\nb\n")
    if origin:
        git("-C", str(d), "remote", "add", "origin", origin)
    git("-C", str(d), "config", "core.fsmonitor", f"touch {mark}; false")


def accounts(s: Scenario, members: str = "", www_gid: str = "33") -> None:
    """getent: "me" (our uid, its own group) and www-data."""
    me = f"me:x:{UID}:{GID}::/home/me:/bin/bash\n"
    s.command(["getent", "passwd", str(UID)], me)
    s.command(["getent", "group", str(GID)], f"me:x:{GID}:{members}\n")
    s.command(["getent", "passwd"], me + f"www-data:x:33:{www_gid}::/var/www:/usr/sbin/nologin\n")


def new(ss: Scenarios, dirs: Optional[str] = None) -> Scenario:
    """A scenario with an empty SYSROOT (no key places, no /root, no /home) and one search directory, srv."""
    s = ss.new()
    s.root({})
    (s.d / "srv").mkdir()
    write(s.d / "search_dirs", dirs if dirs is not None else str(s.d / "srv"))
    accounts(s)
    return s


def touch(p: Path, mode: int = 0o644, data: str = "") -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        raw = data.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:   # a lone surrogate outside U+DC80–U+DCFF: as bytes that are not UTF-8
        raw = data.encode("utf-8", "surrogatepass")
    p.write_bytes(raw)
    p.chmod(mode)
    return p


COMPOSER = '{"packages": [{"name": "acme/lib", "version": "v1.2.3"}, {"name": "acme/b", "version": "2.0"}],' \
           ' "packages-dev": [{"name": "phpunit/phpunit", "version": "10.5.0"}]}\n'
NPM2 = json.dumps({"packages": {"": {"dependencies": {"left-pad": "^1", "gone": "^2"}},
                                "node_modules/left-pad": {"version": "1.3.0"},
                                "node_modules/a/node_modules/b": {"version": "0.1.0", "dev": True}}})
NPM1 = json.dumps({"dependencies": {"x": {"version": "1.0.0", "dependencies": {"y": {"version": "2.0.0",
                                                                                   "dev": True}}}}})


def fixed(ss: Scenarios, mark: Path) -> None:
    # lockfiles of each kind, and one of each unsupported kind
    s = new(ss)
    srv = s.d / "srv"
    touch(srv / "php/composer.lock", data=COMPOSER)
    touch(srv / "php/composer.json", data='{"require": {"acme/lib": "^1.2", "php": ">=8.1", "x/y": 3}}')
    touch(srv / "js/package-lock.json", data=NPM2)
    touch(srv / "old/package-lock.json", data=NPM1)
    touch(srv / "old/package.json", data='{"dependencies": {"x": "1", "z": "2"}}')
    touch(srv / "bad/composer.lock", data="{not json")
    touch(srv / "list/composer.lock", data="[1, 2]")
    touch(srv / "types/composer.lock",
          data='{"packages": [{"name": "a", "version": 1}, {"name": "b", "version": "1"}]}')
    touch(srv / "sur/composer.lock", data='{"packages": [{"name": "a\\udce9", "version": "1"}, {"name": "b\\ud800",'
                                          ' "version": "2"}]}')
    touch(srv / "nl/composer.lock", data='{"packages": [{"name": "a\\nD|forged|9", "version": "1|x"}]}')
    for n in sorted(proj.LOCK_NAMES - {"composer.lock", "package-lock.json"}):
        touch(srv / "other" / n)
    touch(srv / "node_modules/p/composer.lock", data=COMPOSER)   # pruned
    touch(srv / "a/b/c/d/e/f/composer.lock", data=COMPOSER)      # depth 7: too deep
    # a directory name with Markdown in it
    s = new(ss)
    touch(s.d / "srv/proj/a`[l](x.example)`<!--/composer.lock", data=COMPOSER)
    # keys: a name with a newline or |
    s = new(ss)
    touch(s.d / "srv/proj/two\nlines|x.key")
    # keys and .env behind a closed directory, and on an open path
    s = new(ss)
    srv = s.d / "srv"
    for p in ("closed/a.key", "closed/.env", "open/.env", "open/.env.example", "open/.env.local", "open/b.pfx"):
        touch(srv / "proj" / p)
    (srv / "proj/closed").chmod(0o700)
    (srv / "proj/open/.env.link").symlink_to("../closed/.env")
    (srv / "proj/open/.env.dangling").symlink_to("nowhere")
    (srv / "proj/open/.env.dir").mkdir()
    # a directory of our group: private, or not (www-data a member, or www-data's main group)
    for members, www in (("", "33"), ("www-data", "33"), ("", str(GID))):
        s = new(ss)
        accounts(s, members, www)
        touch(s.d / "srv/g/k.key", 0o640)
        touch(s.d / "srv/g/.env", 0o640)
        touch(s.d / "srv/w/k.key", 0o644)
        (s.d / "srv/g").chmod(0o750)
        (s.d / "srv/w").chmod(0o710)
        touch(s.d / "srv/o/ssl.key", 0o640)
    # key places, /root and /home under SYSROOT; keys from the collector
    s = new(ss)
    root = s.d / "root"
    touch(root / "etc/ssl/private/a.key", 0o640)
    touch(root / "etc/nginx/ssl/site.key", 0o644)
    touch(root / "etc/letsencrypt/archive/x.org/privkey1.pem", 0o600)
    touch(root / "etc/letsencrypt/archive/x.org/cert1.pem", 0o644)
    for n in ("id_ed25519", "id_rsa.pub", "known_hosts", "known_hosts.old", "authorized_keys", "config", "environment",
              "rc", "backup_key"):
        touch(root / "root/.ssh" / n, 0o644)
    touch(root / "home/jan/.ssh/id_ecdsa", 0o600)
    touch(root / "home/ola/.ssh/id_ed25519_sk", 0o644)
    (root / "home/empty").mkdir()
    (root / "root").chmod(0o700)
    s.collected({"keys_perm.txt": f"{root}/etc/ssl/private/a.key|root:root|644\n/srv/web/b.key|root:root|644\n"
                                  f"{root}/etc/nginx/ssl/site.key\n/srv/odd|x\n\n/srv/m.key|a:b|7777\n"})
    # no directory to search, a root on a dead share, a share inside one, /home on one
    new(ss, "/nonexistent /also/not")
    s = new(ss)
    for d in "abc":
        touch(s.d / "srv" / d / ".env")
    write(s.d / "search_dirs", " ".join(str(s.d / "srv" / d) for d in "abc"))
    write(s.d / "dead_shares", f"{s.d}/srv/a\n{s.d}/srv/b/nfs\n")
    s = new(ss)
    touch(s.d / "root/home/jan/.ssh/id_rsa")
    write(s.d / "dead_shares", f"{s.d}/root/home\n")
    s = new(ss)
    touch(s.d / "root/root/.ssh/id_rsa")
    touch(s.d / "root/etc/ssl/private/z.key")
    write(s.d / "dead_shares", f"{s.d}/root/root\n{s.d}/root/etc/ssl\n")
    # web roots: .git and .env in them, a .env that points into one
    s = new(ss)
    srv = s.d / "srv"
    touch(srv / "site/public/.env")
    (srv / "site/.git").mkdir(parents=True)
    touch(srv / "app/.env.prod")
    (srv / "app/.env.link").symlink_to(srv / "site/public/.env")
    write(s.d / "webroots", f"{srv}/site\n{srv}/site/public\n{s.d}/missing\n")
    # git: the repositories of tests/test_projects.sh
    s = new(ss)
    r = s.d / "srv"
    mkrepo(r / "own", mark)
    mkrepo(r / "shared", mark)
    (r / "shared/.git/config").chmod(0o646)
    mkrepo(r / "packed", mark)
    git("-C", str(r / "packed"), "pack-refs", "--all")
    (r / "packed/.git").chmod(0o777)
    mkrepo(r / "detached", mark)
    git("-C", str(r / "detached"), "checkout", "-q", "--detach")
    (r / "detached").chmod(0o777)
    mkrepo(s.d / "base", mark)
    git("-C", str(s.d / "base"), "worktree", "add", "-q", "-b", "feature", str(r / "linked"))
    mkrepo(r / "evil", mark)
    (r / "evil/.git").chmod(0o777)
    (r / "evil/.git/HEAD").write_text("ref: refs/heads/../../../../etc/passwd\n")
    mkrepo(r / "clean", mark, origin="git@gitlab.example.com:group/sub/proj.git", dirty=False)
    mkrepo(r / "noorigin", mark, origin="")
    mkrepo(r / "include", mark)
    with open(r / "include/.git/config", "a") as f:
        f.write('[includeIf "gitdir:/x/"]\n\tpath = /nowhere\n')
    mkrepo(r / "groupw", mark)
    (r / "groupw/.git/config").chmod(0o664)
    mkrepo(r / "vendor/lib", mark)   # pruned
    mkrepo(r / "newline", mark, origin="")   # git gives a URL with a newline in it
    with open(r / "newline/.git/config", "a") as f:
        f.write('[remote "origin"]\n\turl = "https://h/own/a\\nb/c/r.git"\n')
    # git: plain-text .git directories, read without git
    s = new(ss)
    r = s.d / "srv"
    r.chmod(0o777)
    texts = {
        "reftable": ("ref: refs/heads/.invalid\n", None, None),
        "sha256": ("a" * 64 + "\n", None, None),
        "short": ("abc\n", None, None),
        "loose": ("ref: refs/heads/dev/x\n", "0123456789abcdef0123456789abcdef01234567\n", None),
        "badloose": ("ref: refs/heads/m\n", "nope\n", None),
        "pack": ("ref: refs/heads/m\n", None, "# pack-refs\n1111111111111111111111111111111111111111 refs/heads/x\n"
                                              "2222222222222222222222222222222222222222 refs/heads/m\n"),
        "crlf": ("ref: refs/heads/m\r\n", None, None),
        "nohead": (None, None, None),
    }
    configs = ['[remote "origin"]\n\turl = https://u:p@git.example.com/a/b/c.git\n',
               '[core]\n[ Remote  "origin" ]\n  URL="ssh://git@h:22/team/x.git"  \n',
               '[remote "upstream"]\n\turl = https://x/y/z\n[remote "origin"]\n\tfetch = +x\n\turl =/srv/repos/me/r\n',
               '[remote "origin"] \n\turl = \n', "", '[remote "origin"]\nurl=\xe9\xff/owner/r\n']
    for i, (name, (head, loose, packed)) in enumerate(texts.items()):
        g = r / name / ".git"
        g.mkdir(parents=True)
        if head is not None:
            write(g / "HEAD", head)
        if loose is not None:
            ref = head.split()[1]
            write(g / ref, loose)
        if packed is not None:
            write(g / "packed-refs", packed)
        write(g / "config", configs[i % len(configs)])
    sub = r / "sub"   # a .git file: relative gitdir, commondir
    write(sub / ".git", "gitdir: ../modules/sub\n")
    write(r / "modules/sub/HEAD", "ref: refs/heads/main\n")
    write(r / "modules/sub/commondir", "../common\n")
    write(r / "modules/common/refs/heads/main", "3333333333333333333333333333333333333333\n")
    write(r / "modules/common/config", '[remote "origin"]\n\turl = git@h:a/b.git\n')
    write(r / "empty/.git", "nothing here\n")
    (r / "link").mkdir()
    (r / "link/.git").symlink_to(r / "sub/.git")
    # git not installed
    s = new(ss)
    mkrepo(s.d / "srv/own", mark)
    s.has("git", False)


# --- generated scenarios ------------------------------------------------------------------------------------------
NAMES = ["a", "b", "app", "x y", "q|r", "t`k", "[l](u)", "<!--", "é", "\udce9", "n\nl", "\\n", "-n", ".hidden",
         "node_modules", "vendor", ".cache", "__pycache__", "*", "v1"]
FILES = [".env", ".env.local", ".env.example", ".env.sample", ".envrc", "a.key", "b.p12", "c.pfx", "d.jks", "id_rsa",
         "id_dsa", "id_ecdsa", "id_ed25519", "id_x_sk", "my-privkey.pem", "private.pem", "cert.pem", "composer.lock",
         "package-lock.json", "yarn.lock", "requirements.txt", "go.sum", "x.key.bak"]
MODES = [0o600, 0o640, 0o644, 0o604, 0o660, 0o666, 0o400, 0o000]
DMODES = [0o755, 0o750, 0o710, 0o700, 0o711, 0o701, 0o751, 0o775, 0o777]


def rnd_json(r: random.Random, depth: int = 0):
    k = r.random()
    if depth > 3 or k < 0.3:
        return r.choice(["1.0.0", "v2.3", "", "^1", 1, None, True, "a|b", "x\ny", "\udce9", "é", "\ud800", 1.5, "dev"])
    if k < 0.6:
        return [rnd_json(r, depth + 1) for _ in range(r.randint(0, 3))]
    keys = ["name", "version", "dev", "packages", "packages-dev", "dependencies", "require", "", "node_modules/a",
            "node_modules/x/node_modules/y", "b"]
    return {r.choice(keys): rnd_json(r, depth + 1) for _ in range(r.randint(0, 4))}


def rnd_lock(r: random.Random, name: str) -> str:
    if r.random() < 0.15:
        return r.choice(["", "{", "null", "[]", "{}"])
    pk = [{"name": r.choice(NAMES + ["acme/lib", "x/y"]), "version": r.choice(["1.0", "v2.0.1", "", 3, "dev-main"])}
          for _ in range(r.randint(0, 4))]
    if r.random() < 0.3:
        pk.append(rnd_json(r))
    if name == "composer.lock":
        d = {"packages": pk, "packages-dev": [x for x in pk if r.random() < 0.3]}
    elif r.random() < 0.5:
        d = {"packages": {"": {"dependencies": {x.get("name", "z") if isinstance(x, dict) else "z": "^1"
                                                for x in pk}}}}
        for x in pk:
            if isinstance(x, dict):
                d["packages"]["node_modules/" + str(x.get("name"))] = {"version": x.get("version", ""),
                                                                        "dev": r.random() < 0.3}
    else:
        d = {"dependencies": {str(x.get("name")) if isinstance(x, dict) else "q": {"version": "1", "dependencies":
                              rnd_json(r) if r.random() < 0.2 else {}} for x in pk}}
    if r.random() < 0.2:
        d = rnd_json(r) if r.random() < 0.5 else {**d, **{r.choice(["packages", "dependencies"]): rnd_json(r)}}
    return json.dumps(d, ensure_ascii=r.random() < 0.5)


def random_projects(r: random.Random, ss: Scenarios, mark: Path) -> None:
    s = new(ss)
    srv = s.d / "srv"
    accounts(s, r.choice(["", "", "www-data", "me", "me,www-data"]), r.choice(["33", str(GID)]))
    dirs = [srv]
    for _ in range(r.randint(0, 12)):
        d = r.choice(dirs) / r.choice(NAMES)
        if not d.exists() or d.is_dir():
            d.mkdir(exist_ok=True)
            dirs.append(d)
    made = []
    for _ in range(r.randint(0, 14)):
        f = r.choice(dirs) / r.choice(FILES)
        if f.exists() or f.is_symlink():
            continue
        if r.random() < 0.1:
            f.symlink_to(r.choice([".env", "../a.key", "/nonexistent", str(r.choice(dirs))]))
            continue
        data = rnd_lock(r, f.name) if f.name in ("composer.lock", "package-lock.json") else ""
        touch(f, r.choice(MODES), data)
        made.append(f)
        if f.name == "composer.lock" and r.random() < 0.5:
            touch(f.parent / "composer.json", data=json.dumps({"require": rnd_json(r) if r.random() < 0.3 else
                                                               {"acme/lib": "^1", "php": "8"}}))
        if f.name == "package-lock.json" and r.random() < 0.5:
            touch(f.parent / "package.json", data=json.dumps({"dependencies": {"x": "1", "acme/lib": "2"}}))
    for _ in range(r.randint(0, 2)):   # plain-text repositories
        g = r.choice(dirs) / ".git"
        if g.exists():
            continue
        g.mkdir()
        write(g / "HEAD", r.choice(["ref: refs/heads/main\n", "ref: refs/heads/a/../b\n", "f" * 40 + "\n",
                                    "ref: refs/heads/\udce9\n", ""]))
        if r.random() < 0.6:
            write(g / "refs/heads/main", r.choice(["1234567" * 5 + "89abc\n", "x\n", ""]))
        write(g / "config", r.choice(['[remote "origin"]\n url = https://h/o/g/r.git\n', '[remote "origin"]\nurl\n',
                                      "[include]\n", '[remote "origin"]\n\turl = "a b/c/d"\n']))
    if r.random() < 0.3:
        repo = r.choice(dirs) / "repo"
        if not repo.exists():
            mkrepo(repo, mark, origin=r.choice(["https://github.com/someowner/app.git", "h:x", "/a/b/c", ""]),
                   dirty=r.random() < 0.5)
            if r.random() < 0.5:
                (repo / ".git/config").chmod(r.choice([0o664, 0o646, 0o644]))
    for d in dirs[1:]:
        if r.random() < 0.3:
            d.chmod(r.choice(DMODES))
            if r.random() < 0.2:
                os.chown(d, -1, r.choice([GID, 4, 100]))
    for f in made:
        if r.random() < 0.15:
            os.chown(f, -1, r.choice([GID, 4, 100]))
    if r.random() < 0.3:
        write(s.d / "webroots", "".join(f"{r.choice(dirs)}\n" for _ in range(r.randint(1, 2))))
    if r.random() < 0.3:
        lines = [f"{r.choice(made) if made else '/x'}|{r.choice(['root:root', 'a:ssl-cert', 'b:www-data', ''])}|"
                 f"{r.choice(['644', '640', '600', '', 'x', '4'])}" for _ in range(r.randint(0, 3))]
        s.collected({"keys_perm.txt": "".join(x + "\n" for x in lines)})
    if r.random() < 0.2:
        for p in r.sample(["etc/ssl/private/k.key", "root/.ssh/id_rsa", "home/u/.ssh/key", "etc/nginx/ssl/n.pem"], 2):
            touch(s.d / "root" / p, r.choice(MODES))
    if r.random() < 0.15:
        plain = [d for d in dirs if not any(c in str(d) for c in "*?[ \n")]   # Bash would expand * ? [ (§8)
        write(s.d / "search_dirs", f"{srv} {r.choice(plain)} {s.d}/none")
    if r.random() < 0.1:
        write(s.d / "dead_shares", f"{r.choice(dirs)}\n")


def unlock(top: Path) -> None:
    """Back to modes the scenarios can be removed with."""
    for dirpath, dirnames, _ in os.walk(top):
        for n in dirnames:
            p = Path(dirpath) / n
            if not p.is_symlink():
                p.chmod(0o755)
    top.chmod(0o755)


class SameAsBash(unittest.TestCase):
    def compare(self, ss: Scenarios) -> None:
        for lang in ("en", "pl"):
            for i, (s, ref) in enumerate(zip(ss.all, ss.bash("section_projects", lang, patch=PATCH))):
                with self.subTest(lang=lang, scenario=i):
                    self.assertEqual(s.python(proj.section_projects, lang), ref)

    def test_scenarios(self):
        ss = Scenarios()
        ss.top.chmod(0o755)   # the directories up to the scenarios let others pass
        mark = ss.top / "TRAP_RAN"
        try:
            fixed(ss, mark)
            r = random.Random(12)
            for _ in range(300):
                random_projects(r, ss, mark)
            self.compare(ss)
            self.assertFalse(mark.exists(), "a command from a repository config ran")
        finally:
            unlock(ss.top)
            ss.close()

    def test_mask_repo_url(self):
        r = random.Random(5)
        parts = ["https://", "ssh://", "git@", "h", "github.com", ":", "/", "//", "owner", "ab", "é", "\udce9", " ",
                 "\n", "x.git", "1", "+", "-", "a:b"]
        urls = ["", "/", "a/b", "/a/b/c", "h:/x", "h:x", "https://h/", "https://h/a/"]
        urls += ["".join(r.choice(parts) for _ in range(r.randint(1, 8))) for _ in range(2000)]
        enc = [u.encode("utf-8", "surrogateescape") for u in urls]
        out = bash('for u; do mask_repo_url "$u"; printf "\\0"; done', *(e.decode("utf-8", "surrogateescape")
                                                                       for e in enc)).split(b"\0")[:-1]
        for u, ref in zip(urls, out):
            with self.subTest(url=u):
                self.assertEqual(proj.mask_repo_url(u).encode("utf-8", "surrogateescape"), ref)
        m = proj.mask_repo_url
        self.assertEqual(m("https://github.com/someowner/app.git"), "https://github.com/som***/app.git")
        self.assertEqual(m("git@h:group/sub/r.git"), "git@h:gro***/s***/r.git")
        self.assertEqual(m("/srv/git/owner/repo"), "/srv/git/own***/repo")
        self.assertEqual(m("https://h/a//b/"), "https://h/a***/***/b")
        self.assertEqual(m("plain"), "plain")


if __name__ == "__main__":
    unittest.main()
