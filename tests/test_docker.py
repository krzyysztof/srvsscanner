"""Section 9 (Docker): the same findings, body, skipped notes, appendix and package inventory as the Bash version —
the scenario of tests/test_docker.sh (its fake docker CLI, as scenario files) and hundreds of generated ones: odd
docker output, values an image chooses, the socket, daemon.json, --no-containers."""
from __future__ import annotations

import random
import socket
import sys
import time
import unittest
from pathlib import Path
from typing import List

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib import section  # noqa: E402
from tests.sectionref import FAKED as BASE, NOW, Scenario, Scenarios, write  # noqa: E402

docker = section("09-docker")
FAKED = BASE + ("docker",)
PATCH = r'''s#([ (])/(etc|var|lib|usr)/#\1"$SYSROOT"/\2/#g'''   # the socket, daemon.json, Docker's configuration
ALSO = ("docker_tcp_hosts",)
INFO = "29.1.2|overlayfs|/var/lib/docker|false|2|3|2|1|3|[\"name=apparmor\",\"name=seccomp,profile=builtin\"]\n"


def dk(s: Scenario, *args: str, out: str = "", rc: int = 0) -> None:
    s.command(["docker", *args], out, rc)


def info(s: Scenario, out: str = INFO) -> None:
    dk(s, "info", "--format", docker.INFO_TPL, out=out)


def inspect(s: Scenario, ids: List[str], out: str, rc: int = 0) -> None:
    dk(s, "inspect", "--format", docker.CONTAINER_TPL, *ids, out=out, rc=rc)


def exec_(s: Scenario, cid: str, probe: str = "", top: str = "", php_m: str = "", php_r: str = "",
          pkgs: str = "") -> None:
    dk(s, "exec", cid, "sh", "-c", docker.PROBE, out=probe)
    dk(s, "top", cid, "-eo", "pid,user,comm", out=top)
    dk(s, "exec", cid, "php", "-m", out=php_m)
    dk(s, "exec", cid, "php", "-r", docker.PHP_INI, out=php_r)
    dk(s, "exec", cid, "sh", "-c", docker.PROBE_PACKAGES, out=pkgs)


def images(s: Scenario, ids: List[str], ls: str, out: str) -> None:
    dk(s, "image", "ls", "-q", "--no-trunc", out=ls)
    dk(s, "image", "inspect", "--format", docker.IMAGE_TPL, *ids, out=out)


def networks(s: Scenario, ls: str, ids: List[str], out: str, vols: str) -> None:
    dk(s, "network", "ls", "-q", out=ls)
    dk(s, "network", "inspect", "--format", docker.NETWORK_TPL, *ids, out=out)
    dk(s, "volume", "ls", "-q", out=vols)


def new(ss: Scenarios) -> Scenario:
    s = ss.new()
    s.root({})
    s.has("docker", True)
    return s


def fixture(ss: Scenarios, flags=()) -> Scenario:
    """The fake docker of tests/fixtures/docker: values an image chose (| in USER, a VOLUME path, a label, a seccomp
    profile — docker's template turns them into ?), a command in VERSION_ID, Markdown in a path."""
    s = new(ss)
    for f in flags:
        write(s.d / f, "")
    info(s)
    dk(s, "compose", "version", "--short", out="2.40.3\n")
    dk(s, "compose", "ls", "-a", out="NAME STATUS CONFIG FILES\nshop running(2) /srv/shop/docker-compose.yml\n")
    ids = ["aaa111", "bbb222", "ccc333", "ddd444"]
    dk(s, "ps", "-aq", "--no-trunc", out="".join(i + "\n" for i in ids))
    inspect(s, ids, "" if "inspect_fails" in flags else
            "/shop-app-1|shop-app|sha256:img1|running||0|false|unless-stopped||false|shop_default|0|||"
            "127.0.0.1:9001->9000/tcp |/srv/shop/storage->/var/www/html/storage(rw) |shop|app|aaa111\n"
            "/shop-cache-1|redis:latest|sha256:img2|running|unhealthy|7|true|unless-stopped||false|shop_default|"
            "1073741824|||:6379->6379/tcp |cache_data->/data(rw) |shop|cache|bbb222\n"
            "/legacy-1|nginx:1.25|sha256:img3|exited||0|false|no|nginx|true|host|0|SYS_ADMIN |seccomp=unconfined | |"
            "/var/run/docker.sock->/var/run/docker.sock(rw) |||ccc333\n"
            "/evil-1|evil:1|sha256:img4|running||0|false|no|app?false?bridge?1??????x?y|true|host|0||"
            "seccomp={\"comment\":\"a?b\"} ||/var/lib/docker/volumes/abc/_data->"
            "/data?x<!--[v](https://e.example/v)(rw) "
            "/var/run/docker.sock->/var/run/docker.sock(rw) |evil?y|web|ddd444\n",
            rc=1 if "inspect_fails" in flags else 0)
    exec_(s, "aaa111", "system|Debian GNU/Linux 12 (bookworm)|debian|12\nphp|8.4.15\n",
          "PID USER COMMAND\n10 root php-fpm\n11 www-data php-fpm\n", "[PHP Modules]\nCore\npdo_pgsql\n",
          "expose_php|1\nallow_url_include|1\n", "ii |openssl|3.0.15-1~deb12u1|openssl|3.0.15-1~deb12u1\n")
    exec_(s, "bbb222", "system|Alpine Linux v3.20|alpine|3.20.3\nredis-server|Redis server v=7.4.1\n",
          "PID USER COMMAND\n20 redis redis-server\n", pkgs="ii |zlib|1:1.2.13|zlib1g|1:1.2.13\n")
    exec_(s, "ddd444", "system|Alpine Linux v3.20|alpine|3.20;touch PWNED-BY-IMAGE;/e;#\n",
          pkgs="apk|musl-1.2.5-r0\napk|py3-six-1.16.0-r9\n")
    imgs = ["sha256:img1", "sha256:img2", "sha256:img3", "sha256:img4"]
    images(s, imgs, "".join(i + "\n" for i in imgs),
           "sha256:img1|shop-app:latest ||2026-12-01T10:00:00Z|612000000\n"
           "sha256:img2|redis:latest |redis@sha256:abcdef0123456789abcdef |2020-01-01T10:00:00Z|120000000\n"
           "sha256:img3|nginx:1.25 |nginx@sha256:1234 |2019-06-01T10:00:00Z|190000000\n"
           "sha256:img4|evil:1 ||0001-01-01T00:00:00Z|1000\n")
    networks(s, "n1\nn2\n", ["n1", "n2"], "shop_default|bridge|false|2\nshop_internal|bridge|true|1\n", "cache_data\n")
    return s


def mksock(path: Path, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    sk = socket.socket(socket.AF_UNIX)
    sk.bind(str(path))
    sk.close()
    path.chmod(mode)


# --- generated scenarios -------------------------------------------------------------------------------------------

def ago(days: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(NOW - days * 86400))


NAMES = ["/app-1", "/web", "db", "/\udce9x", "/a*b_c", "/[x](y)", "/a`b", "", "/a\\nb", "/x\\101", "/Ünï"]
POOL = {
    "image": ["nginx:1.25", "redis:latest", "<x>", "", "a|b"],
    "state": ["running", "running", "exited", "restarting", "", "paused"],
    "health": ["", "", "healthy", "unhealthy", "starting"],
    "restarts": ["0", "7", "08", "010", "5", "6", "abc", "", "99999999999999999999", "0x9"],
    "oom": ["false", "true", ""],
    "policy": ["no", "always", "unless-stopped", ""],
    "user": ["", "app", "1000:1000", "a?b", "\udcff"],
    "priv": ["false", "false", "true", "True"],
    "net": ["bridge", "host", "default", "container:x", "hostx"],
    "mem": ["0", "0", "1073741824", "", "x", "524288", "-1"],
    "caps": ["", "", "SYS_ADMIN ", "NET_ADMIN CHOWN ", "ALL ", "CHOWN ", "sys_admin "],
    "secopt": ["", "", "seccomp=unconfined ", "apparmor=unconfined ", "no-new-privileges ", "label=disable "],
    "ports": ["", "127.0.0.1:9001->9000/tcp ", ":6379->6379/tcp ", ":::80->80/tcp ", "[::]:443->443/tcp ",
              "0.0.0.0:22->22/tcp :8080->80/tcp ", "  :1->1/udp  ", "192.0.2.1:53->53/udp ", ":x->1/tcp "],
    "mounts": ["", "/srv/a->/data(rw) ", "/var/run/docker.sock->/var/run/docker.sock(rw) ", "/->/host(ro) ",
               "vol->/x(rw) /->/y(rw) ", "/x\udce9->/y(ro) ", "/run/docker.sock->/s(ro) ", "a/->/b(rw) "],
    "project": ["", "", "shop", "a`b"],
    "service": ["", "app", "cache"],
}
IMG_IDS = ["sha256:" + c * 12 for c in "abcdef"]
PROBES = ["system|Debian GNU/Linux 12 (bookworm)|debian|12\nphp|8.4.15\n",
          "system|Alpine Linux v3.20|alpine|3.20.3\nredis-server|Redis server v=7.4.1\n",
          "system|Ubuntu 24.04.1 LTS|ubuntu|24.04\nnode|v20.1.0\nphp|8.3.0|x|y\n",
          "system|Ubuntu 25.10|ubuntu|25.10\n", "system|?||\n", "\n", "",
          "system|Alpine|alpine|3.20;touch PWNED;/e;#\nphp|\n", "php|8.1\n\nnginx|nginx version: 1.2\n",
          "system|Debian|debian|12.5\nsystem|Alpine|alpine|v3\n", "x|\udce9|y\n", "system|A\\nB|debian|11\\n\n"]
TOPS = ["PID USER COMMAND\n10 root php-fpm\n11 www-data php-fpm\n", "", "PID USER COMMAND\n",
        "PID USER COMMAND\n20 redis redis-server\n20 redis redis-server\n1 root\n", "only\n  5   a   b c\n",
        "PID USER COMMAND\n2 \udce9 x\n3 b a"]
PHP_M = ["[PHP Modules]\nCore\npdo_pgsql\n\n[Zend Modules]\nZend OPcache\n", "", "b\na\nb\n", "[x\n\udce9\nok"]
PHP_R = ["expose_php|1\nallow_url_include|1\n", "expose_php|On\nallow_url_include|on\n",
         "expose_php|0\nallow_url_include|Off\n", "", "|x\nmemory_limit|128M|y\nexpose_php|1", "allow_url_include|1 \n"]
PKGS = ["ii |openssl|3.0.15-1~deb12u1|openssl|3.0.15-1~deb12u1\nii |zlib|1:1.2.13|zlib1g|1:1.2.13\n",
        "apk|musl-1.2.5-r0\napk|py3-six-1.16.0-r9\napk|busybox-1.36.1-r29\n", "", "\n",
        "apk|noversion\napk|-1.0-r1\napk|a-b-c-1.0_rc1-r10\nx|y-1-r1\n\napk|z-1-r1|extra\n",
        "ii |b|2|b|2\nii |a|1|a|1\nii |a|1|a1|1\n\nno separators\n", "apk|\udce9-1.0-r0\nii |x|1|x|1\n"]


def random_container(r: random.Random, cid: str) -> str:
    f = [r.choice(NAMES), r.choice(POOL["image"]), r.choice(IMG_IDS + [""]), r.choice(POOL["state"]),
         r.choice(POOL["health"]), r.choice(POOL["restarts"]), r.choice(POOL["oom"]), r.choice(POOL["policy"]),
         r.choice(POOL["user"]), r.choice(POOL["priv"]), r.choice(POOL["net"]), r.choice(POOL["mem"]),
         r.choice(POOL["caps"]), r.choice(POOL["secopt"]), r.choice(POOL["ports"]), r.choice(POOL["mounts"]),
         r.choice(POOL["project"]), r.choice(POOL["service"]), cid]
    x = r.random()
    if x < 0.05:
        f = f[:r.randint(1, 18)]
    elif x < 0.1:
        f.append("extra")
    return "|".join(f)


def random_docker(r: random.Random, s: Scenario) -> None:
    if r.random() < 0.04:
        s.has("docker", False)
        return
    x = r.random()
    info(s, "" if x < 0.04 else r.choice([INFO, INFO, "1|2|3\n", "a|b|c|d|e|f|g|h|i|[\"name=rootless\",\"name=seccomp,"
                                                                   "profile=default\"]\nsecond|line\n",
                                         "\udce9|x|y|z|1|2|3|4|5|[name=cgroupns]"]))
    dk(s, "compose", "version", "--short", out=r.choice(["2.40.3\n", "", "v2\n\n"]))
    dk(s, "compose", "ls", "-a", out=r.choice(["NAME STATUS\nshop running(2)\n", "", "```\n x", "a\n   ```b\n"]))
    if r.random() < 0.15:
        write(s.d / "no_containers", "")
    if r.random() < 0.25:
        mksock(s.d / "root/var/run/docker.sock", r.choice([0o660, 0o666, 0o600, 0o2777, 0o604]))
    elif r.random() < 0.05:
        write(s.d / "root/var/run/docker.sock", "")
    if r.random() < 0.25:
        write(s.d / "root/etc/docker/daemon.json", r.choice([
            '{ "hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2376"] }\n',
            '{ "log-driver": "syslog", "log-opts": { "syslog-address": "tcp://192.0.2.10:514" } }\n',
            '{\n  "live-restore": true\n}', "```\n{}\n"]))
    if r.random() < 0.1:
        s.command(["systemctl", "show", "docker", "-p", "ExecStart", "--value"],
                  "{ path=/usr/bin/dockerd ; argv[]=/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375 }\n")

    ids = r.sample(["aaa111", "bbb222", "ccc333", "ddd444", "eee555"], r.randint(0, 4))
    ls = "".join(i + "\n" for i in ids)
    if ids and r.random() < 0.1:
        ls = ls[:-1]
    if r.random() < 0.05:
        ls, ids = "\n", [""]
    dk(s, "ps", "-aq", "--no-trunc", out=ls)
    lines = [random_container(r, i if r.random() < 0.9 else r.choice(["zzz", "a|b", ""])) for i in ids]
    out = "".join(x + "\n" for x in lines)
    if out and r.random() < 0.1:
        out = out[:-1]
    if ids and r.random() < 0.08:
        out = ""
    inspect(s, ids, out, rc=r.choice([0, 0, 0, 1]))
    for i in ids:
        exec_(s, i, r.choice(PROBES), r.choice(TOPS), r.choice(PHP_M), r.choice(PHP_R), r.choice(PKGS))

    imgs = r.sample(IMG_IDS, r.randint(0, 4))
    ls = "".join(i + "\n" for i in imgs) + (r.choice(imgs) + "\n" if imgs and r.random() < 0.2 else "")
    if r.random() < 0.05:
        ls += "\n"
    uniq = sorted(set(ls.split("\n")[:-1]))
    rows = []
    for i in uniq:
        rows.append("|".join([i, r.choice(["", "nginx:1.25 ", "redis:latest ", "a:latest b:1 ", "x:latestish ",
                                           "<y> "]),
                              r.choice(["", "redis@sha256:abcdef0123456789abcdef ", "a@b@c ", "n@sha256:1 m@x "]),
                              r.choice([ago(10), ago(100), ago(91), ago(90.5), "0001-01-01T00:00:00Z",
                                        "1980-01-01T00:00:00Z", "", "garbage", "2024-05-01T12:34:56.123456789+02:00",
                                        "2019-06-01T10:00:00Z", "2020-02-30T00:00:00Z", ago(-3)]),
                              r.choice(["612000000", "", "x", "0", "1000"])]))
    out = "".join(x + "\n" for x in rows)
    if out and r.random() < 0.1:
        out = out[:-1]
    images(s, uniq, ls, out)
    nets = r.sample(["n1", "n2", "n3"], r.randint(0, 3))
    networks(s, "".join(n + "\n" for n in nets), nets,
             r.choice(["shop_default|bridge|false|2\nshop_internal|bridge|true|1\n", "", "b|x|1|0\na|y|true|3|4",
                       "host|host|false|0\nnone|null|false|0\n"]),
             r.choice(["", "cache_data\n", "b\na", "x,y\n\nz\n", "\n"]))


class SameAsBash(unittest.TestCase):
    def compare(self, ss: Scenarios) -> None:
        for lang in ("en", "pl"):
            for i, (s, ref) in enumerate(zip(ss.all, ss.bash("section_docker", lang, patch=PATCH, also=ALSO))):
                with self.subTest(lang=lang, scenario=i):
                    self.assertEqual(s.python(docker.section_docker, lang), ref)

    def test_scenarios(self):
        ss = Scenarios(FAKED)
        try:
            s = fixture(ss)
            findings, body, _, appendix, _, _, inventory = (x.decode() for x in s.python(docker.section_docker))
            self.assertNotIn("TRAP_SECRET", body + findings)
            self.assertTrue(any(f.startswith("CRIT\t") and "\tevil-1: privileged" in f for f in findings.split("\n")))
            self.assertIn("Alpine:v3.20|musl|1.2.5-r0|container evil-1", inventory)
            self.assertIn("Debian:12|openssl|3.0.15-1~deb12u1|container shop-app-1", inventory)
            fixture(ss, ["no_containers"])
            fixture(ss, ["inspect_fails"])
            for daemon in ('{ "log-driver": "syslog", "log-opts": { "syslog-address": "tcp://192.0.2.10:514" } }\n',
                           '{\n  "hosts": [\n    "unix:///var/run/docker.sock",\n    "tcp://0.0.0.0:2376"\n  ]\n}\n'):
                write(fixture(ss).d / "root/etc/docker/daemon.json", daemon)
            mksock(fixture(ss).d / "root/var/run/docker.sock", 0o666)
            mksock(fixture(ss).d / "root/var/run/docker.sock", 0o660)
            new(ss).has("docker", False)
            info(new(ss), "")
            r = random.Random(9)
            for _ in range(300):
                random_docker(r, new(ss))
            self.compare(ss)
        finally:
            ss.close()


if __name__ == "__main__":
    unittest.main()
