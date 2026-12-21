"""Section 3: software versions on the host — ported from offline/lib/03-software.sh (v0.2.2)."""
from __future__ import annotations

import os
import re

from .context import Context
from .helpers import join_list, lines_of, version_of
from .report import Report
from .sed import ere
from .shell import ANY, c_order, cmdsub, count_lines, cut_field, glob, sed_p, words

PROGRAMS = [   # program|version arguments
    "php|-v", "composer|--version", "python3|--version", "pip3|--version", "node|--version", "npm|--version",
    "java|-version", "go|version", "ruby|--version", "perl|-v",
    "docker|--version", "containerd|--version", "runc|--version",
    "nginx|-v", "apache2|-v", "httpd|-v", "caddy|version", "haproxy|-v",
    "psql|--version", "mysql|--version", "mariadb|--version", "redis-server|--version",
    "sshd|-V", "ssh|-V", "openssl|version", "gpg|--version",
    "git|--version", "curl|--version", "wget|--version", "rsync|--version", "rclone|version",
    "sudo|--version", "bash|--version", "systemctl|--version",
    "certbot|--version", "fail2ban-client|--version", "ufw|version", "nft|--version", "iptables|--version",
    "dotnet|--version", "rustc|--version", "deno|--version", "bun|--version",
    "mysqld|--version", "mariadbd|--version", "mongod|--version", "memcached|-V", "varnishd|-V",
    "lighttpd|-v", "traefik|version", "supervisord|--version",
    "postconf|-d mail_version", "exim4|-bV", "dovecot|--version", "named|-v", "smbd|--version",
    "vsftpd|-v", "proftpd|-v", "openvpn|--version", "wg|--version",
    "podman|--version", "k3s|--version", "helm|version --short", "lxd|--version", "kubectl|version --client",
    "7z|", "7zz|", "ollama|--version", "tailscale|version", "snap|version",
]

# Run from "/": a go.mod or rust-toolchain file where the scan was started would make go / rustup download a
# toolchain. The variables keep them (and dotnet's telemetry) off the network anyway.
TOOL_ENV = {"GOTOOLCHAIN": "local", "RUSTUP_AUTO_INSTALL": "0", "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
            "COMPOSER_ALLOW_SUPERUSER": "1"}

_BASENAME = re.compile(ANY + "*/")
_DIST_INFO = re.compile(ere(r"\.dist-info$"))
_JSON_VERSION = re.compile(ere(r'^[[:space:]]*"version":[[:space:]]*"([^"]+)".*'))
NODE_DIRS = ("/usr/local/lib/node_modules/*", "/usr/local/lib/node_modules/@*/*", "/usr/lib/node_modules/*",
             "/usr/lib/node_modules/@*/*")


def _no_usr(p: str) -> str:
    """${P#/usr}"""
    return p[4:] if p.startswith("/usr") else p


def package_of(ctx: Context, path: str) -> str:
    """"package version" from dpkg for a file (usrmerge: /bin ↔ /usr/bin); "" if no package has it."""
    if not ctx.has("dpkg-query"):
        return ""
    real = os.path.realpath(path)   # readlink -f
    p = ""
    for c in (path, real, _no_usr(path), _no_usr(real)):
        out = lines_of(ctx.run(["dpkg", "-S", c]).out)
        p = cmdsub(cut_field(out[0], ":", 1)) if out else ""   # | head -n1 | cut -d: -f1
        if p:
            break
    if not p or "," in p or p.startswith("diversion"):
        return ""
    return f"{p} {cmdsub(ctx.run(['dpkg-query', '-W', '-f=${Version}', p]).out)}"


def pip_packages(ctx: Context) -> str:
    """ls -d /usr/local/lib/python3*/dist-packages/*.dist-info | sed -E 's#.*/##; s#\\.dist-info$##' | sort"""
    found = [ctx.sysroot + p for p in glob(ctx.sysroot, "/usr/local/lib/python3*/dist-packages/*.dist-info")]
    listing = "".join(p + "\n" for p in sorted((p for p in found if os.path.lexists(p)), key=c_order))
    names = [_DIST_INFO.sub("", _BASENAME.sub("", line, count=1), count=1) for line in lines_of(listing)]
    return cmdsub("".join(n + "\n" for n in sorted(names, key=c_order)))


def npm_packages(ctx: Context) -> str:
    """Global npm packages: "name version" lines."""
    npm = ""
    for pattern in NODE_DIRS:
        for d in glob(ctx.sysroot, pattern):
            if not os.path.isfile(ctx.sys(d + "/package.json")):
                continue
            v = cmdsub((lines_of(sed_p(ctx.read_sys(d + "/package.json") or "", _JSON_VERSION, r"\1")) or [""])[0])
            npm += f"{d.split('node_modules/', 1)[1]} {v}\n"   # ${d#*node_modules/}
    return npm


def section_software(r: Report, ctx: Context) -> None:
    t = r.t
    r.h2(t("s_software"))
    r.header(t("h_program"), t("h_version"), t("h_path"), t("h_package"))
    manual = []
    for e in PROGRAMS:
        name, args = e.split("|", 1)
        path = ctx.which(name)
        if not path or not path.startswith("/"):
            continue
        ver = version_of(ctx.run([path, *words(args)], timeout=10, merge_stderr=True, cwd="/", env_extra=TOOL_ENV).out)
        pkg = package_of(ctx, path)
        if not pkg:
            if path.startswith("/snap/"):
                pkg = "snap"
            else:
                pkg = t("not_apt")
                manual.append(name)
        r.row(name, ver, path, pkg)
    if manual:
        r.finding("INFO", "f_manual", join_list(manual))

    py = pip_packages(ctx)
    if py:
        r.h3(t("h3_pip"))
        r.block(py.split("\n"))
        r.finding("INFO", "f_pip", str(count_lines(py)))
    npm = npm_packages(ctx)
    if npm:
        r.h3(t("h3_npm"))
        r.block(sorted(set(lines_of(npm)), key=c_order))   # sort -u
    if ctx.has("snap"):
        snaps = cmdsub(ctx.run(["snap", "list"], timeout=15).out)
        if snaps:
            r.out("", t("snap_count", str(count_lines(snaps) - 1)))
            r.appx("", "### Snap", "")
            r.appx_block(snaps.split("\n"))
    if ctx.has("flatpak"):
        fp = cmdsub(ctx.run(["flatpak", "list", "--columns=application,version"], timeout=15).out)
        if fp:
            r.appx("", "### Flatpak", "")
            r.appx_block(fp.split("\n"))
