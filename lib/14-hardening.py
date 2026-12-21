"""Section 14: system hardening — ported from offline/lib/14-hardening.sh (v0.2.2)."""
from __future__ import annotations

import grp
import os
import pwd
import re
from pathlib import Path
from typing import List

from .context import Context
from .helpers import join_list, lines_of, yn
from .report import Report
from .sed import ere
from .shell import arith, c_order, cmdsub, count_lines, echo, glob, grep

# key, recommended — recommended "0": must be 0; otherwise: at least that. Meaning: text sysctl_<key>
SYSCTL_CHECKS = [
    ("kernel.randomize_va_space", "2"), ("kernel.kptr_restrict", "1"), ("kernel.dmesg_restrict", "1"),
    ("kernel.yama.ptrace_scope", "1"), ("kernel.unprivileged_bpf_disabled", "1"), ("fs.protected_symlinks", "1"),
    ("fs.protected_hardlinks", "1"), ("fs.suid_dumpable", "0"), ("net.ipv4.tcp_syncookies", "1"),
    ("net.ipv4.conf.all.rp_filter", "1"), ("net.ipv4.conf.all.accept_redirects", "0"),
    ("net.ipv4.conf.all.send_redirects", "0"), ("net.ipv4.conf.all.accept_source_route", "0"),
    ("net.ipv6.conf.all.accept_redirects", "0"), ("net.ipv4.icmp_echo_ignore_broadcasts", "1"),
]

# file, max mode
FILE_PERMS = [("/etc/passwd", "644"), ("/etc/group", "644"), ("/etc/shadow", "640"), ("/etc/gshadow", "640"),
              ("/etc/sudoers", "440"), ("/etc/ssh/sshd_config", "644"), ("/etc/crontab", "644")]

WW_DIRS = ("/etc", "/usr/local", "/opt", "/srv", "/var/www")
WW_FIND = ["-xdev", "(", "-type", "f", "-perm", "-0002", "-o", "-type", "d", "-perm", "-0002", "!", "-perm", "-1000",
           ")", "-print"]
_DOT = re.compile(".")
_BINS = re.compile(ere("^/(usr/)?(s?bin|lib|lib64)/"))


def mode(path: Path) -> str:
    """stat -c %a (of a link itself): the permission bits in octal; "" if it cannot be read."""
    try:
        return format(os.lstat(path).st_mode & 0o7777, "o")
    except OSError:
        return ""


def owner(path: Path) -> str:
    """stat -c %U:%G (of a link itself): names, UNKNOWN for an id without one."""
    try:
        st = os.lstat(path)
    except OSError:
        return ""
    try:
        user = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        user = "UNKNOWN"
    try:
        group = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        group = "UNKNOWN"
    return f"{user}:{group}"


def _no_usr(p: str) -> str:
    return p[4:] if p.startswith("/usr") else p


def section_hardening(r: Report, ctx: Context) -> None:
    t = r.t
    r.h2(t("s_hardening"))

    r.h3(t("h3_sysctl"))
    r.header(t("h_key"), t("h_value"), t("h_recommended"), t("h_meaning"))
    bad: List[str] = []
    for key, rec in SYSCTL_CHECKS:
        res = ctx.run(["sysctl", "-n", key])
        if not res.ok:
            continue
        val = cmdsub(res.out)
        r.row(key, val, "0" if rec == "0" else f"≥ {rec}", t(f"sysctl_{key}"))
        v = arith(val) if re.fullmatch("[0-9]+", val) else None
        if v is not None and ((rec == "0" and v != 0) or (rec != "0" and v < int(rec))):
            bad.append(f"{key}={val}")
    r.row("net.ipv4.ip_forward", cmdsub(ctx.run(["sysctl", "-n", "net.ipv4.ip_forward"]).out), "—",
          t("sysctl_net.ipv4.ip_forward"))
    if any(b.startswith("kernel.randomize_va_space=") for b in bad):
        r.finding("WARN", "f_aslr")
    if bad:
        r.finding("INFO", "f_sysctl", " ".join(bad))

    r.h3(t("h3_mac_files"))
    r.header(t("h_item"), t("h_state"))
    aa = cmdsub(ctx.read_sys("/sys/module/apparmor/parameters/enabled") or "") == "Y"
    prof = cmdsub(ctx.read("aa_enforce.txt") or "") if aa and ctx.cf("aa_enforce.txt") else ""
    r.row("AppArmor", yn(t, "1" if aa else "0") + (f" ({t('aa_profiles', prof)})" if prof else ""))
    se = ""
    if ctx.has("getenforce"):
        se = cmdsub(ctx.run(["getenforce"]).out)
        r.row("SELinux", se)
    if not aa and se != "Enforcing":
        r.finding("WARN", "f_no_mac")
    for f, mx in FILE_PERMS:
        if not os.path.exists(ctx.sys(f)):
            continue
        perm, own = mode(ctx.sys(f)), owner(ctx.sys(f))
        r.row(f, f"{own} {perm}")
        if perm and int(perm, 8) & ~int(mx, 8) & 0o777:
            r.finding("WARN", "f_perm_broad", f, perm, mx)
        if not own.startswith("root:"):
            r.finding("WARN", "f_not_root", f, own)
    for f in glob(ctx.sysroot, "/etc/ssh/ssh_host_*_key"):
        if not os.path.exists(ctx.sys(f)):
            continue
        perm = mode(ctx.sys(f))
        if perm and int(perm, 8) & 0o004:
            r.finding("CRIT", "f_hostkey_world", f, perm)
    r.row("/tmp", cmdsub(ctx.run(["findmnt", "-no", "OPTIONS", "/tmp"]).out) or "/")
    homes = ""   # /home/*: names only; a home on a share that does not answer is not touched
    dead: List[str] = []
    d = ctx.dead_share("/home")
    if d is not None:
        dead.append(d)
    else:
        for f in glob(ctx.sysroot, "/home/*"):
            d = ctx.dead_share(f)
            if d is not None:
                dead.append(d)
                continue
            perm = mode(ctx.sys(f)) if os.path.isdir(ctx.sys(f)) else ""
            if perm and int(perm, 8) & 0o005:
                homes += f"{', ' if homes else ''}{f} ({perm})"
    r.row(t("r_homes_open"), homes or "—")
    if homes:
        r.finding("INFO", "f_homes_open", homes)
    if dead:
        r.out("")
        for d in dead:
            ctx.share_skip(r, d)

    r.h3(t("h3_world_writable"))
    wd = [d for d in WW_DIRS if not ctx.share_skip(r, d, inside=True)]
    ww = ""
    if wd:
        found = ctx.run(["find", *wd, *WW_FIND], timeout=120).out
        ww = cmdsub("".join(x + "\n" for x in sorted(lines_of(found), key=c_order)[:30]))   # | sort | head -n 30
    if ww:
        r.block(ww.split("\n"))
        r.finding("WARN", "f_world_writable", str(count_lines(ww)))
    else:
        r.out(t("none_in", " ".join(wd)))

    if r.needs_root(ctx.has_root, "nr_hardening"):
        r.h3(t("h3_suid"))
        suid = grep(ctx.read("suid.txt") or "", _DOT)
        orphans = ""
        if suid and ctx.has("dpkg-query"):
            orphans = cmdsub("".join(echo(f) for f in suid if not ctx.run(["dpkg", "-S", f]).ok
                                     and not ctx.run(["dpkg", "-S", _no_usr(f)]).ok))
        r.out(t("suid_count", str(len(suid))))
        if orphans:
            r.block(orphans.split("\n"))
            r.finding("WARN", "f_suid_orphans", join_list(orphans))
        else:
            r.out(t("suid_all_packaged"))

        r.h3(t("h3_stale_libs"))
        raw = ctx.read("stale_libs.txt")
        stale = cmdsub(join_list(raw)) if raw is not None else ""
        if stale:   # process names: anyone chooses them
            r.block_text(raw or "")
            r.finding("WARN", "f_stale_libs", stale)
        else:
            r.out(t("none"))

        if ctx.cf("dpkg_verify.txt"):
            r.h3(t("h3_dpkg_verify"))
            changed = cmdsub(ctx.read("dpkg_verify.txt") or "")
            bins = cmdsub("".join(x + "\n" for x in grep(changed + "\n", _BINS)))
            r.out(t("modified_count", str(count_lines(changed))))
            if bins:
                r.block(bins.split("\n")[:30])
                r.finding("WARN", "f_modified_bins", str(count_lines(bins)))
