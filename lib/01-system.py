"""Section 1: system, support status, kernel, disks — ported from offline/lib/01-system.sh (v0.2.2)."""
from __future__ import annotations

import os
import re
from typing import Dict, List, Optional, Tuple

from .context import Context
from .helpers import join_list, lines_of
from .report import Report
from .sed import ere
from .shell import (ANY, arith, awk_f1, awk_fields, awk_number, awk_value, c_order, cmdsub, cut_field, echo, glob,
                    grep_m1, ls_1, read_lines, read_ws, sort_v)

# file systems df leaves out: in memory, snaps, containers
DF_SKIP = ["-x", "tmpfs", "-x", "devtmpfs", "-x", "squashfs", "-x", "overlay", "-x", "efivarfs", "-x", "fuse.snapfuse"]

# --- /etc/os-release ---------------------------------------------------------------------------------------------
# The Bash version runs the file as shell code (. "$osr"). Here it is read as data: NAME=value words, the value quoted
# as in the shell ('…', "…", \); a line with anything else (a command, $ or ` that the shell would expand, ~ at the
# start of a value) is skipped. On the files distributions ship, the same values (PLAN-PYTHON.md §8).

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_WORD_END = " \t\n;&|<>()"


def _value(text: str, i: int) -> Tuple[Optional[str], int]:
    """The shell word at TEXT[i] → (its value, the index after it); None: one this reader does not take."""
    out: List[str] = []
    start = i
    while i < len(text) and text[i] not in _WORD_END:
        c = text[i]
        if c == "'":
            j = text.find("'", i + 1)
            if j < 0:
                return None, i
            out.append(text[i + 1:j])
            i = j + 1
        elif c == '"':
            i += 1
            while True:
                if i >= len(text) or text[i] in "$`":
                    return None, i
                c = text[i]
                if c == '"':
                    i += 1
                    break
                if c == "\\" and text[i + 1:i + 2] in ("$", "`", '"', "\\", "\n"):
                    out.append(text[i + 1] if text[i + 1] != "\n" else "")
                    i += 2
                else:
                    out.append(c)
                    i += 1
        elif c == "\\":
            if i + 1 >= len(text):
                return None, i
            out.append(text[i + 1] if text[i + 1] != "\n" else "")
            i += 2
        elif c in "$`" or (c == "~" and (i == start or text[i - 1] == ":")):
            return None, i
        else:
            out.append(c)
            i += 1
    return "".join(out), i


def os_release(text: str) -> Dict[str, str]:
    """The variables /etc/os-release sets (later ones win)."""
    found: Dict[str, str] = {}
    i = 0
    while i < len(text):
        line: Dict[str, str] = {}
        ok = True
        while ok:   # the assignments of one line, separated by blanks or ";"
            while i < len(text) and text[i] in " \t;":
                i += 1
            if i >= len(text) or text[i] == "\n":
                break
            if text[i] == "#":
                nl = text.find("\n", i)
                i = len(text) if nl < 0 else nl
                break
            m = _NAME.match(text, i)
            if not m:
                ok = False
                break
            value, i = _value(text, m.end())
            if value is None or (i < len(text) and text[i] not in " \t\n;"):
                ok = False
                break
            line[m.group(0)[:-1]] = value
        if ok:
            found.update(line)
        else:
            nl = text.find("\n", i)
            i = len(text) if nl < 0 else nl
        i += 1
    return found


# --- end of support: offline, from distro-info-data ---------------------------------------------------------------

def distro_record(csv: str, codename: str) -> str:
    """awk -F, -v k=CODENAME '$3 == k' | head -n1: the first line whose 3rd field is CODENAME (as numbers if both
    read as numbers)."""
    k = awk_number(codename)
    for rec in lines_of(csv):
        fields = rec.split(",")
        f3 = fields[2] if len(fields) > 2 else ""
        n = awk_number(f3)
        if (n == k if n is not None and k is not None else f3 == codename):
            return cmdsub(rec)
    return ""


# --- kernel --------------------------------------------------------------------------------------------------------

_VMLINUZ = re.compile(ANY + "*/vmlinuz-")


def _flavour_of(k: str) -> str:
    """${k#*-*-}: what follows the second "-" (6.8.0-45-generic → generic); without two: K itself."""
    return k.split("-", 2)[2] if k.count("-") >= 2 else k


def newest_kernel(ctx: Context, kern: str) -> str:
    """The newest installed kernel of the running one's flavour (sort -V), the running one included."""
    flavour = _flavour_of(kern) if kern.count("-") >= 2 else ""
    listing = ls_1([ctx.sysroot + p for p in glob(ctx.sysroot, "/boot/vmlinuz-*")])
    out = echo(kern)
    for line in read_lines("".join(_VMLINUZ.sub("", ln, count=1) + "\n" for ln in lines_of(listing))):
        k = read_ws(line, 1)[0]
        if not flavour or _flavour_of(k) == flavour:
            out += echo(k)
    lines = lines_of(out)
    return cmdsub(sort_v(lines)[-1]) if lines else ""


# --- disks ---------------------------------------------------------------------------------------------------------

def _full(pct: str) -> bool:
    """[[ "$pct" =~ ^[0-9]+$ ]] && (( pct >= 90 ))"""
    if not re.fullmatch("[0-9]+", pct):
        return False
    v = arith(pct)
    return v is not None and v >= 90


def df_rows(out: str) -> List[Tuple[str, str, str]]:
    """awk 'NR > 1 { sub("%", "", $5); print $1, $5, $6 }' | while read -r fs pct mnt."""
    rows = []
    for line in lines_of(out)[1:]:
        f = awk_fields(line) + [""] * 6
        fs, pct, mnt = read_ws(f"{f[0]} {f[4].replace('%', '', 1)} {f[5]}", 3)
        rows.append((fs, pct, mnt))
    return rows


_LEAD_SPACE = re.compile(ere("^[[:space:]]*"))
_MODEL = re.compile("model name")
_MEM = (("MemTotal", 0), ("MemAvailable", 1), ("SwapTotal", 2), ("SwapFree", 3))


def memory(meminfo: Optional[str]) -> List[str]:
    """awk's four sizes in GiB ("%.1f") from /proc/meminfo; none if it cannot be read."""
    if meminfo is None:
        return []
    v = ["", "", "", ""]
    for line in lines_of(meminfo):
        f = awk_fields(line)
        for key, i in _MEM:
            if line.startswith(key):
                v[i] = f[1] if len(f) > 1 else ""
    return [awk_f1(awk_value(x) / 1048576) for x in v]


def section_system(r: Report, ctx: Context) -> None:
    t = r.t
    r.h2(t("s_system"))
    osr = ctx.sys("/etc/os-release")
    if os.access(osr, os.R_OK):
        found = os_release(ctx.read_sys("/etc/os-release") or "")
        ctx.os_name, ctx.os_id, ctx.os_version, ctx.os_codename = (
            cmdsub(echo(found.get(k, ""))) for k in ("PRETTY_NAME", "ID", "VERSION_ID", "VERSION_CODENAME"))
    r.header(t("h_item"), t("h_value"))
    r.row("Host", ctx.host)
    r.row(t("r_os"), ctx.os_name or "?")

    csv = ctx.sys(f"/usr/share/distro-info/{ctx.os_id}.csv")
    eol = ext = ""
    if ctx.os_codename and os.access(csv, os.R_OK):
        rec = distro_record(ctx.read_sys(f"/usr/share/distro-info/{ctx.os_id}.csv") or "", ctx.os_codename)
        eol = cut_field(rec, ",", 6)
        ext = cut_field(rec, ",", 8 if ctx.os_id == "ubuntu" else 7)
    d = ctx.days_until(eol) if eol else None
    if d is not None:
        r.row(t("r_support"), t("in_days", eol, str(d)))
        if ext:
            r.row(t("r_support_ext"), ext)
        if d < 0:
            de = ctx.days_until(ext) if ext else None
            if de is not None and de >= 0:
                r.finding("WARN", "f_os_ext", eol, ext)
            else:
                r.finding("CRIT", "f_os_eol", eol)
        elif d < 180:
            r.finding("WARN", "f_os_soon", str(d), eol)
        else:
            r.finding("OK", "f_os_ok", eol)
    else:
        r.row(t("r_support"), t("unknown_distro_info"))

    kern = cmdsub(ctx.run(["uname", "-r"]).out)
    newest = newest_kernel(ctx, kern)
    r.row(t("r_kernel"), kern)
    if newest != kern:
        r.row(t("r_kernel_new"), newest)
        r.finding("WARN", "f_kernel_old", kern, newest)
    r.row(t("r_arch"), cmdsub(ctx.run(["uname", "-m"]).out))
    if os.path.exists(ctx.sys("/var/run/reboot-required")):
        pkgs = ctx.read_sys("/var/run/reboot-required.pkgs") or ""
        pk = cmdsub(join_list(sorted(set(lines_of(pkgs)), key=c_order)))   # sort -u | join_list
        r.row(t("r_reboot"), t("yes") + (f" ({pk})" if pk else ""))
        r.finding("WARN", "f_reboot", f" ({pk})" if pk else "")
    else:
        r.row(t("r_reboot"), t("no"))
    virt = cmdsub(ctx.run(["systemd-detect-virt"]).out) if ctx.has("systemd-detect-virt") else ""
    r.row(t("r_virt"), virt or "?")
    r.row(t("r_uptime"), f"{cmdsub(ctx.run(['uptime', '-s']).out)} ({cmdsub(ctx.run(['uptime', '-p']).out)})")
    model = grep_m1(ctx.read_sys("/proc/cpuinfo") or "", _MODEL)
    cpu = "" if model is None else cmdsub(_LEAD_SPACE.sub("", model.split(":", 1)[1] if ":" in model else model,
                                                          count=1))
    r.row(t("r_cpu"), f"{t('cores', cmdsub(ctx.run(['nproc']).out))} {cpu}")
    r.row(t("r_memory"), t("memory_fmt", *memory(ctx.read_sys("/proc/meminfo"))))
    if ctx.has("timedatectl"):
        tz = cmdsub(ctx.run(["timedatectl", "show", "-p", "Timezone", "--value"]).out)
        ntp = cmdsub(ctx.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"]).out)
        r.row(t("r_timezone"), tz or "?")
        r.row(t("r_ntp"), ntp or "?")
        if ntp == "no":
            r.finding("WARN", "f_ntp")

    r.h3(t("h3_disks"))
    # A network share (NFS, SMB, sshfs…) that stopped answering makes df wait forever. df -l asks only the local
    # file systems (it leaves the others out without touching them); each share got a df of its own (ask_shares).
    ctx.ask_shares()
    for mnt in ctx.dead_shares:
        r.finding("WARN", "f_share_hung", mnt, f"{ctx.share_wait:g}")
    more = ""
    for mnt, line in zip(ctx.share_mounts, ctx.share_df):
        if not line:
            continue
        more += line + "\n"
        f = awk_fields(line.split("\n")[0]) + [""] * 6   # awk '{ sub("%", "", $6); print $6; exit }'
        pct = f[5].replace("%", "", 1)
        if _full(pct):
            r.finding("WARN", "f_disk", mnt, pct)
    res = ctx.run(["df", "-lhPT", *DF_SKIP], timeout=30)
    if res.rc in (124, 137):   # a local disk that hangs: the rest would too
        r.skipped("sk_df_time", "30")
        return
    r.block_text(cmdsub(res.out) + "\n" + more)
    for opt, key in (("-lP", "f_disk"), ("-liP", "f_inodes")):
        for _, pct, mnt in df_rows(ctx.run(["df", opt, *DF_SKIP], timeout=30).out):
            if _full(pct):
                r.finding("WARN", key, mnt, pct)
