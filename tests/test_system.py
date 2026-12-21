"""Section 1 (system, support status, kernel, disks): the same findings and body as the Bash version — the scenarios of
tests/test_system.sh and generated ones (os-release quoting, distro-info rows, kernels in /boot, /proc files, df
output, network shares that do not answer)."""
from __future__ import annotations

import os
import random
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib import section  # noqa: E402
from tests.sectionref import NOW, Scenario, Scenarios  # noqa: E402

system = section("01-system")
FAKED = ("uname", "timedatectl", "df", "uptime", "nproc", "systemd-detect-virt")
PATCH = r"s#(/proc/(cpuinfo|meminfo))#$SYSROOT\1#g"   # Bash reads them from this machine
DF_H, DF_P, DF_I = (["df", opt, *system.DF_SKIP] for opt in ("-lhPT", "-lP", "-liP"))
H = "Filesystem Type Size Used Avail Use% Mounted on"


def day(n: int) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(NOW + n * 86400))


def base(s: Scenario, kernel: str = "6.8.0-45-generic", ntp: str = "yes") -> Scenario:
    """A plain machine: nothing in root/ but /proc, local disks fine."""
    s.root({"/proc/cpuinfo": "processor\t: 0\nmodel name\t: Test CPU @ 2.0GHz\n",
            "/proc/meminfo": "MemTotal:       16384000 kB\nMemAvailable:    8192000 kB\n"
                             "SwapTotal: 0 kB\nSwapFree: 0 kB\n"})
    s.command(["uname", "-r"], kernel + "\n").command(["uname", "-m"], "x86_64\n")
    s.command(["uptime", "-s"], "2026-12-01 10:00:00\n").command(["uptime", "-p"], "up 3 weeks\n")
    s.command(["nproc"], "8\n").has("systemd-detect-virt", False)
    s.command(["timedatectl", "show", "-p", "Timezone", "--value"], "UTC\n")
    s.command(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], ntp + "\n")
    s.command(DF_H, H + "\n/dev/sda1 ext4 100G 50G 50G 50% /\n")
    s.command(DF_P, "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100 50 50 50% /\n"
                    "/dev/sdb1 100 92 8 92% /data\n")
    s.command(DF_I, "Filesystem Inodes IUsed IFree IUse% Mounted on\n/dev/sda1 1000 950 50 95% /\n")
    return s


def ubuntu(s: Scenario, eol: str, esm: str) -> None:
    s.root({"/etc/os-release": 'PRETTY_NAME="Ubuntu 22.04 LTS"\nID=ubuntu\nVERSION_ID="22.04"\n'
                               "VERSION_CODENAME=jammy\n",
            "/usr/share/distro-info/ubuntu.csv": "version,codename,series,created,release,eol,eol-server,eol-esm\n"
                                                 "22.04 LTS,Jammy Jellyfish,jammy,2021-10-14,2022-04-21,"
                                                 f"{eol},{eol},{esm}\n"})


def debian(s: Scenario, eol: str, lts: str) -> None:
    s.root({"/etc/os-release": 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n'
                               "VERSION_CODENAME=bookworm\n",
            "/usr/share/distro-info/debian.csv": "version,codename,series,created,release,eol,eol-lts,eol-elts\n"
                                                 f"12,Bookworm,bookworm,2021-08-14,2023-06-10,{eol},{lts},{lts}\n"})


def kernels(s: Scenario, *names: str) -> None:
    s.root({f"/boot/vmlinuz-{k}": "" for k in names})


def shares(s: Scenario) -> None:
    s.root({"/proc/self/mounts": "/dev/sda1 / ext4 rw 0 0\nnas:/export /mnt/nas nfs4 rw 0 0\n"
                                 "//srv/share /mnt/smb cifs rw 0 0\ndead:/x /mnt/dead nfs rw 0 0\n"
                                 "nas:/b /mnt/a\\040b nfs rw 0 0\n//not/a/share /mnt/fuse fuse.thing rw 0 0\n"})
    s.command(["df", "-hPT", "--", "/mnt/nas"], H + "\nnas:/export nfs4 1.0T 100G 900G 10% /mnt/nas\n")
    s.command(["df", "-hPT", "--", "/mnt/smb"], H + "\n//srv/share cifs 1.0T 950G 50G 95% /mnt/smb\n")
    s.command(["df", "-hPT", "--", "/mnt/a b"], H + "\nnas:/b nfs 1.0G 1.0G 0 100% /mnt/a b\n")
    s.command(["df", "-hPT", "--", "/mnt/dead"], "", rc=124)


# --- generated scenarios -------------------------------------------------------------------------------------------

NAMES = ["Ubuntu 24.04.1 LTS", "Debian GNU/Linux 12 (bookworm)", "-n", "-e", "a|b", "```", "[x](y)", "<!--", "Zażółć",
         "x\\y", "it's", 'say "hi"', "", " lead", "tab\there", "multi\nline", "\udce9 latin2", "\u3000wide"]


def quoted(r: random.Random, v: str) -> str:
    """V as a shell word in one of the forms os-release files use: plain assignments, which both versions read alike
    (anything that runs a command is a deliberate difference: PLAN-PYTHON.md §8)."""
    double = '"' + "".join("\\" + c if c in '\\"$`' else c for c in v) + '"'
    x = r.random()
    if x < 0.4 or "'" in v:
        return double
    if x < 0.7:
        return "'" + v + "'"
    if all(c not in v for c in " \t\n\"'\\$`;&|<>()#~") and v:
        return v
    return double


def random_os_release(r: random.Random, os_id: str, codename: str) -> str:
    lines = []
    for key, value in (("PRETTY_NAME", r.choice(NAMES)), ("NAME", "x"), ("ID", os_id),
                       ("VERSION_ID", r.choice(["22.04", "12", ""])), ("VERSION_CODENAME", codename)):
        if r.random() < 0.1:
            continue
        pre = r.choice(["", "", "  ", "\t"])
        post = r.choice(["", "", " # comment", "  ", ";"])
        lines.append(f"{pre}{key}={quoted(r, value)}{post}")
        if r.random() < 0.1:
            lines.append(r.choice(["# a comment", "", "   ", "#ID=other"]))
        if r.random() < 0.05:
            lines.append(f"{key}={quoted(r, r.choice(NAMES))}")   # a later one wins
    if r.random() < 0.1:
        lines.append(f"A=1; B='two words' ID={quoted(r, os_id)}")
    return "\n".join(lines) + ("\n" if r.random() < 0.9 else "")


DATES = [-800, -400, -30, -1, 0, 1, 100, 179, 180, 181, 700, 1500]


def random_csv(r: random.Random, codename: str) -> str:
    rows = ["version,codename,series,created,release,eol,eol-lts,eol-elts"]
    for _ in range(r.randint(0, 4)):
        series = r.choice([codename] * 5 + ["other", "12", "12.0", "", codename + " "])
        eol = r.choice([day(r.choice(DATES)), "", "garbage", "2029-02-30", day(r.choice(DATES)) + " 12:00"])
        ext = r.choice([day(r.choice(DATES)), "", "nope"])
        fields = ["1", "Name", series, "2020-01-01", "2020-04-01", eol, ext, ext]
        rows.append(",".join(fields[:r.choice([3, 5, 6, 7, 8, 8, 8, 8, 8])]))
    return "\n".join(rows) + r.choice(["\n", "", "\r\n"])


KERNELS = ["6.8.0-45-generic", "6.8.0-9-generic", "6.8.0-51-generic", "6.8.0-50-lowlatency", "5.15.0-1-grs-ipv6-64",
           "6.1.0-28-cloud-amd64", "6.1.0-3-cloud-amd64", "6.8.0", "6.8.0-45-generic.efi.signed", "-n", "a-b--n",
           "~rc1",
           "6.8.0-45-generic~1", "6.08.0-45-generic", "x y-1-generic", "6.8.0-45-generic\ntwo", "\udce9-1-generic",
           "1.2.3-4-generic", ""]


def random_disks(r: random.Random, s: Scenario) -> None:
    pcts = ["92%", "90%", "89%", "100%", "09%", "0099", "099%", "%", "x%", "95", "9999999999999999999999%", ""]

    def df(header: str) -> str:
        lines = [header] if r.random() < 0.9 else []
        for _ in range(r.randint(0, 4)):
            f = ["/dev/sd" + r.choice("abc"), "100", "50", "50", r.choice(pcts),
                 r.choice(["/", "/data", "/mnt/a b", ""])]
            lines.append(" ".join(f[:r.choice([6, 6, 6, 5, 4, 1])]) if r.random() < 0.9 else "")
        return "\n".join(lines) + ("\n" if r.random() < 0.9 else "")
    s.command(DF_P, df("Filesystem 1024-blocks Used Available Capacity Mounted on"))
    s.command(DF_I, df("Filesystem Inodes IUsed IFree IUse% Mounted on"))
    if r.random() < 0.1:
        s.command(DF_H, "partial\n", rc=r.choice([124, 137]))
    else:
        s.command(DF_H, r.choice([H + "\n/dev/sda1 ext4 100G 50G 50G 50% /\n", "", "```\n x", H + "\n\n"]))
    mounts = []
    for i in range(r.randint(0, 3)):
        fs = r.choice(["nas:/e", "//srv/s", "afs", "/dev/sdz"])
        typ = r.choice(["nfs", "cifs", "afs", "ext4", "fuse.x"])
        mnt = r.choice([f"/mnt/s{i}", f"/mnt/s\\040{i}", "/home", "/srv"])
        mounts.append(f"{fs} {mnt} {typ} rw 0 0")
        real = mnt.replace("\\040", " ")
        if r.random() < 0.3:
            s.command(["df", "-hPT", "--", real], "", rc=124)
        else:
            s.command(["df", "-hPT", "--", real], r.choice([
                H + f"\n{fs} {typ} 1.0T 1G 1G {r.choice(pcts)} {real}\n", "", H + "\n",
                H + "\n\nsecond 1 2 3 4 95% x\n",
                f"{H}\n{fs} {typ} 1 2 3 {r.choice(pcts)}\n"]))
    s.root({"/proc/self/mounts": "\n".join(mounts) + "\n"})


def random_scenario(r: random.Random, s: Scenario) -> None:
    os_id = r.choice(["ubuntu", "debian", "ubuntu", "other"])
    codename = r.choice(["jammy", "bookworm", "12", "noble", ""])
    base(s, kernel=r.choice(KERNELS), ntp=r.choice(["yes", "no", "", "n/a"]))
    if r.random() < 0.9:
        s.root({"/etc/os-release": random_os_release(r, os_id, codename)})
    if r.random() < 0.8:
        s.root({f"/usr/share/distro-info/{os_id}.csv": random_csv(r, codename)})
    names = r.sample(KERNELS[:-1], r.randint(0, 5))
    kernels(s, *(n for n in names if "\n" not in n or r.random() < 0.5))
    if r.random() < 0.1:
        s.root({"/boot/vmlinuz-dir/inner": "", "/boot/vmlinuz-dir/.hidden": ""})
    if r.random() < 0.05:
        (s.d / "root" / "boot").mkdir(parents=True, exist_ok=True)
        os.symlink("nowhere", s.d / "root" / "boot" / "vmlinuz-broken-1-generic")
    if r.random() < 0.3:
        s.root({"/var/run/reboot-required": ""})
        if r.random() < 0.8:
            s.root({"/var/run/reboot-required.pkgs": r.choice(["libc6\nlinux-image-x\nlibc6\n", "", "\n", "b\na",
                                                               "a,b\nc\n", "z\n\na\n"])})
    if r.random() < 0.3:
        s.has("systemd-detect-virt", True).command(["systemd-detect-virt"], r.choice(["kvm\n", "none\n", ""]))
    if r.random() < 0.1:
        s.has("timedatectl", False)
    if r.random() < 0.3:
        s.root({"/proc/cpuinfo": r.choice(["", "model name : X\n", "model name\n", "model name:\u3000 Wide\n",
                                           "\udce9 model name : bad\nmodel name : good\n", "x\0y\nmodel name : nul\n",
                                           "flags : model name inside : y\n"])})
    if r.random() < 0.3:
        vals = ["16384000", "12kB", "1e400", "-0", "", "abc", "0x1A", "4.9e-324", "1048576", "1572864"]
        lines = [f"{k}: {r.choice(vals)} kB" for k in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree", "MemTotalX")
                 if r.random() < 0.8]
        s.root({"/proc/meminfo": "\n".join(r.sample(lines, len(lines))) + "\n"})
    if r.random() < 0.05:
        os.remove(s.d / "root" / "proc" / "meminfo")
    random_disks(r, s)


class SameAsBash(unittest.TestCase):
    def test_scenarios(self):
        ss = Scenarios(FAKED)
        try:
            for eol, ext in ((-30, 1000), (-400, -30)):            # the scenarios of test_system.sh
                ubuntu(base(ss.new()), day(eol), day(ext))
            for eol, ext in ((100, 800), (700, 1500)):
                debian(base(ss.new()), day(eol), day(ext))
            base(ss.new()).root({"/etc/os-release": "ID=ubuntu\nVERSION_CODENAME=jammy\n"})
            s = base(ss.new(), kernel="6.8.0-40-generic", ntp="no")
            kernels(s, "6.8.0-9-generic", "6.8.0-40-generic", "6.8.0-45-generic")
            s.root({"/var/run/reboot-required": "", "/var/run/reboot-required.pkgs": "linux-image-6.8.0-45-generic\n"
                                                                                       "libc6\nlibc6\n"})
            shares(base(ss.new()))
            kernels(base(ss.new()), "6.8.0-40-generic", "6.8.0-45-generic", "6.8.0-50-lowlatency")
            for k in ("6.8.0-51-generic", "5.15.0-1-grs-ipv6-64"):
                kernels(base(ss.new(), kernel=k), "6.8.0-40-generic", "6.8.0-45-generic")
            r = random.Random(1)
            for _ in range(300):
                random_scenario(r, ss.new())
            for lang in ("en", "pl"):
                for i, (s, ref) in enumerate(zip(ss.all, ss.bash("section_system", lang, patch=PATCH))):
                    with self.subTest(lang=lang, scenario=i):
                        self.assertEqual(s.python(system.section_system, lang), ref)
        finally:
            ss.close()


class SystemChecks(unittest.TestCase):
    """What test_system.sh checks, in the Python version itself."""

    def run_system(self, fill) -> tuple:
        ss = Scenarios(FAKED)
        try:
            s = base(ss.new())
            fill(s)
            findings, body, skipped, *_ = (x.decode() for x in s.python(system.section_system))
            short = "\n".join(f"{x.split(chr(9))[0]}\t{x.split(chr(9))[2]}" for x in findings.splitlines())
            return short, body, skipped
        finally:
            ss.close()

    def test_support(self):
        f, body, _ = self.run_system(lambda s: ubuntu(s, day(-30), day(1000)))
        self.assertIn(f"WARN\tSystem past standard support ({day(-30)}), patches only via extended support (until "
                      f"{day(1000)})", f)
        self.assertIn("| System | Ubuntu 22.04 LTS |", body)
        f, _, _ = self.run_system(lambda s: ubuntu(s, day(-400), day(-30)))
        self.assertIn(f"CRIT\tSystem unsupported since {day(-400)}", f)
        f, body, _ = self.run_system(lambda s: debian(s, day(100), day(800)))
        self.assertIn("WARN\tSystem support ends in ", f)
        self.assertIn(f"| Extended support until | {day(800)} |", body)
        f, body, _ = self.run_system(lambda s: s.root({"/etc/os-release": "ID=ubuntu\nVERSION_CODENAME=jammy\n"}))
        self.assertIn("| Standard support until | unknown (no distro-info-data) |", body)
        self.assertNotIn("System ", f)

    def test_kernel_reboot_disks(self):
        def fill(s):
            s.command(["uname", "-r"], "6.8.0-40-generic\n")
            s.command(["timedatectl", "show", "-p", "NTPSynchronized", "--value"], "no\n")
            kernels(s, "6.8.0-9-generic", "6.8.0-40-generic", "6.8.0-45-generic")   # 9 < 45: version order
            s.root({"/var/run/reboot-required": "", "/var/run/reboot-required.pkgs": "linux-image-x\nlibc6\nlibc6\n"})
        f, _, _ = self.run_system(fill)
        self.assertIn("WARN\tRunning older kernel (6.8.0-40-generic), 6.8.0-45-generic installed", f)
        self.assertIn("WARN\tReboot required (libc6, linux-image-x)", f)
        self.assertIn("WARN\tClock not synchronized (NTP)", f)
        self.assertIn("WARN\tDisk /data is 92% full", f)
        self.assertNotIn("Disk / is", f)
        self.assertIn("WARN\tRunning out of inodes on / (95%)", f)

    def test_shares(self):
        f, body, _ = self.run_system(shares)
        self.assertIn("WARN\tNetwork share /mnt/dead does not respond (df waited 10 s) — skipped", f)
        self.assertIn("WARN\tDisk /mnt/smb is 95% full", f)
        self.assertIn("WARN\tDisk /mnt/a b is 100% full", f)
        self.assertIn("/dev/sda1 ext4 100G 50G 50G 50% /\nnas:/export nfs4 1.0T 100G 900G 10% /mnt/nas", body)
        self.assertNotIn("/mnt/fuse", f)

    def test_flavours(self):
        for kern in ("6.8.0-45-generic", "6.8.0-51-generic", "5.15.0-1-grs-ipv6-64"):
            def fill(s, kern=kern):
                s.command(["uname", "-r"], kern + "\n")
                kernels(s, "6.8.0-40-generic", "6.8.0-45-generic", "6.8.0-50-lowlatency")
            f, body, _ = self.run_system(fill)
            self.assertNotIn("older kernel", f)
            self.assertNotIn("| Newest installed kernel |", body)

    def test_os_release(self):
        self.assertEqual(system.os_release('A="x \\" y"\nB=\'a b\'\nC=plain # c\nD=e\\ f\nbad line\nE=1;F=2\n'),
                         {"A": 'x " y', "B": "a b", "C": "plain", "D": "e f", "E": "1", "F": "2"})
        self.assertEqual(system.os_release('A="$HOME"\nB=`x`\nC=~/x\n'), {})   # expansions: not read


if __name__ == "__main__":
    unittest.main()
