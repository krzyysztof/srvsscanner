"""Section 6 (SSH): the same findings and body as the Bash version — the scenarios of tests/test_ssh.sh and generated
ones (sshd -T output, Match blocks, keys from root data and from the accounts' authorized_keys, failed logins)."""
from __future__ import annotations

import os
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib import section  # noqa: E402
from tests.sectionref import FAKED as BASE, Scenario, Scenarios, write  # noqa: E402

ssh = section("06-ssh")
FAKED = BASE + ("ssh", "ssh-keygen", "dpkg", "dpkg-query", "df")
# Bash: sshd only in the scenario's bin/ or root/, the drop-in directory under SYSROOT
PATCH = ";".join([r'''s#command -v sshd#PATH="$S/bin" command -v sshd#''',
                  r'''s#echo /usr/sbin/sshd#echo "$SYSROOT/usr/sbin/sshd"#''',
                  r'''s#ls -1 /etc/ssh/sshd_config.d/#ls -1 "$SYSROOT/etc/ssh/sshd_config.d/"#'''])


def new(ss: Scenarios, sshd: bool = True) -> Scenario:
    """A scenario as main runs the section: SSH's ports detected (sshd.txt copied), sshd installed or not."""
    s = ss.new()
    s.root({})
    (s.d / "bin").mkdir()
    write(s.d / "detect_ssh", "")
    if sshd:
        s.program("sshd", "exit 0\n")
    s.has("dpkg-query", False).command(["ssh", "-V"], "OpenSSH_9.6p1 Ubuntu-3ubuntu13, OpenSSL 3.0.13\n")
    s.command(["getent", "passwd"], "")
    return s


def homes(s: Scenario, accounts: dict) -> None:
    """getent passwd with these accounts, homes in the scenario: name → [(file, key lines from ssh-keygen -l)]."""
    lines = []
    for name, files in accounts.items():
        home = s.d / "h" / name
        (home / ".ssh").mkdir(parents=True, exist_ok=True)
        lines.append(f"{name}:x:1000:1000::{home}:/bin/bash")
        for f, out in files:
            write(home / ".ssh" / f, "ssh-ed25519 AAAA test\n")
            s.command(["ssh-keygen", "-lf", os.path.realpath(home / ".ssh" / f)], out)
    s.command(["getent", "passwd"], "\n".join(lines) + "\n")


# --- generated scenarios -------------------------------------------------------------------------------------------

VALUES = {
    "permitrootlogin": ["yes", "no", "prohibit-password", "without-password", "forced-commands-only", "YES", ""],
    "passwordauthentication": ["yes", "no", ""], "kbdinteractiveauthentication": ["yes", "no"],
    "usepam": ["yes", "no"], "permitemptypasswords": ["yes", "no"],
    "authenticationmethods": ["any", "publickey,password", "publickey password", "-", "password",
                              "keyboard-interactive:pam", "publickey:\udce9,password", "hostbased,keyboard-interactive",
                              "gssapi-with-mic password", "any publickey", ""],
    "maxauthtries": ["6", "7", "10", "08", "010", "99999999999999999999", "x", "3"],
    "x11forwarding": ["yes", "no"], "allowusers": ["deploy", "a b", ""], "allowgroups": ["ops"],
    "ciphers": ["chacha20-poly1305@openssh.com,aes128-cbc", "aes256-gcm@openssh.com", "3des-cbc,arcfour",
                "aes128-cbc\r", ",", ""],
    "macs": ["hmac-sha2-256-etm@openssh.com,hmac-sha1,hmac-md5", "hmac-sha1-96", "umac-64@openssh.com",
             "hmac-md5\udce9"],
    "kexalgorithms": ["curve25519-sha256,diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
                      "diffie-hellman-group-exchange-sha1,sntrup761x25519-sha512@openssh.com"],
    "port": ["22", "2222"], "listenaddress": ["0.0.0.0:22", "[::]:22"], "logingracetime": ["120"],
    "denyusers": ["x", "|a|"], "allowtcpforwarding": ["yes"], "allowagentforwarding": ["no"],
    "pubkeyauthentication": ["yes"], "denygroups": ["`x`"],
}
CONDS = ["User deploy", "Address 192.0.2.0/24", "Group ops", "", "User a  b", "User \udce9", "Host *.example.org",
         "User deploy Host x", "-n", "|x|"]


def sshd_line(r: random.Random, k: str) -> str:
    v = r.choice(VALUES.get(k, ["x"]))
    sep = r.choice([" ", " ", " ", "  ", "\t", " \t "])
    return r.choice(["", "", " ", "\t"]) + k + (sep + v if v or r.random() < 0.5 else "") + r.choice(["", "", " "])


def random_sshd(r: random.Random) -> str:
    keys = list(VALUES) + ["Port", "permitrootloginx", "x"]
    lines = [sshd_line(r, k) for k in r.sample(keys, r.randint(0, len(keys)))]
    for _ in range(r.randint(0, 3)):
        lines.insert(r.randint(0, len(lines)), r.choice([sshd_line(r, r.choice(keys)), "", "   ", "port 22 23"]))
    return "\n".join(lines) + r.choice(["\n", "\n", ""])


def random_match(r: random.Random) -> str:
    lines = []
    for _ in range(r.randint(1, 8)):
        k = r.choice(list(ssh.MATCH_KEYS) * 3 + ["x11forwarding", "maxauthtries"])
        v = r.choice(VALUES.get(k, ["yes"]))
        kv = r.choice([f"{k} {v}", f"{k} {v}", f"{k}  {v}", k, f"{k} ", f"{k} {v} extra"])
        tab = r.choice(["\t", "\t", "\t\t", " "])
        lines.append(r.choice(["", "", "\t"]) + r.choice(CONDS) + tab + kv + r.choice(["", "", "\t"]))
    if r.random() < 0.1:
        lines.append("")
    return "\n".join(lines) + r.choice(["\n", ""])


NAMES = ["root", "deploy", "alice", "-n", "a b", "\udce9", "x|y", "[x]"]
TYPES = ["RSA", "DSA", "ED25519", "ECDSA", "RSA ", "rsa", ""]
BITS = ["1024", "2048", "4096", "", "01777", " 512", "08", "256", "99999999999999999999"]


def random_keys_txt(r: random.Random) -> str:
    lines = []
    for _ in range(r.randint(0, 8)):
        x = r.random()
        if x < 0.85:
            lines.append(f"{r.choice(NAMES)}|{r.choice(TYPES)}|{r.choice(BITS)}")
        else:
            lines.append(r.choice(["", "noseparator", "a|RSA", "a|ED25519|1|2", " root|RSA|1024 ", "-n"]))
        if r.random() < 0.3 and lines:
            lines.append(lines[-1])
    return "\n".join(lines) + r.choice(["\n", "\n", ""])


KEYGEN = ["256 SHA256:abc test (ED25519)", "1024 SHA256:def a comment (RSA)", "2048 SHA256:x (a) (RSA)",
          "1024 SHA256:y no parens", "  3072\tSHA256:q x (DSA)  ", "4096 SHA256:z (RSA", "", "256 SHA256:w"]


def random_accounts(r: random.Random, s: Scenario) -> None:
    lines = []
    for i in range(r.randint(0, 4)):
        name = r.choice(NAMES)
        home = s.d / "h" / f"u{i}"
        (home / ".ssh").mkdir(parents=True, exist_ok=True)
        for f in ("authorized_keys", "authorized_keys2"):
            p = home / ".ssh" / f
            x = r.random()
            if x < 0.5:
                write(p, "k\n")
            elif x < 0.6:
                os.mkfifo(p)                                   # never opened
            elif x < 0.7:
                os.symlink("/proc/version", p)                 # a kernel file: never read
            elif x < 0.8:
                write(home / "real", "k\n")
                os.symlink(home / "real", p)                   # a link to a normal file: read
            elif x < 0.85:
                write(p, "k\n")
                p.chmod(0)                                     # cannot be read
            else:
                continue
            out = "\n".join(r.choice(KEYGEN) for _ in range(r.randint(0, 3)))
            s.command(["ssh-keygen", "-lf", os.path.realpath(p)], out + r.choice(["\n", ""]))
        line = f"{name}:x:{1000 + i}:{1000 + i}::{home}:/bin/bash"
        lines.append(r.choice([line, line, line, f"{name}:x:1", "nocolon", ""]))
    if r.random() < 0.2:
        mnt = str(s.d / "h")
        s.root({"/proc/self/mounts": f"nas:/h {mnt} nfs rw 0 0\n"})
        s.command(["df", "-hPT", "--", mnt], "", rc=124)
        write(s.d / "ask_shares", "")
    s.command(["getent", "passwd"], "\n".join(lines) + r.choice(["\n", ""]))


def random_scenario(r: random.Random, s: Scenario) -> None:
    x = r.random()
    if x < 0.1:
        os.remove(s.d / "bin" / "sshd")
    elif x < 0.15:
        os.remove(s.d / "bin" / "sshd")
        s.root({"/usr/sbin/sshd": ""})
        (s.d / "root/usr/sbin/sshd").chmod(r.choice([0o755, 0o644]))
    if r.random() < 0.5:
        s.has("dpkg-query", True)
        p = str(s.d / "bin" / "sshd")
        s.command(["dpkg", "-S", p], r.choice(["openssh-server: " + p + "\n", "", "diversion by x\n"]))
        s.command(["dpkg-query", "-W", "-f=${Version}", "openssh-server"], "1:9.6p1-3ubuntu13")
    s.command(["ssh", "-V"], r.choice(["OpenSSH_9.6p1, OpenSSL 3.0.13\n", "", "a\nb\n", "x|y`z\n", "-n\n"]))
    if r.random() < 0.5:
        s.root({f"/etc/ssh/sshd_config.d/{n}": "" for n in r.sample(["10-a.conf", "b c.conf", ".h", "x,y", "\udce9"],
                                                                   r.randint(0, 4))})
    elif r.random() < 0.2:
        s.root({"/etc/ssh/sshd_config.d": "a file"})
    if r.random() < 0.75:
        files = {}
        if r.random() < 0.9:
            files["sshd.txt"] = random_sshd(r) if r.random() < 0.9 else ""
        if r.random() < 0.5:
            files["sshd_match.txt"] = random_match(r) if r.random() < 0.9 else ""
        if r.random() < 0.8:
            files["keys.txt"] = random_keys_txt(r)
        if r.random() < 0.6:
            files["ssh_fails.txt"] = r.choice(["37\n", "0\n", "", "037", "08", " 5\n", "1\n2\n", "\n"])
        s.collected(files)
        if r.random() < 0.05 and "ssh_fails.txt" not in files:
            (s.d / "collected" / "ssh_fails.txt").mkdir()   # cat fails: "?"
    if not (s.d / "collected" / "keys.txt").exists():
        random_accounts(r, s)


class SameAsBash(unittest.TestCase):
    def test_scenarios(self):
        ss = Scenarios(FAKED)
        try:
            weak = ("port 22\npermitrootlogin yes\npasswordauthentication yes\nkbdinteractiveauthentication yes\n"
                    "usepam yes\npermitemptypasswords yes\nmaxauthtries 10\nx11forwarding yes\n"
                    "ciphers chacha20-poly1305@openssh.com,aes128-cbc\n"
                    "macs hmac-sha2-256-etm@openssh.com,hmac-sha1,hmac-md5\n"
                    "kexalgorithms curve25519-sha256,diffie-hellman-group1-sha1\n")
            new(ss).collected({"sshd.txt": weak, "ssh_fails.txt": "37\n",
                               "keys.txt": "root|RSA|1024\ndeploy|DSA|1024\ndeploy|ED25519|256\ndeploy|ED25519|256\n"})
            new(ss).collected({"sshd.txt": "port 2222\npermitrootlogin no\npasswordauthentication no\n"
                                           "kbdinteractiveauthentication no\nusepam yes\npermitemptypasswords no\n"
                                           "allowusers deploy\nmaxauthtries 3\nx11forwarding no\n",
                               "keys.txt": "deploy|ED25519|256\nroot|ED25519|256\n", "ssh_fails.txt": "0\n"})
            new(ss).collected({"sshd.txt": "port 22\npermitrootlogin prohibit-password\npasswordauthentication no\n"
                                           "kbdinteractiveauthentication no\n", "keys.txt": ""})
            new(ss).collected({"sshd.txt": "port 22\npermitrootlogin no\npasswordauthentication no\n"
                                           "kbdinteractiveauthentication no\nusepam yes\npermitemptypasswords no\n"
                                           "authenticationmethods any\n",
                               "sshd_match.txt": "User deploy\tpasswordauthentication yes\n"
                                                 "Address 192.0.2.0/24\tpermitrootlogin yes\n"
                                                 "User sftp\tauthenticationmethods publickey,password\n"
                                                 "User sftp\tpasswordauthentication yes\n"
                                                 "Group ops\tkbdinteractiveauthentication yes\n"
                                                 "User deploy\tpasswordauthentication no\n",
                               "keys.txt": "root|ED25519|256\n"})
            new(ss).collected({"sshd.txt": "port 22\npermitrootlogin yes\npasswordauthentication yes\n"
                                           "kbdinteractiveauthentication no\nusepam yes\nauthenticationmethods any\n",
                               "sshd_match.txt": "Address 10.0.0.0/8\tpasswordauthentication no\n"
                                                 "User deploy\tpasswordauthentication yes\n"
                                                 "User admin\tpermitrootlogin prohibit-password\n", "keys.txt": ""})
            for am in ("publickey,password", "publickey password"):
                new(ss).collected({"sshd.txt": "port 22\npermitrootlogin no\npasswordauthentication yes\n"
                                               "kbdinteractiveauthentication no\nusepam yes\n"
                                               f"authenticationmethods {am}\n",
                                   "keys.txt": ""})
            new(ss, sshd=False)                                        # no root data, no sshd
            new(ss)                                                    # no root data: sshd -T skipped
            s = new(ss)                                                # a named pipe is never opened
            homes(s, {"alice": [("authorized_keys", "256 SHA256:x test (ED25519)\n")]})
            os.mkfifo(s.d / "h" / "alice" / ".ssh" / "authorized_keys2")
            for root in (False, True):                                 # a home on a share that does not answer
                s = new(ss)
                homes(s, {"alice": [("authorized_keys", "256 SHA256:x test (ED25519)\n")],
                          "bob": [("authorized_keys", "256 SHA256:y test (ED25519)\n")]})
                s.root({"/proc/self/mounts": f"nas:/b {s.d}/h/bob nfs rw 0 0\n"})
                s.command(["df", "-hPT", "--", f"{s.d}/h/bob"], "", rc=124)
                write(s.d / "ask_shares", "")
                if root:
                    s.collected({"keys.txt": "alice|ED25519|256\n"})
            r = random.Random(6)
            for _ in range(300):
                random_scenario(r, new(ss))
            for lang in ("en", "pl"):
                for i, (s, ref) in enumerate(zip(ss.all, ss.bash("section_ssh", lang, patch=PATCH))):
                    with self.subTest(lang=lang, scenario=i):
                        self.assertEqual(s.python(ssh.section_ssh, lang), ref)
        finally:
            ss.close()


class SshChecks(unittest.TestCase):
    """What test_ssh.sh checks, in the Python version itself."""

    def run_ssh(self, fill) -> tuple:
        ss = Scenarios(FAKED)
        try:
            s = new(ss)
            fill(s)
            findings, body, skipped, *_ = (x.decode() for x in s.python(ssh.section_ssh))
            short = "\n".join(f"{x.split(chr(9))[0]}\t{x.split(chr(9))[2]}" for x in findings.splitlines())
            return short, body, skipped
        finally:
            ss.close()

    def test_match_blocks(self):
        f, body, _ = self.run_ssh(lambda s: s.collected({
            "sshd.txt": "permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\n"
                        "usepam yes\nauthenticationmethods any\n",
            "sshd_match.txt": "User deploy\tpasswordauthentication yes\nAddress 192.0.2.0/24\tpermitrootlogin yes\n"
                              "User sftp\tauthenticationmethods publickey,password\n"
                              "User sftp\tpasswordauthentication yes\nGroup ops\tkbdinteractiveauthentication yes\n"
                              "User deploy\tpasswordauthentication no\n", "keys.txt": "root|ED25519|256\n"}))
        self.assertIn("WARN\tMatch User deploy: SSH password login enabled", f)
        self.assertIn("CRIT\tMatch Address 192.0.2.0/24: root login over SSH (PermitRootLogin yes)", f)
        self.assertNotIn("Match User sftp", f)
        self.assertNotIn("SSH keys only", f)
        self.assertIn("| User deploy | passwordauthentication | yes |", body)
        self.assertNotIn("| User deploy | passwordauthentication | no |", body)

    def test_keys(self):
        def fill(s):
            homes(s, {"alice": [("authorized_keys", "256 SHA256:x test (ED25519)\n")]})
            os.mkfifo(s.d / "h" / "alice" / ".ssh" / "authorized_keys2")
        f, body, _ = self.run_ssh(fill)
        self.assertIn("| alice | ED25519 | 256 | 1 |", body)
        f, body, _ = self.run_ssh(lambda s: s.collected({"keys.txt": "root|RSA|1024\ndeploy|ED25519|256\n"
                                                                     "deploy|ED25519|256\n", "sshd.txt": "x y\n"}))
        self.assertIn("WARN\troot: RSA key 1024 bits", f)
        self.assertIn("| deploy | ED25519 | 256 | 2 |", body)


if __name__ == "__main__":
    unittest.main()
