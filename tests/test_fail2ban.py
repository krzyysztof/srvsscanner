"""Section 8 (brute-force protection): the scenarios of tests/test_fail2ban.sh, and the same findings and body as the
Bash version on generated combinations — fail2ban installed or not and its state, sshguard, CrowdSec and its bouncer,
jails read back from collect-root.sh, an SSH server or none, CrowdSec's scenario directory in its forms."""
from __future__ import annotations

import os
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib import section  # noqa: E402
from tests.sectionref import Scenario, Scenarios, write  # noqa: E402

section_fail2ban = section("08-fail2ban").section_fail2ban
STATES = ["active", "inactive", "failed", "activating"]
JAILS = ["sshd|2|57|413\n", "nginx-http-auth|0|3|12\n", "sshd-ddos|0|0|0\n", "recidive|1|1|1\n", "", "\n",
         "a sshd b|1|2|3\n", " sshd |0|0|0\n", "sshd|1|2|3", "sshd|1|2|3|4|\n", "<!--x|1|2|3\n", "|1|2|3\n",
         "sshd\n", "x|y|z\n"]


def f2b_scenario(s: Scenario, f2b=None, sg="inactive", cs="inactive", cb="inactive", jails=None, sshd=True,
                 crowdsec=None) -> Scenario:
    """F2B: fail2ban's state (None: not installed). JAILS: fail2ban.txt (None: no root data). CROWDSEC: the form of
    /etc/crowdsec/scenarios — None, "link", "file", "dangling", "empty", "closed" (no x)."""
    s.has("fail2ban-client", f2b is not None)
    if f2b is not None:
        s.command(["systemctl", "is-active", "fail2ban"], f2b)
    states = "".join(x + "\n" for x in (sg, cs, cb) if x is not None)
    if states:
        s.command(["systemctl", "is-active", "sshguard", "crowdsec", "crowdsec-firewall-bouncer"], states)
    if jails is not None:
        s.collected({"fail2ban.txt": jails})
    root = s.root()
    if sshd:
        write(root / "usr/sbin/sshd", "#!/bin/sh\n")
        (root / "usr/sbin/sshd").chmod(0o755 if sshd is True else 0o644)
    sc = root / "etc/crowdsec/scenarios"
    if crowdsec is not None:
        sc.mkdir(parents=True)
        hub = root / "etc/crowdsec/hub/ssh-bf.yaml"
        if crowdsec == "link":
            write(hub, "")
            os.symlink(hub, sc / "ssh-bf.yaml")
        elif crowdsec == "file":
            write(sc / "ssh-bf.yaml", "")
        elif crowdsec == "dangling":
            os.symlink(hub, sc / "ssh-bf.yaml")
        elif crowdsec == "closed":
            sc.chmod(0o600)
    return s


class SameAsBash(unittest.TestCase):
    def test_scenarios(self):
        ss = Scenarios()
        try:
            # tests/test_fail2ban.sh
            f2b_scenario(ss.new(), jails="")
            f2b_scenario(ss.new(), jails="", sshd=False)
            f2b_scenario(ss.new(), f2b="inactive", jails="sshd|0|5|40\n")
            f2b_scenario(ss.new(), f2b="active", jails="sshd|2|57|413\nnginx-http-auth|0|3|12\n")
            f2b_scenario(ss.new(), f2b="active", jails="sshd-ddos|0|0|0\nrecidive|1|1|1\n")
            f2b_scenario(ss.new(), f2b="active", jails="sshd-ddos|0|0|0\n", sshd=False)
            f2b_scenario(ss.new(), f2b="active")
            f2b_scenario(ss.new(), sg="active", jails="")
            f2b_scenario(ss.new(), sg="failed", jails="")
            f2b_scenario(ss.new(), f2b="inactive", sg="active", jails="")
            for form in ("link", "file", "dangling", "empty", "closed", None):
                f2b_scenario(ss.new(), cs="active", cb="active", jails="", crowdsec=form)
            f2b_scenario(ss.new(), cs="active", cb="failed", jails="")
            f2b_scenario(ss.new(), cs="inactive", cb="active", jails="")
            f2b_scenario(ss.new(), f2b="active", cs="active", cb="active", jails="nginx-http-auth|0|3|12\n")
            f2b_scenario(ss.new(), sg=None, cs=None, cb=None)                 # systemctl prints nothing
            f2b_scenario(ss.new(), sg="active", cs="active", cb=None)          # … or fewer states
            r = random.Random(8)
            for _ in range(400):
                f2b_scenario(ss.new(), f2b=r.choice([None, *STATES, ""]), sg=r.choice(STATES),
                             cs=r.choice(STATES), cb=r.choice(STATES + ["active inactive"]),
                             jails=r.choice([None, "", "".join(r.sample(JAILS, r.randint(1, 3)))]),
                             sshd=r.choice([True, True, False, "noexec"]),
                             crowdsec=r.choice([None, "link", "file", "dangling", "empty", "closed"]))
            for lang in ("en", "pl"):
                for i, (s, ref) in enumerate(zip(ss.all, ss.bash("section_fail2ban", lang))):
                    with self.subTest(scenario=i, lang=lang):
                        self.assertEqual(s.python(section_fail2ban, lang), ref)
        finally:
            for s in ss.all:
                closed = s.d / "root/etc/crowdsec/scenarios"
                if closed.is_dir():
                    closed.chmod(0o755)
            ss.close()


class Fail2banChecks(unittest.TestCase):
    """The assertions of tests/test_fail2ban.sh."""

    def run_f2b(self, **kw):
        ss = Scenarios()
        try:
            return tuple(x.decode() for x in f2b_scenario(ss.new(), **kw).python(section_fail2ban))
        finally:
            ss.close()

    def test_nothing_installed(self):
        findings, body, *_ = self.run_f2b(jails="")
        self.assertIn("## 8. Brute-force protection", body)
        self.assertIn("fail2ban not installed.", body)
        self.assertNotIn("| Jail |", body)
        self.assertIn("WARN\t8. Brute-force protection\tNothing blocks SSH brute force — no running fail2ban, sshguard "
                      "or CrowdSec with a bouncer", findings)
        self.assertEqual(self.run_f2b(jails="", sshd=False)[0], "")

    def test_jails(self):
        findings, body, *_ = self.run_f2b(f2b="active", jails="sshd|2|57|413\nnginx-http-auth|0|3|12\n")
        self.assertIn("OK\t8. Brute-force protection\tfail2ban protects SSH", findings)
        self.assertNotIn("WARN", findings)
        self.assertIn("fail2ban: **active**", body)
        self.assertIn("| sshd | 2 | 57 | 413 |", body)
        self.assertIn("| nginx-http-auth | 0 | 3 | 12 |", body)
        findings, *_ = self.run_f2b(f2b="active", jails="sshd-ddos|0|0|0\nrecidive|1|1|1\n")
        self.assertIn("WARN\t8. Brute-force protection\tfail2ban has no sshd jail", findings)
        self.assertNotIn("Nothing blocks", findings)
        findings, _, skipped, *_ = self.run_f2b(f2b="active")
        self.assertIn("jails and bans (needs sudo)", skipped)
        self.assertEqual(findings, "")

    def test_crowdsec(self):
        self.assertIn("OK\t8. Brute-force protection\tCrowdSec protects SSH",
                      self.run_f2b(cs="active", cb="active", jails="", crowdsec="link")[0])
        findings = self.run_f2b(cs="active", cb="active", jails="", crowdsec="empty")[0]
        self.assertIn("WARN\t8. Brute-force protection\tCrowdSec has no SSH scenarios — cscli collections install "
                      "crowdsecurity/sshd", findings)
        self.assertNotIn("OK", findings)
        findings = self.run_f2b(cs="inactive", cb="active", jails="")[0]
        self.assertIn("INFO\t8. Brute-force protection\tCrowdSec: the bouncer runs, the engine here does not "
                      "(inactive)", findings)


if __name__ == "__main__":
    unittest.main()
