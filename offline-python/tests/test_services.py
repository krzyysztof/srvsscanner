"""Section 4 (services and timers): the same findings and body as the Bash version — its scenarios and generated
systemctl output (empty lines, bytes that are not UTF-8, ``` lines, Unicode spaces, a line without fields)."""
from __future__ import annotations

import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib import section  # noqa: E402
from tests.sectionref import Scenario, Scenarios  # noqa: E402

section_services = section("04-services").section_services
timer_lines = section("04-services").timer_lines

RUNNING = ["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain"]
FAILED = ["systemctl", "list-units", "--failed", "--no-legend", "--plain"]
TIMERS = ["systemctl", "list-timers", "--all", "--no-legend", "--plain"]

UNITS = ["cron.service", "ssh.service", "nginx.service", "user@1000.service", "php8.3-fpm.service", "a.service",
         "Zebra.service", "_x.service", "~t.service", "systemd-journald.service", "```", "  ```x", "<!--x",
         "[link](x)", "x|y", "é.service", "\udce9.service", "a\\b", "back`tick", "\u3000spaced", "a\u00a0b", "\t",
         "", " ", "x\vy", "x\ry", "x\x1b[7m"]
TIMER_LINES = [
    "Sat 2026-12-20 00:00:00 CET 9h left Fri 2026-12-19 00:00:00 CET 14h ago logrotate.timer logrotate.service",
    "- - - - apt-daily.timer apt-daily.service", "one", "  one  ", "a b", "```", "x ```", "\udcff z",
    "n/a n/a Sat 2026-12-20 1h ago certbot.timer certbot.service", "\u3000 a", "a\tb\tc"]


def systemctl_scenario(s: Scenario, running: str, failed: str, timers: str) -> Scenario:
    s.has("systemctl", True)
    return s.command(RUNNING, running).command(FAILED, failed).command(TIMERS, timers)


def random_lines(r: random.Random, pool, n: int) -> str:
    lines = []
    for _ in range(n):
        x = r.random()
        if x < 0.6:
            lines.append(r.choice(pool) + (" loaded active running Desc" if r.random() < 0.5 else ""))
        elif x < 0.8:
            lines.append(" ".join(r.choice(pool) for _ in range(r.randint(1, 4))))
        else:
            lines.append("")
    return "\n".join(lines) + ("\n" if r.random() < 0.8 else "")


class SameAsBash(unittest.TestCase):
    def test_scenarios(self):
        ss = Scenarios()
        try:
            systemctl_scenario(ss.new(), "ssh.service loaded active running OpenSSH\ncron.service loaded active "
                               "running cron\n", "", TIMER_LINES[0] + "\n" + TIMER_LINES[1] + "\n")
            systemctl_scenario(ss.new(), "", "nginx.service loaded failed failed nginx\nx.mount loaded failed\n", "")
            ss.new().has("systemctl", False)                                  # no systemd
            systemctl_scenario(ss.new(), "\n\n", "\n", "a b\n\nc d\n")         # empty lines; mawk stops at one
            r = random.Random(4)
            for _ in range(250):
                systemctl_scenario(ss.new(), random_lines(r, UNITS, r.randint(0, 12)),
                                   random_lines(r, UNITS, r.choice([0, 0, 1, 3])),
                                   random_lines(r, TIMER_LINES, r.randint(0, 6)))
            for lang in ("en", "pl"):
                for i, (s, ref) in enumerate(zip(ss.all, ss.bash("section_services", lang))):
                    with self.subTest(scenario=i, lang=lang):
                        self.assertEqual(s.python(section_services, lang), ref)
        finally:
            ss.close()


class ServicesChecks(unittest.TestCase):
    def test_section(self):
        ss = Scenarios()
        try:
            s = systemctl_scenario(ss.new(), "ssh.service loaded active running x\ncron.service loaded active\n",
                                   "nginx.service loaded failed failed x\n", TIMER_LINES[1] + "\n")
            findings, body, *_ = (x.decode() for x in s.python(section_services))
            self.assertIn("Running services (2):\n\n```\ncron.service\nssh.service\n```", body)
            self.assertIn("WARN\t4. Services\tFailed unit: nginx.service", findings)
            self.assertIn("### Timers\n\n```\napt-daily.timer -> apt-daily.service\n```", body)
            _, _, skipped, *_ = ss.new().has("systemctl", False).python(section_services)
            self.assertEqual(skipped, b"4. Services \xe2\x80\x94 no systemd\n")
        finally:
            ss.close()

    def test_timer_lines_as_mawk(self):
        self.assertEqual(timer_lines("a b c\n  one \n\nx y\n"), ["b -> c", "  one  -> one"])


if __name__ == "__main__":
    unittest.main()
