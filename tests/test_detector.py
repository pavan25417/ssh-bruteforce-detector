import json
import os
import sys
import tempfile
import unittest
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import detector  # noqa: E402

SAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples", "auth.log")


def fail(ts, user, ip, invalid=False):
    who = f"invalid user {user}" if invalid else user
    return f"{ts} web01 sshd[100]: Failed password for {who} from {ip} port 4000 ssh2"


def ok(ts, user, ip):
    return f"{ts} web01 sshd[101]: Accepted password for {user} from {ip} port 4001 ssh2"


class ParseTests(unittest.TestCase):
    def test_syslog_timestamp_with_single_digit_day(self):
        e = detector.parse_line(fail("Dec  6 10:15:32", "root", "203.0.113.5"), 2026)
        self.assertEqual(e.time, datetime(2026, 12, 6, 10, 15, 32))
        self.assertEqual((e.kind, e.user, e.ip), ("failed", "root", "203.0.113.5"))

    def test_iso_timestamp(self):
        e = detector.parse_line(fail("2026-12-06T10:15:32.123+05:30", "bob", "198.51.100.1"), 2000)
        self.assertEqual(e.time, datetime(2026, 12, 6, 10, 15, 32))

    def test_invalid_user_is_parsed(self):
        e = detector.parse_line(fail("Dec 6 10:15:32", "oracle", "203.0.113.5", invalid=True), 2026)
        self.assertEqual(e.user, "oracle")

    def test_ipv6(self):
        e = detector.parse_line(fail("Dec 6 10:15:32", "root", "2001:db8::1"), 2026)
        self.assertEqual(e.ip, "2001:db8::1")

    def test_accepted_publickey(self):
        line = "Dec 6 10:15:32 web01 sshd[9]: Accepted publickey for pavan from 192.0.2.10 port 22 ssh2: ED25519"
        self.assertEqual(detector.parse_line(line, 2026).kind, "accepted")

    def test_irrelevant_lines_are_ignored(self):
        for line in [
            "Dec 6 10:15:32 web01 CRON[5]: pam_unix(cron:session): session opened for user root",
            "Dec 6 10:15:32 web01 sshd[5]: Invalid user bob from 203.0.113.5 port 1",
            "garbage",
            "",
        ]:
            self.assertIsNone(detector.parse_line(line, 2026), line)


class DetectTests(unittest.TestCase):
    def events(self, lines):
        return detector.parse_log(lines, 2026)

    def rules(self, alerts):
        return sorted((a.rule, a.ip) for a in alerts)

    def test_brute_force_inside_window(self):
        lines = [fail(f"Dec 6 10:00:{s:02d}", "root", "203.0.113.5") for s in range(0, 50, 10)]
        alerts = detector.detect(self.events(lines), threshold=5, window_minutes=10)
        self.assertEqual(self.rules(alerts), [("BRUTE_FORCE", "203.0.113.5")])

    def test_slow_failures_outside_window_are_not_brute_force(self):
        lines = [fail(f"Dec 6 {h:02d}:00:00", "root", "203.0.113.5") for h in range(10, 16)]
        alerts = detector.detect(self.events(lines), threshold=5, window_minutes=10)
        self.assertEqual(alerts, [])

    def test_below_threshold(self):
        lines = [fail(f"Dec 6 10:00:0{s}", "root", "203.0.113.5") for s in range(4)]
        self.assertEqual(detector.detect(self.events(lines), threshold=5), [])

    def test_user_enumeration(self):
        users = ["a", "b", "c", "d", "e"]
        lines = [fail(f"Dec 6 1{i}:00:00", u, "203.0.113.9", invalid=True) for i, u in enumerate(users)]
        alerts = detector.detect(self.events(lines), threshold=50, user_threshold=5)
        self.assertEqual(self.rules(alerts), [("USER_ENUMERATION", "203.0.113.9")])

    def test_success_after_failures_is_high(self):
        lines = [fail(f"Dec 6 10:00:{s:02d}", "deploy", "198.51.100.7") for s in range(5)]
        lines.append(ok("Dec 6 10:01:00", "deploy", "198.51.100.7"))
        alerts = detector.detect(self.events(lines), threshold=5)
        self.assertEqual(alerts[0].severity, "HIGH")
        self.assertEqual(alerts[0].rule, "SUCCESS_AFTER_FAILURES")

    def test_one_typo_then_login_is_fine(self):
        lines = [fail("Dec 6 10:00:00", "pavan", "192.0.2.10"), ok("Dec 6 10:00:09", "pavan", "192.0.2.10")]
        self.assertEqual(detector.detect(self.events(lines)), [])

    def test_ips_are_counted_separately(self):
        lines = [fail(f"Dec 6 10:00:0{s}", "root", f"203.0.113.{s}") for s in range(9)]
        self.assertEqual(detector.detect(self.events(lines), threshold=5), [])


class SampleLogTests(unittest.TestCase):
    """End-to-end run over samples/auth.log."""

    def test_sample_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "report.json")
            code = detector.main([SAMPLE, "--year", "2026", "--format", "json", "--output", out])
            with open(out) as fh:
                report = json.load(fh)
        self.assertEqual(code, 1)  # HIGH alert present
        found = sorted((a["rule"], a["ip"]) for a in report["alerts"])
        self.assertEqual(found, [
            ("BRUTE_FORCE", "198.51.100.23"),
            ("BRUTE_FORCE", "203.0.113.45"),
            ("SUCCESS_AFTER_FAILURES", "198.51.100.23"),
            ("USER_ENUMERATION", "203.0.113.45"),
        ])
        self.assertEqual(report["summary"]["failed_logins"], 56)

    def test_missing_file(self):
        self.assertEqual(detector.main(["does-not-exist.log"]), 2)


if __name__ == "__main__":
    unittest.main()
