#!/usr/bin/env python3
"""
SSH brute-force detector.

Reads a Linux SSH auth log (/var/log/auth.log on Debian/Ubuntu,
/var/log/secure on RHEL/CentOS) and reports:

  1. BRUTE_FORCE      - one IP fails to log in many times in a short window
  2. USER_ENUMERATION - one IP tries many different usernames
  3. SUCCESS_AFTER_FAILURES - an IP that was failing suddenly logs in
                        (the most serious one: the attack may have worked)

Only the Python standard library is used.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from typing import Iterable, Optional

# ---------------------------------------------------------------------------
# 1. Parsing
# ---------------------------------------------------------------------------

# Two timestamp styles appear in auth logs:
#   classic syslog:  "Dec  6 10:15:32 host sshd[1234]: ..."   (no year!)
#   ISO 8601:        "2026-12-06T10:15:32.123456+05:30 host sshd[1234]: ..."
SYSLOG_TS = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s")
ISO_TS = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})")

# The sshd messages we care about. "(?:invalid user )?" matches both
# "Failed password for root" and "Failed password for invalid user bob".
FAILED = re.compile(
    r"sshd\[\d+\]: Failed (?:password|publickey) for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+)"
)
INVALID_USER = re.compile(
    r"sshd\[\d+\]: Invalid user (?P<user>\S*) from (?P<ip>[0-9a-fA-F.:]+)"
)
ACCEPTED = re.compile(
    r"sshd\[\d+\]: Accepted (?:password|publickey) for (?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F.:]+)"
)


@dataclass
class Event:
    time: datetime
    kind: str  # "failed" or "accepted"
    user: str
    ip: str


def parse_timestamp(line: str, year: int) -> Optional[datetime]:
    """Return the timestamp at the start of a log line, or None."""
    m = ISO_TS.match(line)
    if m:
        return datetime.strptime(m.group("ts"), "%Y-%m-%dT%H:%M:%S")
    m = SYSLOG_TS.match(line)
    if m:
        # Syslog has no year, so we add it ourselves. "Dec  6" has two
        # spaces, so we squash runs of spaces before parsing.
        text = " ".join(m.group("ts").split())
        return datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")
    return None


def parse_line(line: str, year: int) -> Optional[Event]:
    """Turn one log line into an Event, or None if it is not interesting."""
    ts = parse_timestamp(line, year)
    if ts is None:
        return None

    # "Invalid user" is logged right before the matching "Failed password"
    # line, so counting both would double-count. We only count "Failed".
    m = FAILED.search(line)
    if m:
        return Event(ts, "failed", m.group("user"), m.group("ip"))
    m = ACCEPTED.search(line)
    if m:
        return Event(ts, "accepted", m.group("user"), m.group("ip"))
    return None


def parse_log(lines: Iterable[str], year: int) -> list[Event]:
    events = []
    for line in lines:
        event = parse_line(line, year)
        if event:
            events.append(event)
    events.sort(key=lambda e: e.time)
    return events


# ---------------------------------------------------------------------------
# 2. Detection
# ---------------------------------------------------------------------------

@dataclass
class Alert:
    severity: str  # HIGH, MEDIUM
    rule: str
    ip: str
    detail: str
    first_seen: str
    last_seen: str
    users: list[str] = field(default_factory=list)


def detect(
    events: list[Event],
    threshold: int = 5,
    window_minutes: int = 10,
    user_threshold: int = 5,
) -> list[Alert]:
    """Run all detection rules and return the alerts, most serious first."""
    window = timedelta(minutes=window_minutes)
    failures_by_ip: dict[str, list[Event]] = defaultdict(list)
    alerts: list[Alert] = []
    already_flagged_success: set[tuple[str, str]] = set()

    for e in events:
        if e.kind == "failed":
            failures_by_ip[e.ip].append(e)

        elif e.kind == "accepted":
            # Did this IP fail at least `threshold` times before this login?
            earlier = [f for f in failures_by_ip[e.ip] if f.time <= e.time]
            key = (e.ip, e.user)
            if len(earlier) >= threshold and key not in already_flagged_success:
                already_flagged_success.add(key)
                alerts.append(Alert(
                    severity="HIGH",
                    rule="SUCCESS_AFTER_FAILURES",
                    ip=e.ip,
                    detail=(f"Logged in as '{e.user}' after {len(earlier)} "
                            f"failed attempts. Check this account now."),
                    first_seen=earlier[0].time.isoformat(),
                    last_seen=e.time.isoformat(),
                    users=[e.user],
                ))

    for ip, fails in failures_by_ip.items():
        # Sliding window: for each failure, count how many failures fall
        # inside [that failure, that failure + window]. Keep the busiest one.
        best_count, best_start, best_end = 0, 0, 0
        end = 0
        for start in range(len(fails)):
            while end < len(fails) and fails[end].time - fails[start].time <= window:
                end += 1
            if end - start > best_count:
                best_count, best_start, best_end = end - start, start, end - 1

        if best_count >= threshold:
            alerts.append(Alert(
                severity="MEDIUM",
                rule="BRUTE_FORCE",
                ip=ip,
                detail=(f"{best_count} failed logins within "
                        f"{window_minutes} min ({len(fails)} total)."),
                first_seen=fails[best_start].time.isoformat(),
                last_seen=fails[best_end].time.isoformat(),
                users=sorted({f.user for f in fails}),
            ))

        users = sorted({f.user for f in fails})
        if len(users) >= user_threshold:
            alerts.append(Alert(
                severity="MEDIUM",
                rule="USER_ENUMERATION",
                ip=ip,
                detail=f"Tried {len(users)} different usernames.",
                first_seen=fails[0].time.isoformat(),
                last_seen=fails[-1].time.isoformat(),
                users=users,
            ))

    order = {"HIGH": 0, "MEDIUM": 1}
    alerts.sort(key=lambda a: (order[a.severity], a.ip, a.rule))
    return alerts


# ---------------------------------------------------------------------------
# 3. Reporting
# ---------------------------------------------------------------------------

def summary(events: list[Event]) -> dict:
    failed = [e for e in events if e.kind == "failed"]
    per_ip: dict[str, int] = defaultdict(int)
    for e in failed:
        per_ip[e.ip] += 1
    top = sorted(per_ip.items(), key=lambda kv: kv[1], reverse=True)[:5]
    return {
        "failed_logins": len(failed),
        "successful_logins": len(events) - len(failed),
        "unique_attacking_ips": len(per_ip),
        "top_ips": [{"ip": ip, "failures": n} for ip, n in top],
    }


def to_text(alerts: list[Alert], stats: dict) -> str:
    out = ["SSH brute-force report", "=" * 22, ""]
    out.append(f"Failed logins:      {stats['failed_logins']}")
    out.append(f"Successful logins:  {stats['successful_logins']}")
    out.append(f"Unique failing IPs: {stats['unique_attacking_ips']}")
    out.append("")
    if not alerts:
        out.append("No alerts.")
        return "\n".join(out)
    out.append(f"{len(alerts)} alert(s):")
    for a in alerts:
        out.append(f"  [{a.severity:<6}] {a.rule:<23} {a.ip:<16} {a.detail}")
        out.append(f"           {a.first_seen} -> {a.last_seen}"
                   f"   users: {', '.join(a.users[:8])}"
                   f"{' ...' if len(a.users) > 8 else ''}")
    return "\n".join(out)


def to_markdown(alerts: list[Alert], stats: dict) -> str:
    out = ["# SSH brute-force report", ""]
    out.append("| Metric | Value |\n|---|---|")
    out.append(f"| Failed logins | {stats['failed_logins']} |")
    out.append(f"| Successful logins | {stats['successful_logins']} |")
    out.append(f"| Unique failing IPs | {stats['unique_attacking_ips']} |")
    out.append("\n## Alerts\n")
    if not alerts:
        out.append("No alerts.")
    else:
        out.append("| Severity | Rule | IP | Detail | First seen | Last seen |")
        out.append("|---|---|---|---|---|---|")
        for a in alerts:
            out.append(f"| {a.severity} | {a.rule} | {a.ip} | {a.detail} "
                       f"| {a.first_seen} | {a.last_seen} |")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# 4. Command line
# ---------------------------------------------------------------------------

def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Detect SSH brute-force attacks in an auth log.")
    p.add_argument("logfile", help="path to auth.log / secure, or - for stdin")
    p.add_argument("-t", "--threshold", type=int, default=5,
                   help="failed logins from one IP that count as brute force (default 5)")
    p.add_argument("-w", "--window", type=int, default=10,
                   help="time window in minutes (default 10)")
    p.add_argument("-u", "--user-threshold", type=int, default=5,
                   help="distinct usernames from one IP that count as enumeration (default 5)")
    p.add_argument("-y", "--year", type=int, default=datetime.now().year,
                   help="year for syslog timestamps, which have none (default: this year)")
    p.add_argument("-f", "--format", choices=["text", "json", "markdown"], default="text")
    p.add_argument("-o", "--output", help="write the report to this file instead of the screen")
    args = p.parse_args(argv)

    if args.logfile == "-":
        events = parse_log(sys.stdin, args.year)
    else:
        try:
            with open(args.logfile, encoding="utf-8", errors="replace") as fh:
                events = parse_log(fh, args.year)
        except OSError as err:
            print(f"error: cannot read {args.logfile}: {err}", file=sys.stderr)
            return 2

    alerts = detect(events, args.threshold, args.window, args.user_threshold)
    stats = summary(events)

    if args.format == "json":
        report = json.dumps({"summary": stats, "alerts": [asdict(a) for a in alerts]}, indent=2)
    elif args.format == "markdown":
        report = to_markdown(alerts, stats)
    else:
        report = to_text(alerts, stats)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report + ("\n" if not report.endswith("\n") else ""))
        print(f"Report written to {args.output}")
    else:
        print(report)

    # Exit code 1 when there are HIGH alerts, so scripts/cron can react.
    return 1 if any(a.severity == "HIGH" for a in alerts) else 0


if __name__ == "__main__":
    sys.exit(main())
