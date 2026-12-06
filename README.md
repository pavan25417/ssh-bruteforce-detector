# SSH Brute-Force Detector

![tests](https://github.com/pavan25417/ssh-bruteforce-detector/actions/workflows/tests.yml/badge.svg)

A small Python tool that reads a Linux SSH authentication log and flags brute-force attacks, username enumeration, and, most importantly, **successful logins that come right after a burst of failures** (a sign the attack may have worked).

No dependencies: only the Python standard library.

## Why
Any server with SSH open to the internet gets hit by automated password-guessing bots within minutes. The evidence is in `/var/log/auth.log`, but it's thousands of lines of noise. This tool turns it into a short, prioritized report an analyst can act on.

## Detection rules

| Rule | Severity | Fires when |
|---|---|---|
| `SUCCESS_AFTER_FAILURES` | HIGH | An IP logs in successfully after at least `threshold` failed attempts |
| `BRUTE_FORCE` | MEDIUM | One IP has `threshold` or more failed logins inside a sliding `window` |
| `USER_ENUMERATION` | MEDIUM | One IP tries `user-threshold` or more different usernames |

Defaults: 5 failures, 10-minute window, 5 usernames. All are configurable.

The exit code is `1` when a HIGH alert is found, so it can be used in cron jobs or scripts.

## Usage

```bash
python3 detector.py /var/log/auth.log          # Debian / Ubuntu
python3 detector.py /var/log/secure            # RHEL / CentOS
journalctl -u ssh -o short-iso | python3 detector.py -   # systemd journal via stdin
```

Options:

```
-t, --threshold N        failed logins that count as brute force (default 5)
-w, --window MIN         time window in minutes (default 10)
-u, --user-threshold N   distinct usernames that count as enumeration (default 5)
-y, --year YYYY          year for syslog timestamps, which don't include one
-f, --format FMT         text | json | markdown
-o, --output FILE        write the report to a file
```

## Example

Run against the included sample log:

```bash
python3 detector.py samples/auth.log --year 2026
```

```
SSH brute-force report
======================

Failed logins:      56
Successful logins:  2
Unique failing IPs: 4

4 alert(s):
  [HIGH  ] SUCCESS_AFTER_FAILURES  198.51.100.23    Logged in as 'deploy' after 12 failed attempts. Check this account now.
  [MEDIUM] BRUTE_FORCE             198.51.100.23    12 failed logins within 10 min (12 total).
  [MEDIUM] BRUTE_FORCE             203.0.113.45     40 failed logins within 10 min (40 total).
  [MEDIUM] USER_ENUMERATION        203.0.113.45     Tried 10 different usernames.
```

A Markdown version of the same report is in [`samples/report.md`](samples/report.md).

The sample log is synthetic and uses reserved documentation IP ranges (RFC 5737). It contains a fast bot attack, a successful compromise of a `deploy` account, a real user who mistyped their password once (correctly *not* flagged), and slow failures spread over hours (also not flagged).

## How it works
1. **Parse:** regular expressions pick out `Failed password`, `Failed publickey` and `Accepted ...` lines and extract time, user and IP. Both classic syslog (`Dec  6 10:15:32`) and ISO 8601 timestamps are supported, as are IPv4 and IPv6.
2. **Detect:** failures are grouped by IP. A two-pointer sliding window finds the busiest stretch of failures for each IP in one pass.
3. **Report:** alerts are sorted by severity and printed as text, JSON or Markdown.

`Invalid user` lines are deliberately not counted, because sshd logs a matching `Failed password` line right after each one; counting both would double the numbers.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Tests run on every push with GitHub Actions (Python 3.11 and 3.13).

## Responding to an alert
- **SUCCESS_AFTER_FAILURES:** treat the account as compromised. Lock it, kill its sessions, rotate its credentials and review what it did (`last`, shell history, new cron jobs, new SSH keys).
- **BRUTE_FORCE / USER_ENUMERATION:** block the IP (firewall or fail2ban), disable password login in favour of SSH keys (`PasswordAuthentication no`), and disable root login (`PermitRootLogin no`).

## Ideas for later
- Watch the log live (`tail -f` mode)
- GeoIP / ASN lookup for attacking IPs
- Output fail2ban or iptables block rules directly

## License
MIT
