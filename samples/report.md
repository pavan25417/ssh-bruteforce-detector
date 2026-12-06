# SSH brute-force report

| Metric | Value |
|---|---|
| Failed logins | 56 |
| Successful logins | 2 |
| Unique failing IPs | 4 |

## Alerts

| Severity | Rule | IP | Detail | First seen | Last seen |
|---|---|---|---|---|---|
| HIGH | SUCCESS_AFTER_FAILURES | 198.51.100.23 | Logged in as 'deploy' after 12 failed attempts. Check this account now. | 2026-12-06T02:50:13 | 2026-12-06T02:52:07 |
| MEDIUM | BRUTE_FORCE | 198.51.100.23 | 12 failed logins within 10 min (12 total). | 2026-12-06T02:50:13 | 2026-12-06T02:51:59 |
| MEDIUM | BRUTE_FORCE | 203.0.113.45 | 40 failed logins within 10 min (40 total). | 2026-12-06T02:20:02 | 2026-12-06T02:22:49 |
| MEDIUM | USER_ENUMERATION | 203.0.113.45 | Tried 10 different usernames. | 2026-12-06T02:20:02 | 2026-12-06T02:22:49 |
