# Methodology

## 1. Evidence handling

1. The original log is never modified. It is opened read-only.
2. Before parsing, its SHA-256 digest is computed in 64 KiB blocks (`core/integrity.py`) and
   recorded with the file name, size, modification time, analysis time and the full detection
   configuration.
3. The digest appears in the CLI output, the dashboard (Reports page) and every report, and can
   be re-verified at any time:

   ```bash
   python main.py hash --input data/SSH_2k.log --verify <sha256>
   ```

## 2. Parsing

| Step | Detail |
|---|---|
| Header | Classic syslog `Mon DD HH:MM:SS host proc[pid]: msg` or ISO-8601 `YYYY-MM-DDTHH:MM:SS[.f][TZ] host proc[pid]: msg`. |
| Process filter | Only `sshd`, `sshd-session` and `sshd-auth` lines are considered; others are *ignored*. |
| Year | Explicit `--year` / Settings value (default **2024**); Dec → Jan rollover increments the year. |
| Classification | Anchored regular expressions map each message to an `EventType` (see below). |
| Repeats | `message repeated N times: [ ... ]` yields N events (capped at 10,000). |
| Errors | Lines without a valid header or with an impossible timestamp are *parse errors*; samples are kept for review. |

Recognised event types: failed password (existing / invalid user), failed public key, failed
(other method), accepted password, accepted public key, accepted (other method), invalid user,
PAM authentication failure, too many authentication failures, reverse-DNS mismatch ("POSSIBLE
BREAK-IN ATTEMPT"), connection closed, disconnect, no identification string, session opened,
session closed.

**Authentication attempts** are the `Failed …` and `Accepted …` events only. PAM failures and
`Invalid user` notices describe the same attempts and are therefore not added again.

## 3. Detection algorithms

### 3.1 Brute force (sliding window)

For each source IP, failures are sorted chronologically and pushed into a `collections.deque`.
Entries older than `T` minutes relative to the newest failure are popped from the left. When
`len(deque) ≥ N` the IP is in an *incident*; overlapping triggering windows extend the same
incident, so a long attack yields a single alert covering all its failures. Complexity is O(n)
per IP.

Severity: MEDIUM by default; HIGH when the incident has ≥ 5·N failures, or ≥ 2·N failures
against a privileged account (`root`, `admin`, `administrator`).

### 3.2 Username enumeration

For each IP, the distinct usernames appearing in failed attempts and `Invalid user` notices over
the entire analysed period are counted. With ≥ K distinct usernames an alert is raised: LOW for
K…2K-1, MEDIUM for 2K…4K-1, HIGH for ≥ 4K. The share of non-existent usernames is reported as
supporting evidence of dictionary guessing.

### 3.3 Potential account compromise

For each IP, events are scanned chronologically while a deque keeps the failures inside the
preceding `T` minutes. Each successful login preceded by ≥ M such failures raises a **CRITICAL**
alert naming the account, the method, and whether the same account was being guessed.

### 3.4 Engine

All detectors receive the same materialised entry list. Alerts are de-duplicated by their
deterministic ID (`SHA-256(rule | ip | start | end | extra)`), sorted by severity (CRITICAL first)
then start time. A detector that raises an exception is logged and reported without stopping the
others.

### 3.5 Optional ML anomaly detection

Per-IP features: log(attempts), log(failures), successes, log(distinct users), failure ratio,
invalid-user ratio, attempts per minute, reverse-DNS mismatch count. An IsolationForest
(200 trees, `contamination` configurable, fixed random seed) labels outliers. Results are
compared with rule-based IPs (both / ML only / rules only) and are never counted as alerts.

## 4. Statistics

Computed with pandas from a single DataFrame: totals, failure rate, success/failure ratio,
percentage of failures against non-existent users, unique and suspicious IPs, top 10 IPs by
failures, top usernames, hourly distribution, day×hour heatmap, activity over time (bucket size
chosen from the time span), and per-IP investigation profiles.

**Overall security status:** CRITICAL if any CRITICAL alert, HIGH RISK if any HIGH alert,
ELEVATED if any alert, otherwise SECURE.

## 5. Reporting

Reports (Markdown and self-contained HTML) contain the 13 required sections: executive summary,
metadata, file information, SHA-256, parsing statistics, authentication statistics, top IPs, top
usernames, alerts by severity, charts, three recommendations (key-based authentication,
disabling root login, rate limiting), detection configuration and limitations.

## 6. Response policy

SSH Sentinel is advisory. It never blocks, bans or reconfigures anything. Recommended actions
are written for an analyst who validates them first, consistent with the NAT and
false-positive risks described in [critical_analysis.md](critical_analysis.md).
