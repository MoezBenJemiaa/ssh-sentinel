# Critical Analysis of the SSH Sentinel Detection Approach

## 1. Scope and purpose

SSH Sentinel performs retrospective, rule-based analysis of OpenSSH authentication logs. Three
detectors operate on per-source-IP event streams: a sliding-window brute-force rule, a
distinct-username enumeration rule, and a compromise rule that correlates successful logins with
preceding failures. An optional IsolationForest model supplements these rules. This document
examines the validity and limits of that design and the conditions under which its conclusions
can, and cannot, be trusted.

## 2. Rationale for the default thresholds

The defaults are a brute-force threshold of **5 failures within 10 minutes**, an enumeration
threshold of **5 distinct usernames**, and a compromise rule of **at least 3 failures followed by a
success within the same 10-minute window**. They follow from three considerations.

1. **Human error baseline.** Legitimate users rarely mistype a password more than two or three
   times in a row before succeeding or giving up. Five failures is therefore beyond normal
   behaviour while still catching unsophisticated tools early.
2. **Consistency with common controls.** OpenSSH's default `MaxAuthTries` is 6, and fail2ban's
   default `sshd` jail uses `maxretry = 5` with `findtime = 10m`. Aligning with these values makes
   the alerts reproducible by administrators and comparable with controls already deployed.
3. **Signal-to-noise on the reference dataset.** On the Loghub `SSH_2k.log` sample, attacks are
   dense (dozens of attempts per minute from single addresses), so lower thresholds add little
   detection value and mostly increase alert volume.

The compromise rule deliberately uses a lower failure count (3) than the brute-force rule: the
cost of missing a successful intrusion is far higher than the cost of reviewing one extra CRITICAL
alert. All thresholds are configurable, and analysts should calibrate them against a baseline of
their own environment instead of treating the defaults as universal.

## 3. False positives

- **Forgotten or rotated credentials.** A user whose password changed, or an automation job with
  stale credentials, can generate bursts of failures that are indistinguishable from guessing at
  the log level.
- **Misconfigured clients.** SSH agents that offer many keys produce several failed `publickey`
  attempts per connection, which can reach the threshold without malicious intent.
- **Shared addresses.** NAT gateways, corporate proxies, VPN concentrators and university networks
  aggregate many users behind a single IP (see Section 5).
- **Compromise rule.** "Failures followed by success" also describes a legitimate user who
  mistyped a password three times. CRITICAL alerts are therefore *investigation triggers*; the
  report states this explicitly and requires analyst confirmation.

## 4. False negatives

- **Below-threshold attacks.** An attacker who keeps to four attempts per ten minutes is never
  flagged by the brute-force rule. The synthetic fixture includes such a "low-and-slow" source
  (`203.0.113.9`, one attempt every 17 minutes), which the rules miss and the ML model flags.
- **Credential stuffing.** One correct password from a leaked list can succeed on the first try,
  producing no failures and therefore no compromise alert.
- **Events without a source IP.** Some PAM messages record a reverse-DNS hostname instead of an
  address; they are parsed but cannot be attributed to an IP-keyed rule.
- **Log tampering.** A successful attacker with root access may alter or truncate the logs. The
  SHA-256 hash proves integrity only from the moment of acquisition onward.

## 5. NAT gateway limitations

Every rule is keyed on the source IP address, which implicitly assumes one address means one
actor. Behind carrier-grade NAT or an enterprise egress proxy, hundreds of users may share a
single address. Two consequences follow: legitimate aggregate traffic can cross the thresholds
(false positives), and an attacker can hide within legitimate volume. Blocking such an address
could also cause a denial of service against legitimate users. This is a major reason why SSH
Sentinel never blocks addresses automatically.

## 6. Distributed brute-force attacks

Botnets distribute guesses across thousands of addresses, each making only one or two attempts.
Per-IP rules cannot see this pattern at all. Detecting it requires *global* or *per-account*
aggregation, for example failures per target username across all sources, or a sudden rise in
total failure rate. The current enumeration rule is also per-IP, so a distributed dictionary
attack against many usernames is likewise invisible. Per-account and global-rate detectors are
the most important extensions for future work.

## 7. Slow and low-frequency attacks

A fixed sliding window trades sensitivity against noise: a longer window catches slower attacks
but also merges unrelated failures from legitimate users. Patient attackers can stay
indefinitely under any fixed window. Mitigations include multiple windows (e.g. 10 minutes, 1
hour and 24 hours with different thresholds), per-source baselining, and the whole-period view
taken by the enumeration rule, which accumulates over the entire log rather than a window.

## 8. Timestamp limitations

Classic syslog timestamps (`Dec 10 06:55:46`) have no year, no time zone and only one-second
resolution. SSH Sentinel applies an explicit, configurable year (default 2024, chosen because it
is a leap year and therefore accepts a legitimate `Feb 29`) and infers December-to-January
rollover. Remaining risks:

- an analysis with the wrong year shifts every date, so cross-source correlation fails;
- day-of-week statistics (the activity heatmap) depend on the assumed year;
- logs shipped from hosts in different time zones cannot be aligned reliably;
- several events in the same second cannot be ordered precisely, so the parser falls back to
  line order.

ISO-8601 (RFC 5424 / rsyslog high-precision) timestamps are also supported and avoid most of
these issues; enabling them on production hosts is recommended.

## 9. Dataset limitations and empirical observations

### 9.1 Results on SSH_2k.log

With default settings the Loghub sample (2,000 lines, 06:55–11:04 on 10 December) yields 0 parse
errors, 533 authentication attempts of which **532 failed (99.8 %)**, 30 source IPs, and
16 alerts (8 HIGH, 7 MEDIUM, 1 LOW, no CRITICAL) involving 11 IPs. Failures are highly
concentrated: of the 24 IPs with at least one failure, the five most active account for 458
(86 %) of them, and **183.62.140.253 alone produced 286**, 276 of which targeted `root`.

Sensitivity of the brute-force rule (alerts / distinct IPs):

| Threshold N | T = 1 min | T = 10 min | T = 60 min |
|---|---|---|---|
| 3  | 14 / 13 | 14 / 13 | 14 / 13 |
| 5  | 13 / 11 | 12 / 11 | 12 / 11 |
| 10 | 6 / 5   | 7 / 6   | 7 / 6   |
| 20 | 3 / 3   | 5 / 5   | 5 / 5   |

Two conclusions follow. First, **the window length hardly matters on this dataset**: the
attacks are short, dense bursts, so any window from 1 to 60 minutes captures them. Second, the
**threshold is the decisive parameter**. Between N = 5 and N = 10, five IPs drop out. Each made
5 to 7 attempts against `root` or `admin` within two minutes (most within 30 seconds), which is clearly automated and not
consistent with a human typing errors. This supports N = 5 as the default; N = 10 would
suppress real, if small, attacks.

The single successful login (`fztu` via password from 119.137.62.142 at 09:32:20) had no prior
failures from that address, so the compromise rule correctly stays silent. The IsolationForest
model nevertheless flags 119.137.62.142, because it is the only IP with a success. This is a
concrete case of Section 11: in an attack-dominated log, the legitimate user is the outlier.

### 9.2 Limitations

The sample contains 2,000 lines from a single host over about four hours. It is dominated by
automated attacks and has exactly one legitimate login, so it cannot be used to estimate
false-positive rates in a production environment or to validate daily or weekly patterns. The
activity heatmap therefore covers a single weekday, and that weekday depends on the assumed
year. The year and time zone are unknown. The bundled **synthetic** fixture
(`data/sample_synthetic_ssh.log`) is fabricated for testing and demonstration only. It adds the
scenarios missing from Loghub (a successful compromise, a slow attacker, benign typos), but
results obtained on it say nothing about real-world detection performance.

## 10. Limitations of rule-based detection

Rules are transparent, deterministic and easy to explain to an auditor, which suits a SOC
context. However, they detect only the patterns their authors anticipated, their thresholds are
global rather than adapted to each host, and they treat every event independently of context
(time of day, geography, account privilege). They also lack memory across analyses: each run
starts from an empty state, so an attacker who returns days later appears new.

## 11. Limitations of the machine-learning component

The IsolationForest model scores each source IP against the others in the *same* log. This
implies several caveats:

- **Anomalous is not malicious.** Outliers include rare but legitimate behaviour (a single
  administrator using an unusual method) and the model has no notion of intent.
- **Relative baseline.** In a log dominated by attacks, attack behaviour *is* the norm and a
  normal user may be flagged instead.
- **The contamination parameter** forces a fixed share of IPs to be labelled anomalous whether
  or not anomalies exist.
- **No labelled ground truth** exists for evaluation, so precision and recall are unknown.
- **Small samples** (few IPs) make the model unstable; it is skipped below eight source IPs.

For these reasons ML findings are reported separately, are never counted as alerts, and are
presented as a comparison with the rule-based findings to support triage.

## 12. Future improvements

1. Per-account and global failure-rate detectors to catch distributed attacks.
2. Multi-window thresholds and per-host baselining learned from historical data.
3. Persistent state across analyses (an alert history and a reputation store).
4. Correlation with other sources: firewall, VPN, EDR and `wtmp`/`lastlog`.
5. Time-zone-aware ingestion and native RFC 5424 / journald JSON input.
6. Labelled evaluation datasets to measure precision and recall, and to tune the ML model.
7. Analyst feedback (true/false positive labels) feeding back into thresholds.
8. Optional export to SIEM formats (ECS JSON, Sigma-compatible rules).

## 13. Conclusion

SSH Sentinel's rules provide reliable, explainable detection of the noisy, single-source attacks
that dominate public SSH logs, and its evidence-integrity and reporting features support a sound
investigative workflow. Its main blind spots are distributed, slow, and credential-stuffing
attacks, and its main source of false positives is address sharing. These limits are inherent to
per-IP, single-log analysis and are best addressed by correlation and baselining rather than by
lowering thresholds.
