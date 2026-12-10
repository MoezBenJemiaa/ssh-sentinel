# SSH Sentinel - Security Analysis Report

> Status: **HIGH RISK** - generated 2026-12-08 20:45:41

## 1. Executive summary

SSH Sentinel analysed 2,000 log lines covering 2024-12-10 06:55:46 to 2024-12-10 11:04:45. It identified 533 authentication attempts from 30 unique source addresses; 532 attempts failed (99.8%) and 1 succeeded.

The detection engine raised 16 alert(s) involving 11 suspicious IP address(es), including 0 CRITICAL alert(s). Overall security status: **HIGH RISK**.

The most active attacking address was 183.62.140.253 with 286 failed attempts.

## 2. Analysis metadata

| Field | Value |
|---|---|
| Report generated | 2026-12-08 20:45:41 |
| Analysis completed | 2026-12-08 20:45:40 |
| Tool | SSH Sentinel - SSH Intrusion Detection & Monitoring System |
| Mode | Offline, read-only log analysis (no automatic blocking) |
| Assumed log year | 2024 |
| ML anomaly detection | ok |
| Evidence file | SSH_2k.log |

## 3. Original log file

| Field | Value |
|---|---|
| File name | SSH_2k.log |
| File size | 219.94 KiB (225,216 bytes) |
| Last modified | 2026-12-08 20:43:55 |
| Hashed at | 2026-12-08 20:45:37 |
| SHA-256 | 1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f |

## 4. SHA-256 integrity hash

`1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f`

Verify with `python main.py hash --input <file> --verify <hash>` or `sha256sum` / `Get-FileHash -Algorithm SHA256`.

## 5. Parsing statistics

| Field | Value |
|---|---|
| Total lines read | 2,000 |
| Recognised SSH lines | 1,744 (87.2%) |
| Ignored lines | 256 |
| Parsing errors | 0 |
| Events emitted | 1,752 |

## 6. Authentication statistics

| Metric | Value |
|---|---|
| Authentication attempts | 533 |
| Successful logins | 1 |
| Failed attempts | 532 (99.8%) |
| Invalid-user attempts | 139 |
| Failures against non-existent users | 26.1% |
| Success / failure ratio | 0.0019 |
| Unique source IPs | 30 |
| Suspicious IPs | 11 |

## 7. Top 10 suspicious IP addresses

| # | Source IP | Failed attempts | Distinct users | Alerted |
|---|---|---|---|---|
| 1 | 183.62.140.253 | 286 | 10 | yes |
| 2 | 187.141.143.180 | 80 | 28 | yes |
| 3 | 103.99.0.122 | 46 | 19 | yes |
| 4 | 112.95.230.3 | 26 | 3 | yes |
| 5 | 5.188.10.180 | 20 | 7 | yes |
| 6 | 185.190.58.151 | 18 | 4 | yes |
| 7 | 123.235.32.19 | 7 | 1 | yes |
| 8 | 106.5.5.195 | 6 | 1 | yes |
| 9 | 119.4.203.64 | 6 | 1 | yes |
| 10 | 5.36.59.76 | 6 | 1 | yes |

## 8. Top targeted usernames

| # | Username | Attempts | Non-existent | Source IPs |
|---|---|---|---|---|
| 1 | root | 378 | no | 10 |
| 2 | admin | 45 | yes | 6 |
| 3 | oracle | 6 | yes | 2 |
| 4 | support | 6 | yes | 5 |
| 5 | test | 5 | yes | 4 |
| 6 | uucp | 5 | no | 4 |
| 7 | 0 | 4 | yes | 3 |
| 8 | user | 4 | yes | 1 |
| 9 | matlab | 3 | yes | 1 |
| 10 | ftp | 3 | no | 3 |

## 9. Detected alerts by severity

### HIGH (8)

**BF-92FA6B19E3** - SSH Brute Force - `112.95.230.3`  
Events: 26 | First: 2024-12-10 07:27:52 | Last: 2024-12-10 07:28:51  
26 failed SSH authentication attempts from 112.95.230.3 between 2024-12-10 07:27:52 and 07:28:51 (peak 26 failures within 10 min; threshold 5). Targeted accounts: root, pgadmin, utsims.  
*Recommended action:* Confirm whether 112.95.230.3 belongs to a known administrator or scanner. Check for any successful login from this IP after the attack window. If malicious, rate-limit or block it at the firewall/fail2ban after analyst validation and enforce key-based authentication on targeted accounts.

**BF-A75C951D92** - SSH Brute Force - `5.188.10.180`  
Events: 20 | First: 2024-12-10 08:24:35 | Last: 2024-12-10 08:26:24  
20 failed SSH authentication attempts from 5.188.10.180 between 2024-12-10 08:24:35 and 08:26:24 (peak 20 failures within 10 min; threshold 5). Targeted accounts: 0101, 0, 1234, admin, default, ftp (+1 more).  
*Recommended action:* Confirm whether 5.188.10.180 belongs to a known administrator or scanner. Check for any successful login from this IP after the attack window. If malicious, rate-limit or block it at the firewall/fail2ban after analyst validation and enforce key-based authentication on targeted accounts.

**BF-4101A38628** - SSH Brute Force - `185.190.58.151`  
Events: 18 | First: 2024-12-10 09:07:23 | Last: 2024-12-10 09:12:59  
18 failed SSH authentication attempts from 185.190.58.151 between 2024-12-10 09:07:23 and 09:12:59 (peak 18 failures within 10 min; threshold 5). Targeted accounts: 0, 123, admin, api.  
*Recommended action:* Confirm whether 185.190.58.151 belongs to a known administrator or scanner. Check for any successful login from this IP after the attack window. If malicious, rate-limit or block it at the firewall/fail2ban after analyst validation and enforce key-based authentication on targeted accounts.

**BF-EBD1ACEE3F** - SSH Brute Force - `103.99.0.122`  
Events: 30 | First: 2024-12-10 09:11:21 | Last: 2024-12-10 09:12:44  
30 failed SSH authentication attempts from 103.99.0.122 between 2024-12-10 09:11:21 and 09:12:44 (peak 30 failures within 10 min; threshold 5). Targeted accounts: admin, support, user, root, 1234, anonymous (+13 more).  
*Recommended action:* Confirm whether 103.99.0.122 belongs to a known administrator or scanner. Check for any successful login from this IP after the attack window. If malicious, rate-limit or block it at the firewall/fail2ban after analyst validation and enforce key-based authentication on targeted accounts.

**BF-0F579BD732** - SSH Brute Force - `187.141.143.180`  
Events: 80 | First: 2024-12-10 09:12:48 | Last: 2024-12-10 09:20:02  
80 failed SSH authentication attempts from 187.141.143.180 between 2024-12-10 09:12:48 and 09:20:02 (peak 80 failures within 10 min; threshold 5). Targeted accounts: root, eoor, butter, redhat, oracle, postgres (+22 more).  
*Recommended action:* Confirm whether 187.141.143.180 belongs to a known administrator or scanner. Check for any successful login from this IP after the attack window. If malicious, rate-limit or block it at the firewall/fail2ban after analyst validation and enforce key-based authentication on targeted accounts.

**UE-4D75072B16** - Username Enumeration - `187.141.143.180`  
Events: 109 | First: 2024-12-10 09:12:48 | Last: 2024-12-10 09:20:02  
187.141.143.180 attempted authentication with 28 distinct usernames (threshold 5); 24 of them (86%) do not exist on the host. Usernames: root, eoor, butter, redhat, oracle, postgres, nagios, www (+20 more).  
*Recommended action:* Review whether any of the targeted usernames exist and were later used successfully. Ensure sshd reveals no difference between valid and invalid users, restrict logins with AllowUsers/AllowGroups, and consider rate-limiting this source after validation.

**BF-78DB1BF147** - SSH Brute Force - `183.62.140.253`  
Events: 286 | First: 2024-12-10 10:54:29 | Last: 2024-12-10 11:04:43  
286 failed SSH authentication attempts from 183.62.140.253 between 2024-12-10 10:54:29 and 11:04:43 (peak 279 failures within 10 min; threshold 5). Targeted accounts: zhangyan, dff, root, oracle, test, ubuntu (+4 more).  
*Recommended action:* Confirm whether 183.62.140.253 belongs to a known administrator or scanner. Check for any successful login from this IP after the attack window. If malicious, rate-limit or block it at the firewall/fail2ban after analyst validation and enforce key-based authentication on targeted accounts.

**BF-13064D56AA** - SSH Brute Force - `103.99.0.122`  
Events: 16 | First: 2024-12-10 11:03:39 | Last: 2024-12-10 11:04:45  
16 failed SSH authentication attempts from 103.99.0.122 between 2024-12-10 11:03:39 and 11:04:45 (peak 16 failures within 10 min; threshold 5). Targeted accounts: admin, support, user, root, 1234, anonymous (+6 more).  
*Recommended action:* Confirm whether 103.99.0.122 belongs to a known administrator or scanner. Check for any successful login from this IP after the attack window. If malicious, rate-limit or block it at the firewall/fail2ban after analyst validation and enforce key-based authentication on targeted accounts.

### MEDIUM (7)

**BF-46557F9EF0** - SSH Brute Force - `5.36.59.76`  
Events: 6 | First: 2024-12-10 07:13:43 | Last: 2024-12-10 07:13:56  
6 failed SSH authentication attempts from 5.36.59.76 between 2024-12-10 07:13:43 and 07:13:56 (peak 6 failures within 10 min; threshold 5). Targeted accounts: root.  
*Recommended action:* Confirm whether 5.36.59.76 belongs to a known administrator or scanner. Check for any successful login from this IP after the attack window. If malicious, rate-limit or block it at the firewall/fail2ban after analyst validation and enforce key-based authentication on targeted accounts.

**BF-4B1E1A1D9E** - SSH Brute Force - `123.235.32.19`  
Events: 7 | First: 2024-12-10 07:32:27 | Last: 2024-12-10 07:34:23  
7 failed SSH authentication attempts from 123.235.32.19 between 2024-12-10 07:32:27 and 07:34:23 (peak 7 failures within 10 min; threshold 5). Targeted accounts: root.  
*Recommended action:* Confirm whether 123.235.32.19 belongs to a known administrator or scanner. Check for any successful login from this IP after the attack window. If malicious, rate-limit or block it at the firewall/fail2ban after analyst validation and enforce key-based authentication on targeted accounts.

**BF-04BD607967** - SSH Brute Force - `106.5.5.195`  
Events: 6 | First: 2024-12-10 08:39:49 | Last: 2024-12-10 08:39:59  
6 failed SSH authentication attempts from 106.5.5.195 between 2024-12-10 08:39:49 and 08:39:59 (peak 6 failures within 10 min; threshold 5). Targeted accounts: root.  
*Recommended action:* Confirm whether 106.5.5.195 belongs to a known administrator or scanner. Check for any successful login from this IP after the attack window. If malicious, rate-limit or block it at the firewall/fail2ban after analyst validation and enforce key-based authentication on targeted accounts.

**UE-DC9EAC145B** - Username Enumeration - `103.99.0.122`  
Events: 81 | First: 2024-12-10 09:11:20 | Last: 2024-12-10 11:04:45  
103.99.0.122 attempted authentication with 19 distinct usernames (threshold 5); 15 of them (79%) do not exist on the host. Usernames: admin, support, user, root, 1234, anonymous, ubnt, uucp (+11 more).  
*Recommended action:* Review whether any of the targeted usernames exist and were later used successfully. Ensure sshd reveals no difference between valid and invalid users, restrict logins with AllowUsers/AllowGroups, and consider rate-limiting this source after validation.

**BF-0479016137** - SSH Brute Force - `60.2.12.12`  
Events: 5 | First: 2024-12-10 10:04:54 | Last: 2024-12-10 10:05:22  
5 failed SSH authentication attempts from 60.2.12.12 between 2024-12-10 10:04:54 and 10:05:22 (peak 5 failures within 10 min; threshold 5). Targeted accounts: root.  
*Recommended action:* Confirm whether 60.2.12.12 belongs to a known administrator or scanner. Check for any successful login from this IP after the attack window. If malicious, rate-limit or block it at the firewall/fail2ban after analyst validation and enforce key-based authentication on targeted accounts.

**BF-914EE4DAC9** - SSH Brute Force - `119.4.203.64`  
Events: 6 | First: 2024-12-10 10:14:01 | Last: 2024-12-10 10:14:13  
6 failed SSH authentication attempts from 119.4.203.64 between 2024-12-10 10:14:01 and 10:14:13 (peak 6 failures within 10 min; threshold 5). Targeted accounts: admin.  
*Recommended action:* Confirm whether 119.4.203.64 belongs to a known administrator or scanner. Check for any successful login from this IP after the attack window. If malicious, rate-limit or block it at the firewall/fail2ban after analyst validation and enforce key-based authentication on targeted accounts.

**UE-44376579D6** - Username Enumeration - `183.62.140.253`  
Events: 295 | First: 2024-12-10 10:54:27 | Last: 2024-12-10 11:04:43  
183.62.140.253 attempted authentication with 10 distinct usernames (threshold 5); 8 of them (80%) do not exist on the host. Usernames: zhangyan, dff, root, oracle, test, ubuntu, git, boot (+2 more).  
*Recommended action:* Review whether any of the targeted usernames exist and were later used successfully. Ensure sshd reveals no difference between valid and invalid users, restrict logins with AllowUsers/AllowGroups, and consider rate-limiting this source after validation.

### LOW (1)

**UE-E7B3E39B69** - Username Enumeration - `5.188.10.180`  
Events: 29 | First: 2024-12-10 08:24:32 | Last: 2024-12-10 08:26:24  
5.188.10.180 attempted authentication with 7 distinct usernames (threshold 5); 6 of them (86%) do not exist on the host. Usernames: 0101, 0, 1234, admin, default, ftp, guest.  
*Recommended action:* Review whether any of the targeted usernames exist and were later used successfully. Ensure sshd reveals no difference between valid and invalid users, restrict logins with AllowUsers/AllowGroups, and consider rate-limiting this source after validation.

### Machine-learning anomalies (unconfirmed)

IsolationForest outliers - **not** confirmed attacks.

- `187.141.143.180` - Behaviour of 187.141.143.180 is statistically unusual (anomaly score 0.674): 109 attempts, 80 failures, 0 successes, 28 distinct usernames (root, eoor, butter, redhat, oracle, postgres (+22 more)). An anomaly is not a confirmed attack.
- `119.137.62.142` - Behaviour of 119.137.62.142 is statistically unusual (anomaly score 0.644): 1 attempts, 0 failures, 1 successes, 1 distinct usernames (fztu). An anomaly is not a confirmed attack.
- `183.62.140.253` - Behaviour of 183.62.140.253 is statistically unusual (anomaly score 0.652): 295 attempts, 286 failures, 0 successes, 10 distinct usernames (zhangyan, dff, root, oracle, test, ubuntu (+4 more)). An anomaly is not a confirmed attack.

## 10. Charts

### Authentication activity over time

![Authentication activity over time](../charts/auth_activity_over_time.png)

### Hourly distribution

![Hourly distribution](../charts/hourly_distribution.png)

### Top attacking IP addresses

![Top attacking IP addresses](../charts/top_attacking_ips.png)

### Most targeted usernames

![Most targeted usernames](../charts/top_targeted_usernames.png)

### Failed vs successful authentication

![Failed vs successful authentication](../charts/success_vs_failure.png)

### Alert severity distribution

![Alert severity distribution](../charts/alert_severity_distribution.png)

### Activity heatmap

![Activity heatmap](../charts/activity_heatmap.png)

## 11. Security recommendations

### 11.1 Enforce SSH key-based authentication

Password guessing is only possible while password authentication is enabled. Deploy Ed25519 keys (protected by a passphrase or hardware token) for every account, then disable passwords.

```
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
```

### 11.2 Disable direct root login

'root' exists on every Linux host and is the most guessed account. Administrators should log in with a named account and escalate with sudo, which also preserves accountability in the audit trail.

```
PermitRootLogin no
AllowGroups ssh-users
```

### 11.3 Rate-limit and block repeated suspicious attempts

Limit authentication attempts per connection and throttle repeated failures per source (fail2ban, sshguard or firewall rate limits). SSH Sentinel never blocks addresses itself: blocking decisions must be validated by an analyst to avoid locking out legitimate users behind shared NAT addresses.

```
MaxAuthTries 3
LoginGraceTime 30
MaxStartups 10:30:60
# fail2ban jail.local: [sshd] enabled = true, maxretry = 5, findtime = 10m, bantime = 1h
```

## 12. Detection configuration

| Parameter | Value |
|---|---|
| Brute-force threshold | 5 failures |
| Detection window | 10 minutes (sliding) |
| Username enumeration threshold | 5 distinct usernames |
| Compromise rule | >= 3 failures then success within the window |
| Log year | 2024 |
| ML anomaly detection | enabled |

## 13. Limitations of the analysis

- Syslog timestamps do not contain a year; the configured year is assumed and Dec->Jan rollover is inferred. Time zones are those of the logging host.
- Detection is based on source IP addresses: attackers behind NAT gateways or proxies share an address, and distributed attacks spread over many IPs can stay below per-IP thresholds.
- Slow, low-frequency attacks that stay under the sliding-window threshold are not flagged by the brute-force rule (the enumeration rule partially compensates).
- Only the supplied log file is analysed: no correlation with firewall, VPN, EDR or other host logs.
- Successful logins after failures may be legitimate (e.g. a user mistyping a password); CRITICAL alerts require analyst confirmation.
- Machine-learning anomalies (if enabled) are statistical outliers, not confirmed attacks.

---
*SSH Sentinel is a defensive, offline analysis tool. It never blocks addresses automatically; all response actions require analyst validation.*
