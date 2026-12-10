# SSH Sentinel – SSH Intrusion Detection & Monitoring System

**SSH Sentinel** is a defensive, offline security-monitoring platform written entirely in Python.
It analyses existing OpenSSH authentication logs, detects brute-force attacks, username
enumeration and potentially compromised accounts, and presents the results in a modern dark-themed
SOC dashboard with professional Markdown/HTML reporting and SHA-256 evidence integrity.

> **Defensive use only.** SSH Sentinel reads log files. It performs no network scanning, makes no
> SSH connections, never interacts with remote machines and never blocks an IP address
> automatically.

---

## Table of contents

1. [Objectives](#objectives)
2. [Screenshots](#screenshots)
3. [Main features](#main-features)
4. [Technologies](#technologies)
5. [Architecture](#architecture)
6. [Folder structure](#folder-structure)
7. [Installation](#installation)
8. [Dataset](#dataset)
9. [Launching the dashboard](#launching-the-dashboard)
10. [Command-line interface](#command-line-interface)
11. [Configuring detection thresholds](#configuring-detection-thresholds)
12. [Generating reports](#generating-reports)
13. [Tests, Ruff and Bandit](#tests-ruff-and-bandit)
14. [Example detection output](#example-detection-output)
15. [Detection algorithms](#detection-algorithms)
16. [Limitations and false positives](#limitations-and-false-positives)
17. [Security recommendations](#security-recommendations)
18. [Bonus features](#bonus-features)
19. [Troubleshooting](#troubleshooting)
20. [Future improvements](#future-improvements)
21. [License and disclaimer](#license)

---

## Objectives

- Parse SSH authentication logs robustly and efficiently, using a streaming generator.
- Detect brute-force attacks, username enumeration and successful logins following attacks.
- Give a SOC analyst a central dashboard to monitor, investigate, analyse and report.
- Preserve evidence integrity with SHA-256 and produce professional, reproducible reports.
- Demonstrate secure, tested, maintainable Python engineering (pytest, Ruff, Bandit).

## Screenshots

| Overview | Threat Detection | IP Investigation |
|---|---|---|
| ![Overview](docs/screenshots/overview.jpg) | ![Threats](docs/screenshots/threat_detection.jpg) | ![IP](docs/screenshots/ip_investigation.jpg) |

The screenshots above were captured with `data/SSH_2k.log` loaded. **To add or refresh
screenshots:** launch the dashboard, open a page, capture the browser window (Windows
<kbd>Win</kbd>+<kbd>Shift</kbd>+<kbd>S</kbd>, macOS <kbd>Cmd</kbd>+<kbd>Shift</kbd>+<kbd>4</kbd>,
Linux <kbd>PrtSc</kbd>), save the image to `docs/screenshots/` (e.g. `analytics.png`) and
reference it in the table with `![Analytics](docs/screenshots/analytics.png)`.

## Main features

| Area | Capabilities |
|---|---|
| **Parsing** | Streaming generator, 16 SSH event types, syslog and ISO-8601 timestamps, configurable year with Dec → Jan rollover, `message repeated N times` expansion, IPv4/IPv6, statistics for recognised/ignored/error lines. Never crashes on malformed input. |
| **Detection** | Sliding-window brute force (`deque`), username enumeration, potential compromise (CRITICAL), pluggable `Detector` ABC, de-duplication, severity ordering. |
| **Dashboard** | 8 pages: Overview, Log Explorer, Threat Detection, IP Investigation, Analytics, Reports, Live Monitor, Settings. Dark SOC theme, interactive Plotly charts, colour-coded severities. |
| **Log Explorer** | Upload `.log`/`.txt`, load `SSH_2k.log`, search by IP or username, filter by event type, outcome and time range, paginated table, original log lines, CSV/JSON export. |
| **Investigation** | Per-IP profile: attempts, failures, successes, usernames, first/last activity, indicators, timeline, associated alerts, optional offline GeoLite2 country, JSON export. |
| **Reporting** | Markdown + self-contained HTML report (13 sections), 7 PNG charts, alerts JSON, statistics CSV, SHA-256 evidence block. |
| **Integrity** | SHA-256 in 64 KiB blocks before parsing; constant-time verification. |
| **Bonus** | IsolationForest anomaly detection with rule comparison, GeoLite2 geolocation, `tail -f` live monitoring with rotation/truncation handling, JSON export everywhere. |

## Technologies

Python 3.11+ (tested on 3.14) · `pathlib`, `re`, `dataclasses`, `enum`, `abc`,
`collections.deque`, `argparse`, `hashlib`, `datetime`, `logging`, `json` · pandas, NumPy ·
Matplotlib (report charts), Plotly (interactive charts) · Streamlit with custom CSS ·
scikit-learn (optional) · geoip2 (optional) · pytest, pytest-cov, Bandit, Ruff.

## Architecture

```
CLI (main.py) ─┐                      ┌─ Streamlit dashboard (app.py, dashboard/)
               ▼                      ▼
         core/pipeline.py: validate → SHA-256 → parse → detect → statistics → (ML)
               │            │           │          │              │
       core/validation  core/integrity core/parser core/detection_engine → detectors/*
                                                    analysis/ (pandas, matplotlib)
                                                    reports/  (Markdown, HTML, JSON, CSV)
                                                    monitoring/ (tail -f)  enrichment/ (GeoIP)
```

The CLI and the dashboard share **the same pipeline, parser and detection engine**. The domain
layer has no dependency on Streamlit. Details: [docs/architecture.md](docs/architecture.md).

## Folder structure

```
ssh-sentinel/
├── app.py                     Streamlit entry point (navigation only)
├── main.py                    argparse CLI: analyze | report | hash | monitor
├── config.py                  paths, documented defaults, validated settings
├── requirements.txt · pyproject.toml · README.md · LICENSE · .gitignore
├── .streamlit/config.toml     dark theme, localhost binding, telemetry off
├── core/
│   ├── enums.py               EventType, Severity, RuleType
│   ├── models.py              LogEntry, Alert, ParseStatistics
│   ├── parser.py              LogParser (generator-based)
│   ├── detection_engine.py    DetectionEngine, DetectionResult
│   ├── integrity.py           SHA-256 evidence
│   ├── validation.py          input validation
│   └── pipeline.py            shared analysis pipeline
├── detectors/
│   ├── base.py                Detector ABC + helpers
│   ├── brute_force.py         BruteForceDetector
│   ├── user_enumeration.py    UserEnumerationDetector
│   ├── compromise.py          CompromiseDetector
│   └── anomaly_detector.py    AnomalyDetector (IsolationForest, optional)
├── analysis/
│   ├── statistics.py          pandas statistics & IP profiles
│   └── visualizations.py      matplotlib report charts
├── reports/
│   ├── report.py              Markdown / HTML report generator
│   ├── exporters.py           JSON / CSV exports
│   ├── templates/report.html  HTML report template
│   ├── charts/                generated PNG charts
│   └── generated/             generated reports and exports
├── dashboard/
│   ├── overview.py  log_explorer.py  threats.py  ip_investigation.py
│   ├── analytics.py  reports.py  live_monitor.py  settings.py
│   ├── components.py  charts.py  state.py
│   └── styles.css
├── monitoring/file_monitor.py FileMonitor, MonitorSession
├── enrichment/geoip.py        optional offline GeoLite2 lookups
├── security/                  bandit-report.txt, security-notes.md
├── tests/                     pytest suite (147 tests)
├── data/                      SSH_2k.log (you add it), synthetic sample, uploads/
├── docs/                      architecture, methodology, critical analysis, screenshots
└── scripts/                   run_dashboard.py, run_analysis.py,
                               generate_synthetic_log.py, simulate_log_growth.py
```

## Installation

Requirements: **Python 3.11 or newer** and `pip`.

### Windows (PowerShell)

```powershell
cd ssh-sentinel
py -3 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

If activation is blocked, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, or use
`.venv\Scripts\python.exe` directly.

### Linux / macOS

```bash
cd ssh-sentinel
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Optional GeoLite2 support: `pip install geoip2`.

## Dataset

### Loghub SSH_2k.log (primary dataset)

`data/SSH_2k.log` is the **OpenSSH 2k sample from the [Loghub](https://github.com/logpai/loghub)
repository** (`OpenSSH/OpenSSH_2k.log`, renamed). It contains 2,000 sshd lines from one server
(`LabSZ`) on 10 December between 06:55:46 and 11:04:45; the year is not recorded.

| Property | Value |
|---|---|
| Source | `https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log` |
| Size | 225,216 bytes, 2,000 lines |
| SHA-256 | `1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f` |

To restore it on a fresh checkout (Windows PowerShell):

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log -OutFile data/SSH_2k.log
```

Linux / macOS:

```bash
curl -L -o data/SSH_2k.log https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log
```

Verify it with `python main.py hash --input data/SSH_2k.log --verify 1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f`.

If you use the dataset in academic work, cite Loghub: J. Zhu, S. He, P. He, J. Liu and M. R. Lyu,
*"Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics"*, ISSRE 2023.

The dashboard opens `SSH_2k.log` by default. The example report, charts and screenshots in this
repository were produced from it.

### Synthetic fixture (secondary)

`data/sample_synthetic_ssh.log` is a **synthetic fixture** clearly labelled as such (fabricated
events, RFC 5737 documentation addresses). Unlike `SSH_2k.log`, it contains a successful
compromise, a slow attacker and benign typos, so it exercises every rule. It is the fallback
when `SSH_2k.log` is absent. Regenerate it with:

```bash
python scripts/generate_synthetic_log.py
```

## Launching the dashboard

```bash
streamlit run app.py
```

or, from any directory:

```bash
python scripts/run_dashboard.py --port 8501
```

Then open <http://localhost:8501>. The server binds to `127.0.0.1` only.

## Command-line interface

```bash
python main.py --help
python main.py analyze --input data/SSH_2k.log
python main.py analyze --input data/SSH_2k.log --threshold 5 --window 10 --users 5
python main.py analyze --input data/SSH_2k.log --ml --json-out reports/generated/alerts.json
python main.py report  --input data/SSH_2k.log
python main.py report  --input data/SSH_2k.log --format html --output-dir reports/generated
python main.py hash    --input data/SSH_2k.log
python main.py hash    --input data/SSH_2k.log --verify <sha256>
python main.py monitor --input data/SSH_2k.log
python main.py monitor --input data/live_demo.log --interval 2 --from-start
```

| Option | Default | Meaning |
|---|---|---|
| `--threshold / -t` | 5 | failures within the window that trigger brute force |
| `--window / -w` | 10 | sliding window (minutes) for brute force and compromise |
| `--users / -u` | 5 | distinct usernames that trigger enumeration |
| `--compromise-failures` | 3 | failures before a success that indicate compromise |
| `--year / -y` | 2024 | year assumed for syslog timestamps (no year in syslog) |
| `--ml` | off | enable IsolationForest anomaly detection |
| `--log-level` | WARNING | diagnostic logging verbosity |

Exit codes: `0` no alerts · `1` alerts · `2` CRITICAL alerts · `3` hash mismatch ·
`4` invalid input · `5` I/O error. They make the CLI usable in scripts and CI.

### Analysing SSH_2k.log end to end

```bash
python scripts/run_analysis.py --input data/SSH_2k.log --ml
```

This prints the summary and writes the Markdown/HTML reports, alerts JSON, statistics CSV and
charts.

## Configuring detection thresholds

- **Dashboard:** *Settings* page → thresholds, window, enumeration threshold, compromise
  failures, log year, ML, GeoLite2 path, report directory and auto-refresh. Inputs are validated;
  saving re-runs the analysis and persists to `sentinel_settings.json`.
- **CLI:** `--threshold`, `--window`, `--users`, `--compromise-failures`, `--year`.
- **Code defaults:** `config.py` (`DEFAULT_*` constants).

The default year is **2024**, an explicit, documented choice (Loghub does not record the year,
and a leap year accepts a legitimate `Feb 29`). Set it to the real acquisition year when known.

## Generating reports

- **Dashboard:** *Reports* → *Generate report* → download HTML, Markdown, charts (ZIP), alerts
  JSON, statistics CSV or the full detection JSON. The SHA-256 and analysis time are shown there.
- **CLI:** `python main.py report --input data/SSH_2k.log`.

Output: `reports/generated/ssh_sentinel_report_<timestamp>.{md,html}`,
`alerts_<timestamp>.json`, `statistics_<timestamp>.csv`, and PNG charts in `reports/charts/`.
The HTML report embeds its charts and is a single self-contained file.

Example output generated from `SSH_2k.log` (with `--ml`) is committed as
[`reports/generated/example_report.html`](reports/generated/example_report.html),
[`example_report.md`](reports/generated/example_report.md),
[`example_alerts.json`](reports/generated/example_alerts.json),
[`example_statistics.csv`](reports/generated/example_statistics.csv) and the PNGs in
[`reports/charts/`](reports/charts/).

## Tests, Ruff and Bandit

```bash
pytest                                   # 147 tests
pytest --cov --cov-report=term           # coverage of core/ and detectors/
ruff check .                             # lint (PEP 8, bugbear, security, pylint rules)
ruff format --check .                    # formatting
bandit -r . -c pyproject.toml -f txt -o security/bandit-report.txt
```

Current results: **147 passed**, **98 %** coverage of `core/` + `detectors/`, Ruff clean,
Bandit **0 high / 0 medium / 3 low** (all justified false positives, see
[security/security-notes.md](security/security-notes.md)).

## Example detection output

From `python main.py analyze --input data/SSH_2k.log --ml` (Loghub dataset, default settings):

```
SSH SENTINEL - analysis summary
================================================================
File            : SSH_2k.log (219.94 KiB)
SHA-256         : 1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f
Lines           : 2000 total, 1744 recognised, 256 ignored, 0 errors
Period          : 2024-12-10 06:55:46 -> 2024-12-10 11:04:45
Auth attempts   : 533 (532 failed, 1 successful, 99.8% failure rate)
Invalid users   : 139 attempts (26.1% of failures target non-existent users)
Source IPs      : 30 unique, 11 suspicious
Alerts          : 16 (CRITICAL=0, HIGH=8, MEDIUM=7, LOW=1)
Security status : HIGH RISK
----------------------------------------------------------------
[! ] HIGH     BF-92FA6B19E3  SSH Brute Force              112.95.230.3     events=26
[! ] HIGH     BF-0F579BD732  SSH Brute Force              187.141.143.180  events=80
      80 failed SSH authentication attempts from 187.141.143.180 between 2024-12-10 09:12:48
      and 09:20:02 (peak 80 failures within 10 min; threshold 5). Targeted accounts: root,
      eoor, butter, redhat, oracle, postgres (+22 more).
[! ] HIGH     UE-4D75072B16  Username Enumeration         187.141.143.180  events=109
      187.141.143.180 attempted authentication with 28 distinct usernames (threshold 5);
      24 of them (86%) do not exist on the host. ...
[! ] HIGH     BF-78DB1BF147  SSH Brute Force              183.62.140.253   events=286
      286 failed SSH authentication attempts ... (peak 279 failures within 10 min) ...
...
ML anomalies (ok): 3 - not confirmed attacks
  both       : 183.62.140.253, 187.141.143.180
  ml_only    : 119.137.62.142
```

What the results show:

- **Every line is accounted for**: 0 parse errors. The 256 ignored lines are sshd messages that
  repeat events already counted (`check pass; user unknown`, `input_userauth_request: invalid
  user …`, PAM max-retries notices), so they are deliberately not double-counted.
- **One address, 183.62.140.253, produced 286 of the 532 failures** (≈ 28 attempts/minute),
  mostly against `root`.
- **No CRITICAL alert**: the only successful login (`fztu` from 119.137.62.142, password) was
  not preceded by failures from that address, so the compromise rule correctly stays silent.
- **ML flags exactly that login's address** as an outlier because it is the only IP with a
  success. This illustrates that an anomaly is *unusual*, not *malicious*.

The synthetic fixture complements this with a CRITICAL compromise and a slow attacker the rules
miss (`python main.py analyze --input data/sample_synthetic_ssh.log --ml`).

## Detection algorithms

| Rule | Logic | Severity |
|---|---|---|
| **Brute force** | Per IP, a `deque` holds failures within the last *T* minutes; ≥ *N* ⇒ incident; overlapping windows merge into one alert. O(n). | MEDIUM; HIGH at ≥ 5N, or ≥ 2N against root/admin |
| **Username enumeration** | Per IP, distinct usernames in failures and `Invalid user` notices over the whole log; ≥ *K* ⇒ alert. | LOW (K), MEDIUM (2K), HIGH (4K) |
| **Potential compromise** | Per IP, a successful login preceded by ≥ *M* failures within *T* minutes. | **CRITICAL** |
| **ML anomaly** (optional) | IsolationForest over 8 per-IP behavioural features; compared with rule results; never counted as alerts. | LOW / MEDIUM |

Full description: [docs/methodology.md](docs/methodology.md).

## Limitations and false positives

- **NAT / proxies:** many users behind one IP can exceed thresholds; attackers can hide there.
- **Distributed attacks:** botnets spreading attempts across many IPs stay below per-IP thresholds.
- **Slow attacks:** attempts paced outside the window are missed by the brute-force rule.
- **Credential stuffing:** a first-try success produces no failures.
- **Benign failures:** typos, stale automation credentials and SSH agents offering many keys.
- **Timestamps:** no year or time zone in syslog; the configured year is an assumption.
- **ML:** anomalies are statistical outliers, not confirmed attacks.

See [docs/critical_analysis.md](docs/critical_analysis.md) for the full academic discussion.

## Security recommendations

1. **Use key-based authentication**: `PasswordAuthentication no`, `PubkeyAuthentication yes`.
2. **Disable direct root login**: `PermitRootLogin no`; administer via named accounts and `sudo`.
3. **Rate-limit repeated attempts**: `MaxAuthTries 3`, `LoginGraceTime 30`, fail2ban/sshguard,
   firewall rate limits, after analyst validation. SSH Sentinel never blocks IPs itself.

Additional: restrict access with `AllowUsers`/`AllowGroups`, expose SSH only via VPN/bastion,
enable MFA, and centralise logs with RFC 5424 timestamps.

## Bonus features

### Machine-learning detection

Enable in *Settings* or with `--ml`. Requires scikit-learn (in `requirements.txt`). Results
appear in *Threat Detection → ML anomalies* with a comparison (both / ML only / rules only).

### Offline IP geolocation

1. `pip install geoip2`
2. Download `GeoLite2-Country.mmdb` from MaxMind (free account) and save it, e.g.
   `data/GeoLite2-Country.mmdb`.
3. Enter that path in *Settings → GeoLite2 database path*.

Private and documentation ranges are labelled as such. Without the package or database, the
application works normally and shows "Geolocation not configured".

### Continuous monitoring

```bash
# Terminal 1 - produce a growing local file (synthetic lines)
python scripts/simulate_log_growth.py --target data/live_demo.log --rate 4 --count 300
# Terminal 2 - follow it
python main.py monitor --input data/live_demo.log --interval 2
```

Or use the dashboard's *Live Monitor* page. Only appended bytes are read; truncation and
rotation (file identity change) are detected and handled.

### JSON export

Alerts, filtered events, IP investigations, full detection results and statistics can be
exported from the dashboard; the CLI offers `--json-out` and `report`.

## Troubleshooting

| Problem | Fix |
|---|---|
| `Input file not found: SSH_2k.log` | Download the dataset into `data/` (see [Dataset](#dataset)). |
| `Unsupported file type` | Only `.log`, `.txt`, rotated `.N` and extension-less files are accepted. |
| All timestamps in the wrong year | Set `--year` or *Settings → Log file year*. |
| Many parse errors | Check that the file is OpenSSH syslog output; see *Log Explorer → Parsing errors*. |
| `streamlit: command not found` | Activate the virtual environment, or use `python -m streamlit run app.py`. |
| Port 8501 in use | `python scripts/run_dashboard.py --port 8502`. |
| ML tab says "skipped" | Install scikit-learn; at least 8 distinct source IPs are required. |
| Geolocation not shown | Install `geoip2` and configure a valid `.mmdb` path. |
| PowerShell blocks activation | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`. |

## Future improvements

Per-account and global-rate detectors for distributed attacks · multi-window thresholds and
baselining · persistent alert history · correlation with firewall/VPN/EDR logs · journald JSON
and RFC 5424 ingestion · SIEM export (ECS, Sigma) · analyst feedback loop · PDF export ·
role-based access for multi-user deployments.

## License

Released under the [MIT License](LICENSE).

## Disclaimer

SSH Sentinel is intended **exclusively for defensive security monitoring, education and
research** on logs you are authorised to analyse. It contains no offensive capability, performs
no scanning or connections, and takes no automatic response actions. Detections are indicators
that require human validation before any action is taken.
