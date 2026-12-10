# Security Notes

This document records the secure-development measures applied to SSH Sentinel and the
justification for every finding that remains in [`bandit-report.txt`](bandit-report.txt).

## How the audit was run

```bash
bandit -r . -c pyproject.toml -f txt -o security/bandit-report.txt
```

`pyproject.toml` excludes `.venv/` (third-party code) and `tests/` (pytest relies on `assert`,
which Bandit reports as B101 by design). Every other Python file in the project is scanned.

## Result summary (Bandit 1.9.4, Python 3.14)

| Severity | Count |
|----------|-------|
| High     | 0     |
| Medium   | 0     |
| Low      | 3     |

Lines of code scanned: ~4,750. Suppressed with `# nosec`: 1 (documented below).

## Remaining findings and justification

### B105 `hardcoded_password_string` x3 - `core/enums.py` lines 11, 12, 15 - **False positive**

```python
FAILED_PASSWORD = "failed_password"
FAILED_PASSWORD_INVALID_USER = "failed_password_invalid_user"
ACCEPTED_PASSWORD = "accepted_password"
```

Bandit flags any string assigned to a name containing "password". These are `EventType` enum
*identifiers* for the sshd messages "Failed password" / "Accepted password"; they are not
secrets and are never used for authentication. The findings were intentionally **left visible**
in the report (rather than suppressed) so that reviewers can see and verify them.

### Suppressed: B311 `random` - `scripts/generate_synthetic_log.py`

The synthetic-fixture generator uses `random.Random(seed)` to produce *reproducible* test data.
Cryptographic randomness is neither required nor desirable here (determinism is the goal), so the
line carries `# nosec B311` with an explanatory comment. The module is a developer script and is
never imported by the application.

## Secure-development measures

| Area | Measure |
|------|---------|
| Code execution | No `eval()`, `exec()`, `pickle` loading of user data, or `subprocess` calls. The dashboard launcher calls Streamlit's CLI entry point in-process. |
| Credentials | No credentials, tokens or API keys anywhere in the code base. The application needs none. |
| Paths | All paths derive from `config.PROJECT_ROOT`; no personal or absolute paths are hard-coded. Evidence metadata and reports store only the **file name**, never the full local path. |
| Input validation | `core/validation.py` checks existence, file type (`.log`, `.txt`, rotated `.N`, extension-less), size limits (2 GiB analysis, 200 MiB upload) and integer ranges. CLI arguments use bounded argparse types; settings are validated in `DetectionConfig` / `AppSettings`. |
| Uploads | File names are reduced to a safe basename (`sanitize_filename`), restricted to `.log`/`.txt`, written only inside `data/uploads/`, and the resolved target is re-checked against that directory (path-traversal defence in depth). |
| Untrusted log content | Parsing never raises on hostile input (bad bytes are replaced, malformed lines are counted). Everything rendered as HTML (dashboard cards, HTML report) passes through `html.escape`; a test injects `<script>` into usernames to prove it. |
| Spreadsheet injection | CSV exports prefix cells beginning with `= + - @` (CWE-1236). |
| Integrity | SHA-256 computed in 64 KiB blocks before parsing; `verify_sha256` uses `hmac.compare_digest`. |
| Regex safety | All regular expressions are anchored and avoid nested quantifiers to prevent catastrophic backtracking (ReDoS). |
| Resource limits | `message repeated N times` expansion is capped (`max_repeat`), the monitor reads at most 8 MiB per poll and keeps at most 500k events. |
| Network | Fully offline. Streamlit binds to `127.0.0.1` and usage statistics are disabled in `.streamlit/config.toml`. GeoIP uses a local `.mmdb` file only. |
| Response actions | The tool never blocks IPs or modifies system configuration. All recommendations require analyst validation. |
| Logging | Diagnostics go through `logging`; `print`-style output is limited to the CLI's user-facing results. |

## Residual risks

- `streamlit` renders some HTML with `unsafe_allow_html=True` for styling. All dynamic values
  are escaped in `dashboard/components.py`; new components must keep using `esc()`.
- Exposing the dashboard on a non-loopback interface would make uploaded logs reachable by other
  hosts. Keep the default `127.0.0.1` binding or put an authenticating reverse proxy in front.
