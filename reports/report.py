"""Professional Markdown and HTML security report generation.

HTML reports are self-contained (charts embedded as base64 PNG, CSS inline)
so they can be archived or e-mailed as a single evidence file. Every value
taken from the log is HTML-escaped.
"""

from __future__ import annotations

import base64
import html
import logging
import os
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from string import Template

import pandas as pd

from analysis import statistics as stats
from analysis.visualizations import generate_report_charts
from config import CHARTS_DIR, GENERATED_DIR, TEMPLATES_DIR
from core.enums import Severity
from core.models import Alert
from core.pipeline import AnalysisResult

logger = logging.getLogger(__name__)

HTML_TEMPLATE = TEMPLATES_DIR / "report.html"

CHART_TITLES = {
    "activity": "Authentication activity over time",
    "outcome": "Failed vs successful authentication",
    "hourly": "Hourly distribution",
    "top_ips": "Top attacking IP addresses",
    "usernames": "Most targeted usernames",
    "severity": "Alert severity distribution",
    "heatmap": "Activity heatmap",
}

RECOMMENDATIONS: list[tuple[str, str, str]] = [
    (
        "Enforce SSH key-based authentication",
        "Password guessing is only possible while password authentication is enabled. Deploy "
        "Ed25519 keys (protected by a passphrase or hardware token) for every account, then disable "
        "passwords.",
        "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\n"
        "AuthenticationMethods publickey",
    ),
    (
        "Disable direct root login",
        "'root' exists on every Linux host and is the most guessed account. Administrators should log "
        "in with a named account and escalate with sudo, which also preserves accountability in the "
        "audit trail.",
        "PermitRootLogin no\nAllowGroups ssh-users",
    ),
    (
        "Rate-limit and block repeated suspicious attempts",
        "Limit authentication attempts per connection and throttle repeated failures per source "
        "(fail2ban, sshguard or firewall rate limits). SSH Sentinel never blocks addresses itself: "
        "blocking decisions must be validated by an analyst to avoid locking out legitimate users "
        "behind shared NAT addresses.",
        "MaxAuthTries 3\nLoginGraceTime 30\nMaxStartups 10:30:60\n"
        "# fail2ban jail.local: [sshd] enabled = true, maxretry = 5, findtime = 10m, bantime = 1h",
    ),
]

LIMITATIONS = [
    "Syslog timestamps do not contain a year; the configured year is assumed and Dec->Jan rollover "
    "is inferred. Time zones are those of the logging host.",
    "Detection is based on source IP addresses: attackers behind NAT gateways or proxies share an "
    "address, and distributed attacks spread over many IPs can stay below per-IP thresholds.",
    "Slow, low-frequency attacks that stay under the sliding-window threshold are not flagged by the "
    "brute-force rule (the enumeration rule partially compensates).",
    "Only the supplied log file is analysed: no correlation with firewall, VPN, EDR or other host logs.",
    "Successful logins after failures may be legitimate (e.g. a user mistyping a password); "
    "CRITICAL alerts require analyst confirmation.",
    "Machine-learning anomalies (if enabled) are statistical outliers, not confirmed attacks.",
]


@dataclass
class ReportArtifacts:
    """Paths of the files produced by :func:`save_report`."""

    markdown: Path | None
    html: Path | None
    charts: dict[str, Path]


def _fmt_dt(value: datetime | pd.Timestamp | None) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S") if value is not None and not pd.isna(value) else "n/a"


def _md_escape(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


class ReportGenerator:
    """Build Markdown and HTML reports from an :class:`AnalysisResult`."""

    def __init__(
        self, result: AnalysisResult, charts: dict[str, Path] | None = None, chart_link_base: str = "../charts"
    ) -> None:
        self.result = result
        self.charts = charts or {}
        self.chart_link_base = chart_link_base.rstrip("/")
        self.generated_at = datetime.now().replace(microsecond=0)

    # ------------------------------------------------------------ content
    def executive_summary(self) -> list[str]:
        """Paragraphs summarising the findings for non-technical readers."""
        s = self.result.summary
        alerts = self.result.alerts
        period = f"{_fmt_dt(s.first_event)} to {_fmt_dt(s.last_event)}"
        paragraphs = [
            f"SSH Sentinel analysed {s.total_lines:,} log lines covering {period}. It identified "
            f"{s.auth_attempts:,} authentication attempts from {s.unique_source_ips:,} unique source "
            f"addresses; {s.failed_attempts:,} attempts failed ({s.failure_rate_pct:.1f}%) and "
            f"{s.successful_logins:,} succeeded.",
            f"The detection engine raised {s.total_alerts} alert(s) involving {s.suspicious_ips} "
            f"suspicious IP address(es), including {s.critical_alerts} CRITICAL alert(s). "
            f"Overall security status: **{s.security_status}**.",
        ]
        critical = [a for a in alerts if a.severity is Severity.CRITICAL]
        if critical:
            users = sorted({a.details.get("compromised_user", "?") for a in critical})
            paragraphs.append(
                "Immediate attention required: successful logins were observed after brute-force "
                f"activity for account(s) {', '.join(users)}. These sessions must be verified with "
                "the account owners and investigated as potential compromises."
            )
        top = stats.top_failed_ips(self.result.dataframe, 1)
        if not top.empty:
            paragraphs.append(
                f"The most active attacking address was {top.iloc[0]['source_ip']} with "
                f"{int(top.iloc[0]['failed_attempts'])} failed attempts."
            )
        return paragraphs

    def _metadata_rows(self) -> list[tuple[str, str]]:
        ev = self.result.evidence
        return [
            ("Report generated", _fmt_dt(self.generated_at)),
            ("Analysis completed", _fmt_dt(self.result.completed_at)),
            ("Tool", "SSH Sentinel - SSH Intrusion Detection & Monitoring System"),
            ("Mode", "Offline, read-only log analysis (no automatic blocking)"),
            ("Assumed log year", str(self.result.config.log_year)),
            ("ML anomaly detection", self.result.ml_status),
            ("Evidence file", ev.file_name),
        ]

    def _file_rows(self) -> list[tuple[str, str]]:
        ev = self.result.evidence
        return [
            ("File name", ev.file_name),
            ("File size", f"{ev.size_human} ({ev.file_size:,} bytes)"),
            ("Last modified", _fmt_dt(ev.modified_time)),
            ("Hashed at", _fmt_dt(ev.analysis_time)),
            ("SHA-256", ev.sha256),
        ]

    def _parsing_rows(self) -> list[tuple[str, str]]:
        p = self.result.parse_stats
        return [
            ("Total lines read", f"{p.total_lines:,}"),
            ("Recognised SSH lines", f"{p.recognized_lines:,} ({p.recognition_rate:.1f}%)"),
            ("Ignored lines", f"{p.ignored_lines:,}"),
            ("Parsing errors", f"{p.parse_errors:,}"),
            ("Events emitted", f"{p.events_emitted:,}"),
        ]

    def _auth_rows(self) -> list[tuple[str, str]]:
        s = self.result.summary
        return [
            ("Authentication attempts", f"{s.auth_attempts:,}"),
            ("Successful logins", f"{s.successful_logins:,}"),
            ("Failed attempts", f"{s.failed_attempts:,} ({s.failure_rate_pct:.1f}%)"),
            ("Invalid-user attempts", f"{s.invalid_user_attempts:,}"),
            ("Failures against non-existent users", f"{s.invalid_user_failure_pct:.1f}%"),
            ("Success / failure ratio", f"{s.success_failure_ratio:.4f}"),
            ("Unique source IPs", f"{s.unique_source_ips:,}"),
            ("Suspicious IPs", f"{s.suspicious_ips:,}"),
        ]

    def _config_rows(self) -> list[tuple[str, str]]:
        c = self.result.config
        return [
            ("Brute-force threshold", f"{c.brute_force_threshold} failures"),
            ("Detection window", f"{c.window_minutes} minutes (sliding)"),
            ("Username enumeration threshold", f"{c.enumeration_threshold} distinct usernames"),
            ("Compromise rule", f">= {c.compromise_min_failures} failures then success within the window"),
            ("Log year", str(c.log_year)),
            ("ML anomaly detection", "enabled" if c.enable_ml else "disabled"),
        ]

    def _alerts_by_severity(self) -> list[tuple[Severity, list[Alert]]]:
        return [
            (level, [a for a in self.result.alerts if a.severity is level])
            for level in sorted(Severity, key=lambda s: -s.rank)
        ]

    # ------------------------------------------------------------ markdown
    def generate_markdown(self) -> str:
        """Render the report as GitHub-flavoured Markdown."""
        r = self.result
        out: list[str] = ["# SSH Sentinel - Security Analysis Report", ""]
        out += [f"> Status: **{r.summary.security_status}** - generated {_fmt_dt(self.generated_at)}", ""]

        def table(rows: list[tuple[str, str]], headers: tuple[str, str] = ("Field", "Value")) -> None:
            out.extend([f"| {headers[0]} | {headers[1]} |", "|---|---|"])
            out.extend(f"| {_md_escape(k)} | {_md_escape(v)} |" for k, v in rows)
            out.append("")

        out += ["## 1. Executive summary", ""]
        for paragraph in self.executive_summary():
            out += [paragraph, ""]
        out += ["## 2. Analysis metadata", ""]
        table(self._metadata_rows())
        out += ["## 3. Original log file", ""]
        table(self._file_rows())
        out += [
            "## 4. SHA-256 integrity hash",
            "",
            f"`{r.evidence.sha256}`",
            "",
            "Verify with `python main.py hash --input <file> --verify <hash>` or "
            "`sha256sum` / `Get-FileHash -Algorithm SHA256`.",
            "",
        ]
        out += ["## 5. Parsing statistics", ""]
        table(self._parsing_rows())
        out += ["## 6. Authentication statistics", ""]
        table(self._auth_rows(), ("Metric", "Value"))

        out += ["## 7. Top 10 suspicious IP addresses", ""]
        top = stats.top_failed_ips(r.dataframe, 10)
        suspicious = set(r.detection.suspicious_ips)
        if top.empty:
            out += ["No failed authentication attempts were observed.", ""]
        else:
            out += ["| # | Source IP | Failed attempts | Distinct users | Alerted |", "|---|---|---|---|---|"]
            for i, row in enumerate(top.itertuples(index=False), 1):
                flag = "yes" if row.source_ip in suspicious else "no"
                out.append(f"| {i} | {row.source_ip} | {row.failed_attempts} | {row.distinct_users} | {flag} |")
            out.append("")

        out += ["## 8. Top targeted usernames", ""]
        users = stats.top_usernames(r.dataframe, 10)
        if users.empty:
            out += ["No targeted usernames recorded.", ""]
        else:
            out += ["| # | Username | Attempts | Non-existent | Source IPs |", "|---|---|---|---|---|"]
            for i, row in enumerate(users.itertuples(index=False), 1):
                out.append(
                    f"| {i} | {_md_escape(row.username)} | {row.attempts} | "
                    f"{'yes' if row.invalid else 'no'} | {row.source_ips} |"
                )
            out.append("")

        out += ["## 9. Detected alerts by severity", ""]
        if not r.alerts:
            out += ["No alerts were raised with the current configuration.", ""]
        for level, items in self._alerts_by_severity():
            if not items:
                continue
            out += [f"### {level.value} ({len(items)})", ""]
            for a in items:
                out += [
                    f"**{a.alert_id}** - {a.rule.label} - `{a.source_ip}`  ",
                    f"Events: {a.event_count} | First: {_fmt_dt(a.start_time)} | Last: {_fmt_dt(a.end_time)}  ",
                    f"{_md_escape(a.description)}  ",
                    f"*Recommended action:* {_md_escape(a.recommended_action)}",
                    "",
                ]
        if r.ml_alerts:
            out += [
                "### Machine-learning anomalies (unconfirmed)",
                "",
                "IsolationForest outliers - **not** confirmed attacks.",
                "",
            ]
            out += [f"- `{a.source_ip}` - {_md_escape(a.description)}" for a in r.ml_alerts]
            out.append("")

        out += ["## 10. Charts", ""]
        for key, path in self.charts.items():
            title = CHART_TITLES.get(key, key)
            out += [f"### {title}", "", f"![{title}]({self.chart_link_base}/{path.name})", ""]
        if not self.charts:
            out += ["Charts were not generated for this report.", ""]

        out += ["## 11. Security recommendations", ""]
        for i, (title, body, snippet) in enumerate(RECOMMENDATIONS, 1):
            out += [f"### 11.{i} {title}", "", body, "", "```", snippet, "```", ""]

        out += ["## 12. Detection configuration", ""]
        table(self._config_rows(), ("Parameter", "Value"))
        out += ["## 13. Limitations of the analysis", ""]
        out += [f"- {item}" for item in LIMITATIONS]
        out += [
            "",
            "---",
            "*SSH Sentinel is a defensive, offline analysis tool. It never blocks addresses "
            "automatically; all response actions require analyst validation.*",
            "",
        ]
        return "\n".join(out)

    # ---------------------------------------------------------------- html
    @staticmethod
    def _html_table(rows: Sequence[tuple[str, str]], mono_keys: frozenset[str] = frozenset()) -> str:
        mono = " class='mono'"
        body = "".join(
            f"<tr><th>{html.escape(k)}</th><td{mono if k in mono_keys else ''}>{html.escape(v)}</td></tr>"
            for k, v in rows
        )
        return f"<table class='kv'>{body}</table>"

    def _chart_html(self) -> str:
        blocks = []
        for key, path in self.charts.items():
            try:
                encoded = base64.b64encode(path.read_bytes()).decode("ascii")
            except OSError:
                logger.warning("Chart %s missing; skipped in HTML report", path.name)
                continue
            title = html.escape(CHART_TITLES.get(key, key))
            blocks.append(
                f"<figure><img alt='{title}' src='data:image/png;base64,{encoded}'>"
                f"<figcaption>{title}</figcaption></figure>"
            )
        return "".join(blocks) or "<p class='muted'>Charts were not generated for this report.</p>"

    def _alerts_html(self) -> str:
        r = self.result
        if not r.alerts:
            return "<p class='muted'>No alerts were raised with the current configuration.</p>"
        parts = []
        for level, items in self._alerts_by_severity():
            if not items:
                continue
            parts.append(
                f"<h3><span class='badge sev-{level.value.lower()}'>{level.value}</span> {len(items)} alert(s)</h3>"
            )
            for a in items:
                parts.append(
                    f"<div class='alert sev-border-{level.value.lower()}'>"
                    f"<div class='alert-head'><span class='mono'>{html.escape(a.alert_id)}</span>"
                    f"<span>{html.escape(a.rule.label)}</span><span class='mono'>{html.escape(a.source_ip)}</span>"
                    f"<span>{a.event_count} events</span>"
                    f"<span>{_fmt_dt(a.start_time)} &rarr; {_fmt_dt(a.end_time)}</span></div>"
                    f"<p>{html.escape(a.description)}</p>"
                    f"<p class='action'><strong>Recommended action:</strong> {html.escape(a.recommended_action)}</p>"
                    "</div>"
                )
        if r.ml_alerts:
            parts.append("<h3>Machine-learning anomalies (unconfirmed)</h3><ul>")
            parts += [
                f"<li><span class='mono'>{html.escape(a.source_ip)}</span> - {html.escape(a.description)}</li>"
                for a in r.ml_alerts
            ]
            parts.append("</ul>")
        return "".join(parts)

    def _top_ips_html(self) -> str:
        top = stats.top_failed_ips(self.result.dataframe, 10)
        if top.empty:
            return "<p class='muted'>No failed authentication attempts were observed.</p>"
        suspicious = set(self.result.detection.suspicious_ips)
        rows = "".join(
            f"<tr><td>{i}</td><td class='mono'>{html.escape(str(r.source_ip))}</td><td>{r.failed_attempts}</td>"
            f"<td>{r.distinct_users}</td><td>{'&#9888; yes' if r.source_ip in suspicious else 'no'}</td></tr>"
            for i, r in enumerate(top.itertuples(index=False), 1)
        )
        return (
            "<table class='grid'><tr><th>#</th><th>Source IP</th><th>Failed</th><th>Distinct users</th>"
            f"<th>Alerted</th></tr>{rows}</table>"
        )

    def _users_html(self) -> str:
        users = stats.top_usernames(self.result.dataframe, 10)
        if users.empty:
            return "<p class='muted'>No targeted usernames recorded.</p>"
        rows = "".join(
            f"<tr><td>{i}</td><td class='mono'>{html.escape(str(r.username))}</td><td>{r.attempts}</td>"
            f"<td>{'yes' if r.invalid else 'no'}</td><td>{r.source_ips}</td></tr>"
            for i, r in enumerate(users.itertuples(index=False), 1)
        )
        return (
            "<table class='grid'><tr><th>#</th><th>Username</th><th>Attempts</th><th>Non-existent</th>"
            f"<th>Source IPs</th></tr>{rows}</table>"
        )

    def generate_html(self) -> str:
        """Render the self-contained HTML report."""
        s = self.result.summary
        status_class = s.security_status.lower().replace(" ", "-")
        recs = "".join(
            f"<div class='rec'><h3>{i}. {html.escape(t)}</h3><p>{html.escape(b)}</p><pre>{html.escape(c)}</pre></div>"
            for i, (t, b, c) in enumerate(RECOMMENDATIONS, 1)
        )
        kpis = "".join(
            f"<div class='kpi'><div class='kpi-label'>{html.escape(label)}</div>"
            f"<div class='kpi-value {cls}'>{value}</div></div>"
            for label, value, cls in [
                ("Auth attempts", f"{s.auth_attempts:,}", ""),
                ("Failed", f"{s.failed_attempts:,}", "red"),
                ("Successful", f"{s.successful_logins:,}", "green"),
                ("Unique IPs", f"{s.unique_source_ips:,}", ""),
                ("Alerts", f"{s.total_alerts:,}", "orange"),
                ("Critical", f"{s.critical_alerts:,}", "red"),
            ]
        )
        template = Template(HTML_TEMPLATE.read_text(encoding="utf-8"))
        return template.safe_substitute(
            title="SSH Sentinel - Security Analysis Report",
            generated=_fmt_dt(self.generated_at),
            status=html.escape(s.security_status),
            status_class=status_class,
            file_name=html.escape(self.result.evidence.file_name),
            sha256=html.escape(self.result.evidence.sha256),
            kpis=kpis,
            executive_summary="".join(f"<p>{html.escape(p).replace('**', '')}</p>" for p in self.executive_summary()),
            metadata=self._html_table(self._metadata_rows()),
            file_info=self._html_table(self._file_rows(), frozenset({"SHA-256"})),
            parsing=self._html_table(self._parsing_rows()),
            auth=self._html_table(self._auth_rows()),
            top_ips=self._top_ips_html(),
            top_users=self._users_html(),
            alerts=self._alerts_html(),
            charts=self._chart_html(),
            recommendations=recs,
            configuration=self._html_table(self._config_rows()),
            limitations="".join(f"<li>{html.escape(item)}</li>" for item in LIMITATIONS),
        )


def save_report(
    result: AnalysisResult,
    out_dir: Path = GENERATED_DIR,
    formats: Sequence[str] = ("md", "html"),
    charts_dir: Path = CHARTS_DIR,
    with_charts: bool = True,
) -> ReportArtifacts:
    """Render charts and write the requested report formats into ``out_dir``."""
    unknown = set(formats) - {"md", "html"}
    if unknown:
        raise ValueError(f"Unsupported report format(s): {', '.join(sorted(unknown))}")
    charts = generate_report_charts(result.dataframe, result.alerts, charts_dir) if with_charts else {}
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        link_base = Path(os.path.relpath(charts_dir, out_dir)).as_posix()
    except ValueError:  # different drives on Windows
        link_base = charts_dir.resolve().as_uri()
    generator = ReportGenerator(result, charts, chart_link_base=link_base)
    stamp = generator.generated_at.strftime("%Y%m%d_%H%M%S")
    md_path = html_path = None
    if "md" in formats:
        md_path = out_dir / f"ssh_sentinel_report_{stamp}.md"
        md_path.write_text(generator.generate_markdown(), encoding="utf-8")
    if "html" in formats:
        html_path = out_dir / f"ssh_sentinel_report_{stamp}.html"
        html_path.write_text(generator.generate_html(), encoding="utf-8")
    logger.info("Report written to %s", out_dir.name)
    return ReportArtifacts(markdown=md_path, html=html_path, charts=charts)
