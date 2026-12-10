"""Overview dashboard page."""

from __future__ import annotations

import streamlit as st

from core.pipeline import AnalysisResult
from dashboard import charts
from dashboard import components as ui


def render(result: AnalysisResult) -> None:
    """Render the SOC overview."""
    s, p = result.summary, result.parse_stats
    period = f"{ui.fmt_dt(s.first_event)}  →  {ui.fmt_dt(s.last_event)}"
    ui.page_header(
        "Security Operations Overview",
        "Overview Dashboard",
        f"{result.evidence.file_name} · {period}",
        s.security_status,
    )

    ui.metric_row(
        [
            ("Log lines processed", f"{p.total_lines:,}", f"{p.recognition_rate:.1f}% recognised", "cyan"),
            ("Auth attempts", f"{s.auth_attempts:,}", f"{s.total_events:,} SSH events", "blue"),
            (
                "Successful logins",
                f"{s.successful_logins:,}",
                f"ratio {s.success_failure_ratio:.3f} vs failed",
                "green",
            ),
            ("Failed attempts", f"{s.failed_attempts:,}", f"{s.failure_rate_pct:.1f}% failure rate", "red"),
            (
                "Invalid-user attempts",
                f"{s.invalid_user_attempts:,}",
                f"{s.invalid_user_failure_pct:.1f}% of failures",
                "orange",
            ),
        ]
    )
    st.write("")
    sev = s.alerts_by_severity
    ui.metric_row(
        [
            (
                "Detected alerts",
                f"{s.total_alerts:,}",
                f"H {sev.get('HIGH', 0)} · M {sev.get('MEDIUM', 0)} · L {sev.get('LOW', 0)}",
                "yellow",
            ),
            (
                "Critical alerts",
                f"{s.critical_alerts:,}",
                "possible compromise" if s.critical_alerts else "none",
                "red" if s.critical_alerts else "green",
            ),
            ("Unique source IPs", f"{s.unique_source_ips:,}", "distinct addresses", "blue"),
            ("Suspicious IPs", f"{s.suspicious_ips:,}", "with ≥ 1 alert", "orange"),
            (
                "Security status",
                s.security_status,
                "highest alert severity",
                {"CRITICAL": "red", "HIGH RISK": "orange", "ELEVATED": "yellow"}.get(s.security_status, "green"),
            ),
        ]
    )

    ui.section("Authentication activity over time")
    with st.container(border=True):
        st.plotly_chart(charts.activity_over_time(result.dataframe), width="stretch", config={"displaylogo": False})

    left, right = st.columns(2)
    with left:
        ui.section("Successful vs failed logins")
        with st.container(border=True):
            st.plotly_chart(charts.outcome_donut(result.dataframe), width="stretch", config={"displaylogo": False})
    with right:
        ui.section("Attack severity distribution")
        with st.container(border=True):
            st.plotly_chart(charts.severity_distribution(result.alerts), width="stretch", config={"displaylogo": False})

    left, right = st.columns(2)
    with left:
        ui.section("Top 10 attacking IP addresses")
        with st.container(border=True):
            st.plotly_chart(charts.top_ips(result.dataframe), width="stretch", config={"displaylogo": False})
    with right:
        ui.section("Most targeted usernames")
        with st.container(border=True):
            st.plotly_chart(charts.top_usernames(result.dataframe), width="stretch", config={"displaylogo": False})

    ui.section("Recent security alerts")
    recent = sorted(result.alerts, key=lambda a: a.end_time, reverse=True)[:8]
    with st.container(border=True):
        ui.alert_feed(recent)
