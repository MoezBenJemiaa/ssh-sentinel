"""Analytics page: interactive visualisations."""

from __future__ import annotations

import streamlit as st

from analysis.statistics import suspicious_ip_activity
from core.pipeline import AnalysisResult
from dashboard import charts
from dashboard import components as ui

CFG = {"displaylogo": False}


def _panel(title: str, figure) -> None:
    ui.section(title)
    with st.container(border=True):
        st.plotly_chart(figure, width="stretch", config=CFG)


def render(result: AnalysisResult) -> None:
    """Render analytics charts."""
    df = result.dataframe
    s = result.summary
    ui.page_header(
        "Analytics", "Security Analytics", "Interactive views of authentication behaviour. Hover any mark for details."
    )
    ui.metric_row(
        [
            ("Failure rate", f"{s.failure_rate_pct:.1f}%", f"{s.failed_attempts:,} failed", "red"),
            ("Invalid-user share", f"{s.invalid_user_failure_pct:.1f}%", "of failed attempts", "orange"),
            ("Success / failure", f"{s.success_failure_ratio:.3f}", f"{s.successful_logins:,} successful", "green"),
            ("Unique source IPs", f"{s.unique_source_ips:,}", f"{s.suspicious_ips} suspicious", "blue"),
        ]
    )
    if df.empty:
        ui.empty_state("No events", "Nothing to chart for this log.")
        return

    _panel("Authentication attempts over time", charts.activity_over_time(df, 340))
    left, right = st.columns(2)
    with left:
        _panel("Hourly attack distribution", charts.hourly(df))
        _panel("Top 10 source IP addresses", charts.top_ips(df))
        _panel("Failed vs successful authentication", charts.outcome_donut(df))
        _panel("Alert severity distribution", charts.severity_distribution(result.alerts))
    with right:
        _panel("Activity heatmap (day x hour)", charts.heatmap(df))
        _panel("Top targeted usernames", charts.top_usernames(df))
        _panel("Invalid vs valid usernames (failed attempts)", charts.invalid_vs_valid(df))
        _panel("Events by type", charts.event_types(df, 300))

    ui.section("Suspicious IP activity")
    table = suspicious_ip_activity(df, result.alerts)
    if table.empty:
        ui.note("No suspicious IPs with the current thresholds.")
    else:
        st.dataframe(
            table,
            hide_index=True,
            width="stretch",
            column_config={
                "first_seen": st.column_config.DatetimeColumn("First seen", format="YYYY-MM-DD HH:mm:ss"),
                "last_seen": st.column_config.DatetimeColumn("Last seen", format="YYYY-MM-DD HH:mm:ss"),
            },
        )
