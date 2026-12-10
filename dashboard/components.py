"""Reusable, HTML-escaped UI building blocks for the Streamlit dashboard.

All dynamic values are passed through :func:`html.escape` before being
rendered with ``unsafe_allow_html`` so log content can never inject markup.
"""

from __future__ import annotations

import html
from collections.abc import Sequence
from datetime import datetime

import pandas as pd
import streamlit as st

from config import STYLES_FILE
from core.models import Alert

LOGO_SVG = (
    "<svg width='22' height='22' viewBox='0 0 24 24' fill='none' stroke='#22d3ee' stroke-width='2' "
    "stroke-linecap='round' stroke-linejoin='round'><path d='M12 2l8 4v6c0 5-3.5 8.5-8 10-4.5-1.5-8-5-8-10V6z'/>"
    "<path d='M9 12l2 2 4-4'/></svg>"
)
INDICATOR_ICONS = {"critical": "!!", "high": "!", "medium": "~", "low": "i", "ok": "✓"}


def esc(value: object) -> str:
    """Escape any value for safe HTML rendering."""
    return html.escape("" if value is None else str(value))


def fmt_dt(value: datetime | pd.Timestamp | None, with_date: bool = True) -> str:
    """Format a timestamp for display."""
    if value is None or pd.isna(value):
        return "n/a"
    return value.strftime("%Y-%m-%d %H:%M:%S" if with_date else "%H:%M:%S")


def load_css() -> None:
    """Inject the dashboard stylesheet."""
    try:
        css = STYLES_FILE.read_text(encoding="utf-8")
    except OSError:
        return
    st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)


def brand() -> None:
    """Sidebar brand block."""
    st.markdown(
        f"<div class='ss-brand'><div class='ss-logo'>{LOGO_SVG}</div><div>"
        "<div class='ss-brand-name'>SSH SENTINEL</div>"
        "<div class='ss-brand-sub'>Intrusion Detection &amp; Monitoring</div></div></div>",
        unsafe_allow_html=True,
    )


def page_header(eyebrow: str, title: str, subtitle: str = "", status: str | None = None) -> None:
    """Page title with optional overall-status pill."""
    pill = ""
    if status:
        cls = status.lower().replace(" ", "-")
        pill = f"<div class='ss-status {cls}'><span class='dot'></span>{esc(status)}</div>"
    st.markdown(
        f"<div class='ss-header'><div><div class='ss-eyebrow'>{esc(eyebrow)}</div>"
        f"<div class='ss-title'>{esc(title)}</div><div class='ss-subtitle'>{esc(subtitle)}</div></div>{pill}</div>",
        unsafe_allow_html=True,
    )


def metric_card(label: str, value: object, sub: str = "", accent: str = "blue") -> None:
    """KPI card with a coloured accent bar."""
    st.markdown(
        f"<div class='ss-card {esc(accent)}'><div class='ss-card-label'>{esc(label)}</div>"
        f"<div class='ss-card-value'>{esc(value)}</div><div class='ss-card-sub'>{esc(sub)}</div></div>",
        unsafe_allow_html=True,
    )


def metric_row(cards: Sequence[tuple[str, object, str, str]]) -> None:
    """Render a row of metric cards: (label, value, sub, accent)."""
    for column, (label, value, sub, accent) in zip(st.columns(len(cards)), cards, strict=True):
        with column:
            metric_card(label, value, sub, accent)


def section(title: str) -> None:
    """Section heading with a hairline rule."""
    st.markdown(f"<div class='ss-section'>{esc(title)}</div>", unsafe_allow_html=True)


def badge(severity: str) -> str:
    """Severity badge HTML."""
    return f"<span class='ss-badge {esc(severity.lower())}'>{esc(severity)}</span>"


def alert_card(alert: Alert, show_action: bool = True) -> None:
    """Full alert card with all required fields."""
    sev = alert.severity.value
    action = (
        f"<div class='ss-alert-action'><b>Recommended investigation:</b> {esc(alert.recommended_action)}</div>"
        if show_action
        else ""
    )
    st.markdown(
        f"<div class='ss-alert {esc(sev.lower())}'><div class='ss-alert-top'>{badge(sev)}"
        f"<span class='rule'>{esc(alert.rule.label)}</span>"
        f"<span class='ss-mono'>{esc(alert.alert_id)}</span>"
        f"<span>Source <span class='ss-mono'>{esc(alert.source_ip)}</span></span>"
        f"<span>{alert.event_count} events</span>"
        f"<span>{fmt_dt(alert.start_time)} &rarr; {fmt_dt(alert.end_time)}</span></div>"
        f"<div class='ss-alert-desc'>{esc(alert.description)}</div>{action}</div>",
        unsafe_allow_html=True,
    )


def alert_feed(alerts: Sequence[Alert]) -> None:
    """Compact list of recent alerts."""
    if not alerts:
        st.markdown("<div class='ss-empty'>No alerts raised with the current thresholds.</div>", unsafe_allow_html=True)
        return
    rows = "".join(
        f"<div class='ss-feed-row'><div>{badge(a.severity.value)}</div>"
        f"<div><span class='rule'>{esc(a.rule.label)}</span> &middot; {esc(a.event_count)} events</div>"
        f"<div class='ss-mono'>{esc(a.source_ip)}</div><div>{fmt_dt(a.start_time)}</div></div>"
        for a in alerts
    )
    st.markdown(f"<div>{rows}</div>", unsafe_allow_html=True)


def indicator(level: str, text: str) -> None:
    """Behaviour indicator row."""
    icon = INDICATOR_ICONS.get(level, "i")
    st.markdown(
        f"<div class='ss-ind {esc(level)}'><span class='icon'>{esc(icon)}</span><span>{esc(text)}</span></div>",
        unsafe_allow_html=True,
    )


def note(text: str, warn: bool = False) -> None:
    """Informational callout."""
    st.markdown(f"<div class='ss-note{' warn' if warn else ''}'>{esc(text)}</div>", unsafe_allow_html=True)


def empty_state(title: str, body: str) -> None:
    """Placeholder shown when there is nothing to display."""
    st.markdown(f"<div class='ss-empty'><h3>{esc(title)}</h3><div>{esc(body)}</div></div>", unsafe_allow_html=True)
