"""IP Investigation page (fully offline; optional local GeoLite2 enrichment)."""

from __future__ import annotations

import streamlit as st

from analysis.statistics import ip_overview, ip_profile
from config import AppSettings
from core.pipeline import AnalysisResult
from dashboard import charts
from dashboard import components as ui
from enrichment.geoip import GeoLocator
from reports.exporters import investigation_to_json


@st.cache_resource(show_spinner=False)
def _geolocator(path: str) -> GeoLocator:
    return GeoLocator(path or None)


def render(result: AnalysisResult, settings: AppSettings) -> None:
    """Render the investigation view for one selected IP."""
    ui.page_header("Investigation", "IP Investigation", "Behavioural profile of a single source address.")
    overview = ip_overview(result.dataframe, result.alerts)
    if overview.empty:
        ui.empty_state("No source IPs", "The loaded log contains no events with a source address.")
        return

    labels = {
        row.source_ip: f"{row.source_ip}  ·  {row.events} events"
        + (f"  ·  {row.max_severity}" if row.max_severity else "")
        for row in overview.itertuples(index=False)
    }
    options = list(labels)
    preset = st.session_state.pop("ss_investigate_ip", None)
    index = options.index(preset) if preset in options else 0
    ip = st.selectbox("Select a source IP (suspicious first)", options, index=index, format_func=labels.get)

    profile = ip_profile(result.dataframe, ip, result.alerts)
    geo = _geolocator(str(settings.geoip_path or ""))
    profile.country = geo.country(ip)

    first, last = ui.fmt_dt(profile.first_seen), ui.fmt_dt(profile.last_seen)
    ui.metric_row(
        [
            ("Total attempts", f"{profile.auth_attempts:,}", f"{profile.total_events:,} events overall", "blue"),
            ("Failed", f"{profile.failed:,}", f"{profile.invalid_user_attempts} invalid-user notices", "red"),
            (
                "Successful",
                f"{profile.successful:,}",
                ", ".join(profile.successful_usernames) or "none",
                "red" if profile.successful and profile.failed else "green",
            ),
            ("Distinct usernames", f"{len(profile.usernames):,}", f"peak {profile.peak_per_minute}/min", "orange"),
            (
                "Associated alerts",
                f"{len(profile.alerts):,}",
                max((a.severity.value for a in profile.alerts), key=["LOW", "MEDIUM", "HIGH", "CRITICAL"].index)
                if profile.alerts
                else "none",
                "yellow",
            ),
        ]
    )
    st.write("")
    geo_text = profile.country or ("Unknown (not in database)" if geo.available else "Geolocation not configured")
    c1, c2, c3 = st.columns(3)
    c1.markdown(f"**First activity**  \n<span class='ss-mono'>{ui.esc(first)}</span>", unsafe_allow_html=True)
    c2.markdown(f"**Last activity**  \n<span class='ss-mono'>{ui.esc(last)}</span>", unsafe_allow_html=True)
    c3.markdown(f"**Location (offline GeoLite2)**  \n{ui.esc(geo_text)}", unsafe_allow_html=True)

    left, right = st.columns([1, 1.6])
    with left:
        ui.section("Suspicious behaviour indicators")
        for level, text in profile.indicators:
            ui.indicator(level, text)
        ui.section("Usernames targeted")
        st.markdown(
            " ".join(
                f"<span class='ss-badge low' style='margin:2px'>{ui.esc(u)}</span>" for u in profile.usernames[:60]
            )
            or "None",
            unsafe_allow_html=True,
        )
    with right:
        events = result.dataframe[result.dataframe["source_ip"] == ip]
        ui.section("Authentication timeline")
        with st.container(border=True):
            st.plotly_chart(charts.ip_timeline(events), width="stretch", config={"displaylogo": False})
        with st.container(border=True):
            st.plotly_chart(charts.ip_activity_bars(events), width="stretch", config={"displaylogo": False})

    ui.section(f"Associated alerts ({len(profile.alerts)})")
    if profile.alerts:
        for alert in profile.alerts:
            ui.alert_card(alert)
    else:
        ui.note("No rule-based alert involves this address.")

    ui.section("Events from this IP")
    st.dataframe(
        events[["timestamp", "event_label", "username", "port", "auth_method", "raw_line"]],
        hide_index=True,
        width="stretch",
        height=320,
        column_config={
            "timestamp": st.column_config.DatetimeColumn("Timestamp", format="YYYY-MM-DD HH:mm:ss"),
            "event_label": "Event",
            "username": "Username",
            "port": "Port",
            "auth_method": "Method",
            "raw_line": st.column_config.TextColumn("Original log line", width="large"),
        },
    )
    st.download_button(
        "Export investigation (JSON)",
        investigation_to_json(profile.to_dict()),
        f"investigation_{ip.replace(':', '_')}.json",
        "application/json",
    )
    if not geo.available and geo.error and settings.geoip_db_path:
        st.caption(f"GeoIP: {geo.error}")
