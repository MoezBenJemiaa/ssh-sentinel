"""Live Monitor page: follow a growing local log file (optional bonus feature)."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import streamlit as st

from config import PROJECT_ROOT, AppSettings
from core.validation import InputValidationError, validate_log_path
from dashboard import components as ui
from dashboard import state
from monitoring.file_monitor import MonitorSession

SESSION_KEY = "ss_monitor"
FEED_KEY = "ss_monitor_feed"


def render(settings: AppSettings) -> None:
    """Render monitoring controls and the live feed."""
    ui.page_header(
        "Continuous Monitoring",
        "Live Monitor",
        "Follow a local log file like tail -f. Only appended lines are read; rotation and "
        "truncation are handled. No network access, no automatic blocking.",
    )
    session: MonitorSession | None = st.session_state.get(SESSION_KEY)
    source = state.get_source()

    with st.container(border=True):
        c1, c2, c3 = st.columns([3, 1, 1])
        default = (
            str(source.path.relative_to(PROJECT_ROOT))
            if source and source.path.is_relative_to(PROJECT_ROOT)
            else (str(source.path) if source else "")
        )
        path_text = c1.text_input(
            "Log file to follow", value=str(session.path) if session else default, disabled=session is not None
        )
        interval = c2.number_input("Poll every (s)", 1, 60, 2, disabled=session is not None)
        from_start = c3.toggle("Read existing content", value=False, disabled=session is not None)
        b1, b2, _ = st.columns([1, 1, 4])
        if session is None and b1.button("Start monitoring", type="primary", width="stretch"):
            try:
                candidate = Path(path_text)
                path = validate_log_path(candidate if candidate.is_absolute() else PROJECT_ROOT / candidate)
            except InputValidationError as exc:
                st.error(str(exc))
            else:
                st.session_state[SESSION_KEY] = MonitorSession(path, settings.detection, from_start=from_start)
                st.session_state[FEED_KEY] = []
                st.session_state["ss_monitor_interval"] = int(interval)
                st.rerun()
        if session is not None and b2.button("Stop", width="stretch"):
            st.session_state.pop(SESSION_KEY, None)
            st.rerun()
        st.caption(
            "Tip: `python scripts/simulate_log_growth.py --target data/live_demo.log` appends synthetic "
            "lines to a local file for demonstrations."
        )

    if session is None:
        ui.empty_state("Monitoring is stopped", "Choose a local log file and press Start monitoring.")
        return

    every = timedelta(seconds=st.session_state.get("ss_monitor_interval", 2))

    @st.fragment(run_every=every)
    def live_panel() -> None:
        update = session.update()
        feed: list = st.session_state.setdefault(FEED_KEY, [])
        feed[:0] = sorted(update.new_alerts, key=lambda a: a.sort_key)
        del feed[200:]
        det = update.detection
        ui.metric_row(
            [
                ("Polls", f"{session.updates:,}", f"every {every.seconds}s", "cyan"),
                ("Events tracked", f"{update.total_entries:,}", f"+{len(update.new_entries)} this poll", "blue"),
                (
                    "Active alerts",
                    f"{len(det.alerts):,}",
                    f"{det.critical_count} critical",
                    "red" if det.critical_count else "yellow",
                ),
                (
                    "File offset",
                    f"{session.monitor.offset:,} B",
                    f"rotations {session.monitor.rotations} · truncations {session.monitor.truncations}",
                    "green",
                ),
            ]
        )
        ui.section("New alerts feed (most recent first)")
        with st.container(border=True):
            ui.alert_feed(feed[:25])
        ui.section("Latest parsed events")
        recent = session.entries[-15:][::-1]
        if recent:
            st.dataframe(
                [
                    {"time": e.timestamp, "event": e.event_type.label, "ip": e.source_ip, "user": e.username}
                    for e in recent
                ],
                hide_index=True,
                width="stretch",
            )
        else:
            st.caption("Waiting for new lines...")

    live_panel()
