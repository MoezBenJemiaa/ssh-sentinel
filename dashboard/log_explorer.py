"""Log Explorer page: load data, filter parsed events, view raw lines, export."""

from __future__ import annotations

from datetime import timedelta

import pandas as pd
import streamlit as st

from config import DEFAULT_DATASET, SYNTHETIC_DATASET
from core.enums import EventType
from core.pipeline import AnalysisResult
from core.validation import InputValidationError
from dashboard import components as ui
from dashboard import state
from reports.exporters import dataframe_to_csv, dataframe_to_json

PAGE_SIZES = [25, 50, 100, 250, 500]


def render_source_picker() -> None:
    """Data-source controls (upload / bundled datasets)."""
    with st.container(border=True):
        col_upload, col_buttons = st.columns([3, 2])
        with col_upload:
            uploaded = st.file_uploader(
                "Upload an SSH log (.log or .txt)",
                type=["log", "txt"],
                help="Files are stored locally in data/uploads and never leave this machine.",
            )
            if uploaded is not None and st.session_state.get("ss_last_upload") != uploaded.file_id:
                try:
                    source = state.save_upload(uploaded.name, uploaded.getvalue())
                except InputValidationError as exc:
                    st.error(str(exc))
                else:
                    st.session_state["ss_last_upload"] = uploaded.file_id
                    state.set_source(source)
                    st.success(f"Loaded {source.path.name}")
                    st.rerun()
        with col_buttons:
            st.markdown("<div style='height:28px'></div>", unsafe_allow_html=True)
            has_dataset = DEFAULT_DATASET.is_file()
            if st.button(
                "Load SSH_2k.log dataset",
                width="stretch",
                disabled=not has_dataset,
                help=None if has_dataset else "Place SSH_2k.log in the data/ folder first.",
            ):
                state.set_source(state.DataSource(DEFAULT_DATASET, "SSH_2k.log (Loghub)", "dataset"))
                st.rerun()
            if st.button("Load synthetic sample", width="stretch", disabled=not SYNTHETIC_DATASET.is_file()):
                state.set_source(state.DataSource(SYNTHETIC_DATASET, "Synthetic sample (not Loghub)", "synthetic"))
                st.rerun()
            if not has_dataset:
                st.caption("SSH_2k.log not found in data/. See README → Dataset.")


def _filter(df: pd.DataFrame) -> pd.DataFrame:
    with st.container(border=True):
        c1, c2, c3, c4 = st.columns([1.2, 1.2, 2.2, 1.2])
        ip_query = c1.text_input("Source IP contains", placeholder="e.g. 203.0.113")
        user_query = c2.text_input("Username contains", placeholder="e.g. root")
        present = sorted(df["event_type"].dropna().unique().tolist())
        labels = {e.value: e.label for e in EventType}
        event_filter = c3.multiselect(
            "Event types", present, format_func=lambda v: labels.get(v, v), placeholder="All event types"
        )
        outcome = c4.selectbox("Outcome", ["All events", "Failed attempts", "Successful logins", "All auth attempts"])
        start, end = df["timestamp"].min().to_pydatetime(), df["timestamp"].max().to_pydatetime()
        if end > start:
            window = st.slider(
                "Time range",
                min_value=start,
                max_value=end + timedelta(seconds=1),
                value=(start, end + timedelta(seconds=1)),
                step=timedelta(minutes=1),
                format="YYYY-MM-DD HH:mm",
            )
        else:
            window = (start, end + timedelta(seconds=1))

    mask = (df["timestamp"] >= window[0]) & (df["timestamp"] <= window[1])
    if ip_query.strip():
        mask &= df["source_ip"].fillna("").str.contains(ip_query.strip(), regex=False)
    if user_query.strip():
        mask &= df["username"].fillna("").str.contains(user_query.strip(), case=False, regex=False)
    if event_filter:
        mask &= df["event_type"].isin(event_filter)
    if outcome == "Failed attempts":
        mask &= df["is_failure"]
    elif outcome == "Successful logins":
        mask &= df["is_success"]
    elif outcome == "All auth attempts":
        mask &= df["is_failure"] | df["is_success"]
    return df[mask]


def render(result: AnalysisResult | None) -> None:
    """Render the Log Explorer."""
    ui.page_header("Investigation", "Log Explorer", "Load a log, filter parsed SSH events and export the results.")
    render_source_picker()
    if result is None:
        ui.empty_state("No log loaded", "Upload a file or load a bundled dataset to begin.")
        return
    df = result.dataframe
    p = result.parse_stats
    ui.metric_row(
        [
            ("Lines read", f"{p.total_lines:,}", result.evidence.file_name, "cyan"),
            ("Recognised", f"{p.recognized_lines:,}", f"{p.recognition_rate:.1f}%", "green"),
            ("Ignored", f"{p.ignored_lines:,}", "non-SSH or irrelevant", "blue"),
            ("Parse errors", f"{p.parse_errors:,}", "malformed lines", "red" if p.parse_errors else "green"),
        ]
    )
    if df.empty:
        ui.empty_state("No SSH events", "The file contains no recognised sshd authentication events.")
        return

    ui.section("Filters")
    filtered = _filter(df).sort_values(["timestamp", "line_number"])

    ui.section(f"Parsed events · {len(filtered):,} of {len(df):,}")
    c1, c2, c3, c4 = st.columns([1, 1, 1.4, 2.6])
    page_size = c1.selectbox("Rows per page", PAGE_SIZES, index=1)
    pages = max(1, -(-len(filtered) // page_size))
    page = c2.number_input("Page", min_value=1, max_value=pages, value=1, step=1)
    show_raw = c3.toggle("Show original log line", value=False)
    c4.markdown(
        f"<div style='padding-top:34px;color:#94a3b8;font-size:13px'>Page {page} of {pages}</div>",
        unsafe_allow_html=True,
    )

    columns = ["timestamp", "event_label", "source_ip", "username", "port", "pid", "auth_method", "line_number"]
    if show_raw:
        columns.append("raw_line")
    view = filtered.iloc[(page - 1) * page_size : page * page_size][columns]
    st.dataframe(
        view,
        hide_index=True,
        width="stretch",
        height=min(38 + 35 * len(view), 640),
        column_config={
            "timestamp": st.column_config.DatetimeColumn("Timestamp", format="YYYY-MM-DD HH:mm:ss"),
            "event_label": "Event",
            "source_ip": "Source IP",
            "username": "Username",
            "port": "Port",
            "pid": "PID",
            "auth_method": "Method",
            "line_number": st.column_config.NumberColumn("Line", format="%d"),
            "raw_line": st.column_config.TextColumn("Original log line", width="large"),
        },
    )

    ui.section("Export filtered results")
    export = filtered.drop(columns=["event_type"]).copy()
    e1, e2, _ = st.columns([1, 1, 3])
    e1.download_button("Download CSV", dataframe_to_csv(export), "ssh_events_filtered.csv", "text/csv", width="stretch")
    e2.download_button(
        "Download JSON", dataframe_to_json(export), "ssh_events_filtered.json", "application/json", width="stretch"
    )

    if p.error_samples:
        with st.expander(f"Parsing errors ({p.parse_errors}) - first {len(p.error_samples)} shown"):
            st.dataframe(pd.DataFrame(p.error_samples, columns=["Line", "Reason"]), hide_index=True, width="stretch")
