"""SSH Sentinel - Streamlit SOC dashboard entry point.

Run with:  streamlit run app.py
This module only wires navigation, data-source state and page rendering;
all business logic lives in core/, detectors/, analysis/ and reports/.
"""

from __future__ import annotations

import logging
from datetime import timedelta

import streamlit as st

from config import configure_logging
from core.validation import InputValidationError
from dashboard import (
    analytics,
    ip_investigation,
    live_monitor,
    log_explorer,
    overview,
    reports,
    settings,
    state,
    threats,
)
from dashboard import components as ui

st.set_page_config(
    page_title="SSH Sentinel - SOC Dashboard", page_icon="\U0001f6e1️", layout="wide", initial_sidebar_state="expanded"
)
configure_logging("WARNING")
logger = logging.getLogger("ssh_sentinel.app")

PAGES = {
    "Overview": ":material/dashboard:",
    "Log Explorer": ":material/manage_search:",
    "Threat Detection": ":material/gpp_maybe:",
    "IP Investigation": ":material/travel_explore:",
    "Analytics": ":material/monitoring:",
    "Reports": ":material/description:",
    "Live Monitor": ":material/sensors:",
    "Settings": ":material/tune:",
}
NEEDS_RESULT = {"Overview", "Threat Detection", "IP Investigation", "Analytics", "Reports"}


def sidebar(result_holder: dict) -> str:
    """Render the sidebar and return the selected page."""
    with st.sidebar:
        ui.brand()
        st.markdown("<div class='ss-nav-label'>Navigation</div>", unsafe_allow_html=True)
        page = st.radio(
            "Navigation",
            list(PAGES),
            format_func=lambda p: f"{PAGES[p]} {p}",
            label_visibility="collapsed",
            key="ss_page",
        )
        st.markdown("<div class='ss-nav-label' style='margin-top:18px'>Data source</div>", unsafe_allow_html=True)
        source = state.get_source()
        result = result_holder.get("result")
        if source is None:
            st.markdown("<div class='ss-source'>No log loaded</div>", unsafe_allow_html=True)
        else:
            sha = result.evidence.sha256[:16] + "…" if result else "-"
            events = f"{len(result.entries):,} events · {len(result.alerts)} alerts" if result else "-"
            st.markdown(
                f"<div class='ss-source'><div class='k'>Source</div><div class='v'>{ui.esc(source.label)}</div>"
                f"<div class='k'>Parsed</div><div class='v'>{ui.esc(events)}</div>"
                f"<div class='k'>SHA-256</div><div class='v ss-mono'>{ui.esc(sha)}</div></div>",
                unsafe_allow_html=True,
            )
            if source.kind == "synthetic":
                st.caption("Synthetic fixture - not the Loghub SSH_2k dataset.")
        if st.button("Re-run analysis", width="stretch", icon=":material/refresh:"):
            state.clear_cache()
            st.rerun()
        st.markdown(
            "<div class='ss-foot'>Offline &middot; read-only &middot; defensive use only.<br>"
            "No IP is ever blocked automatically.</div>",
            unsafe_allow_html=True,
        )
    return page


def load_result(holder: dict) -> None:
    """Analyse the active source (memoised), storing result or error in ``holder``."""
    source = state.get_source()
    if source is None:
        return
    try:
        with st.spinner(f"Analysing {source.path.name}..."):
            holder["result"] = state.run_analysis(source, state.get_settings().detection)
    except (InputValidationError, OSError, ValueError) as exc:
        logger.warning("Analysis failed: %s", exc)
        holder["error"] = str(exc)


def render_page(page: str, holder: dict) -> None:
    """Dispatch to the selected page."""
    result = holder.get("result")
    app_settings = state.get_settings()
    if "error" in holder:
        st.error(f"Could not analyse the selected log: {holder['error']}")
    if page == "Log Explorer":
        log_explorer.render(result)
    elif page == "Settings":
        settings.render()
    elif page == "Live Monitor":
        live_monitor.render(app_settings)
    elif result is None:
        ui.page_header("SSH Sentinel", page)
        ui.empty_state("No log loaded", "Open the Log Explorer to upload a file or load a bundled dataset.")
    elif page == "Overview":
        overview.render(result)
    elif page == "Threat Detection":
        threats.render(result)
    elif page == "IP Investigation":
        ip_investigation.render(result, app_settings)
    elif page == "Analytics":
        analytics.render(result)
    elif page == "Reports":
        reports.render(result, app_settings)


def main() -> None:
    """Application entry point."""
    ui.load_css()
    holder: dict = {}
    load_result(holder)
    page = sidebar(holder)
    app_settings = state.get_settings()
    if app_settings.auto_refresh and page in NEEDS_RESULT:

        @st.fragment(run_every=timedelta(seconds=app_settings.refresh_seconds))
        def refreshing() -> None:
            fresh: dict = {}
            load_result(fresh)  # cache key includes file size/mtime: re-analyses only on change
            render_page(page, fresh)

        refreshing()
    else:
        render_page(page, holder)


main()
