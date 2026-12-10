"""Settings page: validated detection and dashboard configuration."""

from __future__ import annotations

import streamlit as st

from config import AppSettings, DetectionConfig, save_settings
from core.parser import DEFAULT_LOG_YEAR
from core.validation import InputValidationError
from dashboard import components as ui
from dashboard import state
from detectors.anomaly_detector import sklearn_available


def render() -> None:
    """Render the settings form."""
    current = state.get_settings()
    det = current.detection
    ui.page_header(
        "Configuration",
        "Settings",
        "Detection thresholds and dashboard behaviour. Changes re-run the analysis automatically.",
    )

    with st.form("settings"):
        ui.section("Detection thresholds")
        c1, c2 = st.columns(2)
        threshold = c1.number_input(
            "Brute-force threshold (failed attempts)",
            2,
            10_000,
            det.brute_force_threshold,
            help="N failures from one IP inside the window raise a brute-force alert.",
        )
        window = c2.number_input(
            "Detection time window (minutes)",
            1,
            10_080,
            det.window_minutes,
            help="Sliding window used by the brute-force and compromise rules.",
        )
        users = c1.number_input(
            "Username enumeration threshold (distinct usernames)", 2, 10_000, det.enumeration_threshold
        )
        compromise = c2.number_input(
            "Compromise rule: failures before a success", 1, 10_000, det.compromise_min_failures
        )

        ui.section("Log interpretation")
        year = st.number_input(
            f"Log file year (syslog has no year; default {DEFAULT_LOG_YEAR})", 1970, 2100, det.log_year
        )

        ui.section("Optional modules")
        m1, m2 = st.columns(2)
        ml_ok = sklearn_available()
        enable_ml = m1.toggle(
            "Machine-learning anomaly detection (IsolationForest)",
            value=det.enable_ml and ml_ok,
            disabled=not ml_ok,
            help=None if ml_ok else "scikit-learn is not installed.",
        )
        contamination = m2.slider(
            "Expected anomaly share (contamination)", 0.01, 0.5, float(det.ml_contamination), 0.01
        )
        geoip = st.text_input(
            "GeoLite2 database path (.mmdb, optional, offline)",
            current.geoip_db_path,
            placeholder="e.g. data/GeoLite2-Country.mmdb",
        )

        ui.section("Output & refresh")
        r1, r2, r3 = st.columns([2, 1, 1])
        report_dir = r1.text_input("Default report output directory", current.report_dir)
        auto_refresh = r2.toggle(
            "Auto-refresh dashboard",
            value=current.auto_refresh,
            help="Periodically re-check the log file and re-analyse when it changes.",
        )
        refresh = r3.number_input("Refresh interval (s)", 5, 3600, current.refresh_seconds)

        b1, b2, _ = st.columns([1, 1, 3])
        submitted = b1.form_submit_button("Save settings", type="primary", width="stretch")
        reset = b2.form_submit_button("Restore defaults", width="stretch")

    if reset:
        _apply(AppSettings())
        st.success("Defaults restored.")
        st.rerun()
    if submitted:
        try:
            settings = AppSettings(
                detection=DetectionConfig(
                    brute_force_threshold=int(threshold),
                    window_minutes=int(window),
                    enumeration_threshold=int(users),
                    compromise_min_failures=int(compromise),
                    log_year=int(year),
                    enable_ml=bool(enable_ml),
                    ml_contamination=float(contamination),
                ),
                report_dir=report_dir.strip(),
                geoip_db_path=geoip.strip(),
                auto_refresh=bool(auto_refresh),
                refresh_seconds=int(refresh),
            )
        except (InputValidationError, ValueError, TypeError) as exc:
            st.error(f"Invalid settings: {exc}")
        else:
            if settings.geoip_path and not settings.geoip_path.is_file():
                st.warning("GeoLite2 database not found at that path; geolocation stays disabled.")
            _apply(settings)
            st.success("Settings saved. The analysis has been refreshed with the new configuration.")

    with st.expander("Active configuration (JSON)"):
        st.json(state.get_settings().to_dict())


def _apply(settings: AppSettings) -> None:
    state.set_settings(settings)
    try:
        save_settings(settings)
    except OSError as exc:
        st.warning(f"Settings applied for this session but could not be saved: {exc}")
