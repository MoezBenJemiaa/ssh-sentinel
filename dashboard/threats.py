"""Threat Detection page: rule-based alerts, ML anomalies and comparison."""

from __future__ import annotations

import streamlit as st

from analysis.statistics import alerts_dataframe
from core.enums import RuleType, Severity
from core.pipeline import AnalysisResult
from dashboard import components as ui
from reports.exporters import alerts_to_json

CARDS_PER_PAGE = 20


def render(result: AnalysisResult) -> None:
    """Render detection results."""
    alerts = result.alerts
    ui.page_header(
        "Detection Engine",
        "Threat Detection",
        f"{len(alerts)} alert(s) from {len(result.detection.detectors_run)} rule-based detectors",
        result.summary.security_status,
    )

    sev = result.detection.by_severity
    ui.metric_row(
        [
            ("Critical", sev[Severity.CRITICAL], "account compromise", "red"),
            ("High", sev[Severity.HIGH], "intense / privileged targeting", "orange"),
            ("Medium", sev[Severity.MEDIUM], "threshold exceeded", "yellow"),
            ("Low", sev[Severity.LOW], "worth reviewing", "blue"),
        ]
    )
    rules = result.detection.by_rule
    st.write("")
    ui.metric_row(
        [
            (
                "Brute force",
                rules.get(RuleType.BRUTE_FORCE, 0),
                f"≥ {result.config.brute_force_threshold} failures / {result.config.window_minutes} min",
                "cyan",
            ),
            (
                "Username enumeration",
                rules.get(RuleType.USER_ENUMERATION, 0),
                f"≥ {result.config.enumeration_threshold} distinct usernames",
                "cyan",
            ),
            (
                "Potential compromise",
                rules.get(RuleType.ACCOUNT_COMPROMISE, 0),
                f"success after ≥ {result.config.compromise_min_failures} failures",
                "cyan",
            ),
        ]
    )
    for name, error in result.detection.detector_errors.items():
        st.error(f"Detector {name} failed: {error}")

    ui.section("Filters")
    with st.container(border=True):
        c1, c2, c3 = st.columns([1.4, 1.6, 1.2])
        severities = c1.multiselect(
            "Severity", [s.value for s in sorted(Severity, key=lambda s: -s.rank)], placeholder="All severities"
        )
        rule_options = [r for r in RuleType if r is not RuleType.ML_ANOMALY]
        chosen_rules = c2.multiselect(
            "Detection rule", rule_options, format_func=lambda r: r.label, placeholder="All rules"
        )
        ips = sorted({a.source_ip for a in alerts})
        chosen_ip = c3.selectbox("Source IP", ["All IPs", *ips])

    filtered = [
        a
        for a in alerts
        if (not severities or a.severity.value in severities)
        and (not chosen_rules or a.rule in chosen_rules)
        and (chosen_ip in ("All IPs", a.source_ip))
    ]

    tabs = st.tabs([f"Alert cards ({len(filtered)})", "Alert table", "ML anomalies", "Export"])
    with tabs[0]:
        if not filtered:
            ui.empty_state("No matching alerts", "Adjust the filters or detection thresholds in Settings.")
        else:
            pages = max(1, -(-len(filtered) // CARDS_PER_PAGE))
            page = st.number_input("Page", 1, pages, 1, key="threat_page") if pages > 1 else 1
            for alert in filtered[(page - 1) * CARDS_PER_PAGE : page * CARDS_PER_PAGE]:
                ui.alert_card(alert)
    with tabs[1]:
        table = alerts_dataframe(filtered)
        st.dataframe(
            table,
            hide_index=True,
            width="stretch",
            column_config={
                "alert_id": "Alert ID",
                "severity": "Severity",
                "rule": "Detection rule",
                "source_ip": "Source IP",
                "event_count": st.column_config.NumberColumn("Events", format="%d"),
                "start_time": st.column_config.DatetimeColumn("First observed", format="YYYY-MM-DD HH:mm:ss"),
                "end_time": st.column_config.DatetimeColumn("Last observed", format="YYYY-MM-DD HH:mm:ss"),
                "usernames": "Usernames",
                "description": st.column_config.TextColumn("Description", width="large"),
                "recommended_action": st.column_config.TextColumn("Recommended action", width="large"),
            },
        )
    with tabs[2]:
        _render_ml(result)
    with tabs[3]:
        meta = {"evidence": result.evidence.to_dict(), "configuration": result.config.to_dict()}
        st.download_button(
            "Download filtered alerts (JSON)",
            alerts_to_json(filtered, meta),
            "ssh_sentinel_alerts.json",
            "application/json",
        )
        st.caption("Exports contain alerts only. SSH Sentinel never blocks IP addresses automatically.")


def _render_ml(result: AnalysisResult) -> None:
    if not result.config.enable_ml:
        ui.note(
            "Machine-learning detection is disabled. Enable it in Settings to run an IsolationForest over "
            "per-IP behaviour features (requires scikit-learn)."
        )
        return
    ui.note(
        "IsolationForest flags statistically unusual source IPs. An anomaly is NOT a confirmed attack: it is "
        "a lead for triage, compared below with the rule-based findings.",
        warn=True,
    )
    st.caption(f"Model status: {result.ml_status}")
    comp = result.ml_comparison
    if comp:
        ui.metric_row(
            [
                ("Flagged by both", len(comp.get("both", [])), ", ".join(comp.get("both", [])[:3]) or "-", "red"),
                ("ML only", len(comp.get("ml_only", [])), ", ".join(comp.get("ml_only", [])[:3]) or "-", "yellow"),
                (
                    "Rules only",
                    len(comp.get("rules_only", [])),
                    ", ".join(comp.get("rules_only", [])[:3]) or "-",
                    "blue",
                ),
            ]
        )
        st.write("")
    for alert in result.ml_alerts:
        ui.alert_card(alert, show_action=True)
