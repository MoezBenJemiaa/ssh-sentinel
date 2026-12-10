"""Reports page: generate and download reports, exports, charts and evidence."""

from __future__ import annotations

import io
import zipfile

import streamlit as st

from config import AppSettings
from core.pipeline import AnalysisResult
from dashboard import components as ui
from reports.exporters import alerts_to_json, statistics_to_csv
from reports.report import ReportGenerator, save_report

ARTIFACT_KEY = "ss_report_artifacts"


def render(result: AnalysisResult, settings: AppSettings) -> None:
    """Render report generation and evidence integrity."""
    ev = result.evidence
    ui.page_header(
        "Reporting", "Reports & Evidence", "Generate a complete security report and download exports for the case file."
    )

    ui.section("Evidence integrity")
    with st.container(border=True):
        c1, c2, c3, c4 = st.columns(4)
        c1.markdown(f"**File**  \n<span class='ss-mono'>{ui.esc(ev.file_name)}</span>", unsafe_allow_html=True)
        c2.markdown(f"**Size**  \n{ui.esc(ev.size_human)} ({ev.file_size:,} bytes)")
        c3.markdown(f"**Hashed / analysed**  \n{ui.fmt_dt(ev.analysis_time)}")
        c4.markdown(f"**Last modified**  \n{ui.fmt_dt(ev.modified_time)}")
        st.markdown("**SHA-256**")
        st.markdown(f"<div class='ss-hash'>{ui.esc(ev.sha256)}</div>", unsafe_allow_html=True)
        st.caption(
            "Computed in 64 KiB blocks before parsing. Verify with "
            "`python main.py hash --input <file> --verify <sha256>`."
        )

    ui.section("Generate report")
    with st.container(border=True):
        c1, c2 = st.columns([2, 1])
        formats = c1.multiselect(
            "Formats",
            ["html", "md"],
            default=["html", "md"],
            format_func=lambda f: {"html": "HTML (self-contained)", "md": "Markdown"}[f],
        )
        c2.markdown("<div style='height:28px'></div>", unsafe_allow_html=True)
        if c2.button("Generate report", type="primary", width="stretch", disabled=not formats):
            with st.spinner("Rendering charts and report..."):
                try:
                    artifacts = save_report(result, settings.report_path, formats=formats)
                except (OSError, ValueError) as exc:
                    st.error(f"Report generation failed: {exc}")
                else:
                    st.session_state[ARTIFACT_KEY] = artifacts
        st.caption(f"Output directory: {settings.report_dir} (change it in Settings)")

        artifacts = st.session_state.get(ARTIFACT_KEY)
        if artifacts:
            st.success("Report generated.")
            d1, d2, d3 = st.columns(3)
            if artifacts.html and artifacts.html.is_file():
                d1.download_button(
                    "Download HTML report",
                    artifacts.html.read_bytes(),
                    artifacts.html.name,
                    "text/html",
                    width="stretch",
                )
            if artifacts.markdown and artifacts.markdown.is_file():
                d2.download_button(
                    "Download Markdown report",
                    artifacts.markdown.read_bytes(),
                    artifacts.markdown.name,
                    "text/markdown",
                    width="stretch",
                )
            if artifacts.charts:
                d3.download_button(
                    "Download charts (ZIP)",
                    _zip_charts(artifacts.charts),
                    "ssh_sentinel_charts.zip",
                    "application/zip",
                    width="stretch",
                )
            if artifacts.charts:
                with st.expander(f"Generated charts ({len(artifacts.charts)})"):
                    cols = st.columns(2)
                    for i, path in enumerate(artifacts.charts.values()):
                        cols[i % 2].image(str(path), width="stretch")

    ui.section("Data exports")
    with st.container(border=True):
        meta = {"evidence": ev.to_dict(), "summary": result.summary.to_dict()}
        stats_csv = statistics_to_csv(
            {
                "summary": result.summary.to_dict(),
                "parsing": result.parse_stats.to_dict(),
                "configuration": result.config.to_dict(),
            }
        )
        e1, e2, e3 = st.columns(3)
        e1.download_button(
            "Alerts (JSON)",
            alerts_to_json(result.alerts, meta, result.ml_alerts),
            "ssh_sentinel_alerts.json",
            "application/json",
            width="stretch",
        )
        e2.download_button("Statistics (CSV)", stats_csv, "ssh_sentinel_statistics.csv", "text/csv", width="stretch")
        e3.download_button(
            "Full detection result (JSON)",
            _detection_json(result),
            "ssh_sentinel_detection.json",
            "application/json",
            width="stretch",
        )

    with st.expander("Preview Markdown report"):
        st.markdown(ReportGenerator(result).generate_markdown())


def _zip_charts(charts: dict) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in charts.values():
            if path.is_file():
                archive.write(path, arcname=path.name)
    return buffer.getvalue()


def _detection_json(result: AnalysisResult) -> str:
    from reports.exporters import to_json

    return to_json(
        {
            "evidence": result.evidence.to_dict(),
            "parsing": result.parse_stats.to_dict(),
            "summary": result.summary.to_dict(),
            "detection": result.detection.to_dict(),
            "ml": {
                "status": result.ml_status,
                "comparison": result.ml_comparison,
                "anomalies": [a.to_dict() for a in result.ml_alerts],
            },
        }
    )
