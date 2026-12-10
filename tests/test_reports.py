"""Tests for reports, exports, statistics, settings, monitoring and the CLI."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

import main as cli
from analysis import statistics as stats
from config import AppSettings, DetectionConfig, load_settings, save_settings
from core.pipeline import analyze_file
from core.validation import InputValidationError
from enrichment.geoip import PRIVATE_LABEL, GeoLocator
from monitoring.file_monitor import FileMonitor, MonitorSession
from reports.exporters import (
    alerts_to_json,
    dataframe_to_csv,
    dataframe_to_json,
    investigation_to_json,
    statistics_to_csv,
)
from reports.report import ReportGenerator, save_report


@pytest.fixture
def result(synthetic_log: Path):
    return analyze_file(synthetic_log, DetectionConfig())


# ------------------------------------------------------------------ reports
def test_markdown_report_sections(result) -> None:
    md = ReportGenerator(result).generate_markdown()
    for heading in [
        "Executive summary",
        "Analysis metadata",
        "Original log file",
        "SHA-256 integrity hash",
        "Parsing statistics",
        "Authentication statistics",
        "Top 10 suspicious IP",
        "Top targeted usernames",
        "Detected alerts by severity",
        "Charts",
        "Security recommendations",
        "Detection configuration",
        "Limitations",
    ]:
        assert heading in md
    assert result.evidence.sha256 in md
    assert "PermitRootLogin no" in md and "PasswordAuthentication no" in md and "MaxAuthTries" in md
    assert "CRITICAL" in md


def test_html_report_is_escaped_and_complete(result) -> None:
    html = ReportGenerator(result).generate_html()
    assert html.startswith("<!DOCTYPE html>")
    assert result.evidence.sha256 in html
    assert "$" not in html.split("<style>")[0]  # all placeholders substituted
    assert "<script" not in html.lower()


def test_html_escapes_log_content(tmp_path: Path) -> None:
    path = tmp_path / "xss.log"
    lines = [f"Dec 10 06:0{i}:00 h sshd[{i}]: Invalid user <script>x{i}</script> from 203.0.113.66" for i in range(6)]
    path.write_text("\n".join(lines), encoding="utf-8")
    html = ReportGenerator(analyze_file(path)).generate_html()
    assert "<script>x" not in html
    assert "&lt;script&gt;" in html


def test_save_report_writes_files(result, tmp_path: Path) -> None:
    artifacts = save_report(result, tmp_path / "out", charts_dir=tmp_path / "charts")
    assert artifacts.markdown and artifacts.markdown.is_file()
    assert artifacts.html and artifacts.html.is_file()
    assert len(artifacts.charts) == 7
    assert all(p.stat().st_size > 1000 for p in artifacts.charts.values())
    assert "data:image/png;base64," in artifacts.html.read_text(encoding="utf-8")
    assert "../charts/" in artifacts.markdown.read_text(encoding="utf-8")


def test_save_report_rejects_unknown_format(result, tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        save_report(result, tmp_path, formats=["pdf"], with_charts=False)


def test_report_on_empty_log(tmp_path: Path) -> None:
    path = tmp_path / "empty.log"
    path.write_text("nothing relevant here\n", encoding="utf-8")
    res = analyze_file(path)
    assert res.summary.security_status == "SECURE"
    artifacts = save_report(res, tmp_path / "out", charts_dir=tmp_path / "charts")
    assert "No alerts" in artifacts.markdown.read_text(encoding="utf-8")


# ------------------------------------------------------------------ exports
def test_alerts_json_export(result) -> None:
    data = json.loads(alerts_to_json(result.alerts, {"k": "v"}, result.alerts[:1]))
    assert data["alert_count"] == len(result.alerts)
    assert data["metadata"] == {"k": "v"}
    first = data["alerts"][0]
    for key in [
        "alert_id",
        "severity",
        "rule",
        "source_ip",
        "event_count",
        "start_time",
        "end_time",
        "description",
        "recommended_action",
    ]:
        assert key in first
    assert "ml_anomalies" in data


def test_statistics_csv(result) -> None:
    text = statistics_to_csv({"summary": result.summary.to_dict(), "list": [1, 2]})
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[0] == ["metric", "value"]
    metrics = {r[0]: r[1] for r in rows[1:]}
    assert metrics["summary.total_lines"] == "15"
    assert metrics["list"] == "1; 2"


def test_dataframe_exports_neutralise_formulas(result) -> None:
    frame = result.dataframe.copy()
    frame.loc[frame.index[0], "username"] = "=cmd()"
    assert "'=cmd()" in dataframe_to_csv(frame)
    assert isinstance(json.loads(dataframe_to_json(frame)), list)


def test_investigation_export(result) -> None:
    profile = stats.ip_profile(result.dataframe, "203.0.113.5", result.alerts)
    data = json.loads(investigation_to_json(profile.to_dict()))
    inv = data["investigation"]
    assert inv["failed"] == 6 and inv["successful"] == 1
    assert any(i["level"] == "critical" for i in inv["indicators"])


# --------------------------------------------------------------- statistics
def test_statistics_functions(result) -> None:
    df = result.dataframe
    assert stats.top_failed_ips(df).iloc[0]["source_ip"] == "203.0.113.5"
    assert stats.hourly_distribution(df)["failed"].sum() == 6
    assert set(stats.top_usernames(df)["username"]) >= {"root", "a"}
    assert not stats.activity_over_time(df).empty
    assert stats.activity_heatmap(df).to_numpy().sum() == 7
    assert stats.invalid_vs_valid(df) == {"Valid username": 6, "Invalid username": 0}
    assert not stats.suspicious_ip_activity(df, result.alerts).empty
    assert stats.ip_overview(df, result.alerts).iloc[0]["max_severity"] == "CRITICAL"
    assert len(stats.alerts_dataframe(result.alerts)) == len(result.alerts)
    assert not stats.event_type_counts(df).empty
    summary = result.summary
    assert summary.failed_attempts == 6 and summary.successful_logins == 1
    assert summary.unique_source_ips == 2
    assert summary.to_dict()["security_status"] == "CRITICAL"


def test_statistics_on_empty_dataframe() -> None:
    df = stats.entries_to_dataframe([])
    assert stats.top_failed_ips(df).empty
    assert stats.top_usernames(df).empty
    assert stats.activity_over_time(df).empty
    assert stats.hourly_distribution(df)["failed"].sum() == 0
    assert stats.activity_heatmap(df).to_numpy().sum() == 0
    assert stats.choose_frequency(df) == "1h"


# ----------------------------------------------------------------- settings
def test_settings_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "settings.json"
    settings = AppSettings(detection=DetectionConfig(brute_force_threshold=9), refresh_seconds=60)
    save_settings(settings, path)
    assert load_settings(path) == settings


def test_invalid_settings_fall_back_to_defaults(tmp_path: Path) -> None:
    path = tmp_path / "settings.json"
    path.write_text('{"detection": {"brute_force_threshold": -1}}', encoding="utf-8")
    assert load_settings(path) == AppSettings()
    path.write_text("not json", encoding="utf-8")
    assert load_settings(path) == AppSettings()


@pytest.mark.parametrize("kwargs", [{"refresh_seconds": 1}, {"report_dir": " "}, {"geoip_db_path": "geo.txt"}])
def test_invalid_app_settings(kwargs: dict) -> None:
    with pytest.raises(InputValidationError):
        AppSettings(**kwargs)


# --------------------------------------------------------------- monitoring
def test_monitor_reads_only_appended_lines(tmp_path: Path) -> None:
    path = tmp_path / "live.log"
    path.write_text("old line\n", encoding="utf-8")
    monitor = FileMonitor(path)
    assert monitor.poll() == []
    with path.open("a", encoding="utf-8") as handle:
        handle.write("new 1\nnew 2\npartial")
    assert monitor.poll() == ["new 1", "new 2"]
    with path.open("a", encoding="utf-8") as handle:
        handle.write(" done\n")
    assert monitor.poll() == ["partial done"]


def test_monitor_handles_truncation_and_rotation(tmp_path: Path) -> None:
    path = tmp_path / "live.log"
    path.write_text("a\nb\nc\n", encoding="utf-8")
    monitor = FileMonitor(path, from_start=True)
    assert monitor.poll() == ["a", "b", "c"]
    path.write_text("x\n", encoding="utf-8")  # truncated in place
    assert monitor.poll() == ["x"]
    assert monitor.truncations == 1
    path.rename(tmp_path / "live.log.1")
    assert monitor.poll() == []  # file temporarily missing
    path.write_text("rotated 1\n", encoding="utf-8")
    assert monitor.poll() == ["rotated 1"]
    assert monitor.rotations + monitor.truncations >= 2


def test_monitor_follow_stops(tmp_path: Path) -> None:
    path = tmp_path / "live.log"
    path.write_text("a\n", encoding="utf-8")
    batches = list(FileMonitor(path, from_start=True).follow(interval=0.05, max_iterations=2))
    assert batches == [["a"], []]
    assert list(FileMonitor(path).follow(stop=lambda: True)) == []


def test_monitor_session_raises_new_alerts_once(tmp_path: Path) -> None:
    path = tmp_path / "live.log"
    path.write_text("", encoding="utf-8")
    session = MonitorSession(path, DetectionConfig())
    lines = [
        f"Dec 10 06:0{i}:00 h sshd[{i}]: Failed password for root from 203.0.113.5 port 1 ssh2\n" for i in range(6)
    ]
    with path.open("a", encoding="utf-8") as handle:
        handle.writelines(lines)
    first = session.update()
    assert len(first.new_entries) == 6 and len(first.new_alerts) == 1
    assert session.update().new_alerts == []


# -------------------------------------------------------------------- geoip
def test_geoip_degrades_gracefully(tmp_path: Path) -> None:
    locator = GeoLocator(None)
    assert not locator.available
    assert locator.country("10.0.0.1") == PRIVATE_LABEL
    assert locator.country("8.8.8.8") is None
    assert locator.country("bogus") is None
    assert not GeoLocator(tmp_path / "missing.mmdb").available
    locator.close()


# ---------------------------------------------------------------------- CLI
def test_cli_analyze(synthetic_log: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out_json = tmp_path / "alerts.json"
    code = cli.main(
        [
            "analyze",
            "--input",
            str(synthetic_log),
            "--threshold",
            "5",
            "--window",
            "10",
            "--users",
            "5",
            "--json-out",
            str(out_json),
        ]
    )
    assert code == 2  # critical alert present
    assert "Security status : CRITICAL" in capsys.readouterr().out
    assert json.loads(out_json.read_text(encoding="utf-8"))["alert_count"] >= 1


def test_cli_hash(synthetic_log: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["hash", "--input", str(synthetic_log)]) == 0
    digest = json.loads(capsys.readouterr().out)["sha256"]
    assert cli.main(["hash", "--input", str(synthetic_log), "--verify", digest]) == 0
    assert cli.main(["hash", "--input", str(synthetic_log), "--verify", "0" * 64]) == 3


def test_cli_report(synthetic_log: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["report", "--input", str(synthetic_log), "--output-dir", str(tmp_path), "--format", "md"]) == 0
    assert list(tmp_path.glob("ssh_sentinel_report_*.md"))
    assert list(tmp_path.glob("alerts_*.json")) and list(tmp_path.glob("statistics_*.csv"))


def test_cli_monitor(synthetic_log: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert (
        cli.main(
            ["monitor", "--input", str(synthetic_log), "--from-start", "--interval", "0.2", "--max-iterations", "1"]
        )
        == 0
    )
    assert "Potential Account Compromise" in capsys.readouterr().out


def test_cli_invalid_input(tmp_path: Path) -> None:
    assert cli.main(["analyze", "--input", str(tmp_path / "missing.log")]) == 4
    with pytest.raises(SystemExit):
        cli.main(["analyze", "--input", "x.log", "--threshold", "1"])
    with pytest.raises(SystemExit):
        cli.main(["analyze", "--input", "x.log", "--window", "abc"])
