"""Tests for core.detection_engine, core.pipeline and the optional ML detector."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta
from pathlib import Path

import pytest

from config import DetectionConfig
from core.detection_engine import DetectionEngine
from core.enums import EventType, RuleType, Severity
from core.models import Alert, LogEntry, make_alert_id
from core.pipeline import analyze_file, build_engine
from core.validation import InputValidationError
from detectors.anomaly_detector import AnomalyDetector, build_features, compare_with_rules, sklearn_available
from detectors.base import Detector
from detectors.brute_force import BruteForceDetector
from detectors.compromise import CompromiseDetector
from detectors.user_enumeration import UserEnumerationDetector
from tests.conftest import BASE, failures, make_entry


class StaticDetector(Detector):
    """Returns pre-built alerts (for aggregation tests)."""

    rule = RuleType.BRUTE_FORCE
    name = "static"

    def __init__(self, alerts: list[Alert]) -> None:
        self.alerts = alerts

    def detect(self, entries: Sequence[LogEntry]) -> list[Alert]:
        return list(self.alerts)


class BrokenDetector(Detector):
    rule = RuleType.BRUTE_FORCE
    name = "broken"

    def detect(self, entries: Sequence[LogEntry]) -> list[Alert]:
        raise RuntimeError("boom")


def _alert(severity: Severity, minutes: int, ip: str = "203.0.113.5") -> Alert:
    start = BASE + timedelta(minutes=minutes)
    return Alert(
        make_alert_id(RuleType.BRUTE_FORCE, ip, start, start, severity.value),
        RuleType.BRUTE_FORCE,
        severity,
        ip,
        1,
        start,
        start,
        "d",
        "a",
    )


def _attack_entries() -> list[LogEntry]:
    events = failures(8, 0.5, users=["root", "admin", "test", "oracle", "guest"])
    events.append(make_entry(5, EventType.ACCEPTED_PASSWORD, user="root", line=100))
    return events


def test_multiple_detectors_all_run() -> None:
    engine = DetectionEngine([BruteForceDetector(5, 10), UserEnumerationDetector(5), CompromiseDetector(3, 10)])
    result = engine.run(_attack_entries())
    assert set(result.detectors_run) == {"brute_force", "user_enumeration", "account_compromise"}
    assert {a.rule for a in result.alerts} == {
        RuleType.BRUTE_FORCE,
        RuleType.USER_ENUMERATION,
        RuleType.ACCOUNT_COMPROMISE,
    }


def test_alert_aggregation_and_deduplication() -> None:
    a, b = _alert(Severity.LOW, 1), _alert(Severity.HIGH, 2)
    engine = DetectionEngine([StaticDetector([a, b]), StaticDetector([a])])
    result = engine.run([])
    assert len(result.alerts) == 2
    assert result.duplicates_removed == 1


def test_severity_ordering_then_time() -> None:
    alerts = [
        _alert(Severity.LOW, 1),
        _alert(Severity.CRITICAL, 5),
        _alert(Severity.MEDIUM, 0),
        _alert(Severity.CRITICAL, 2),
        _alert(Severity.HIGH, 3),
    ]
    result = DetectionEngine([StaticDetector(alerts)]).run([])
    assert [a.severity for a in result.alerts] == [
        Severity.CRITICAL,
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
    ]
    assert result.alerts[0].start_time < result.alerts[1].start_time


def test_failing_detector_is_isolated() -> None:
    engine = DetectionEngine([BrokenDetector(), BruteForceDetector(5, 10)])
    result = engine.run(failures(6, 1.0))
    assert "broken" in result.detector_errors
    assert len(result.alerts) == 1


def test_register_rejects_non_detectors() -> None:
    with pytest.raises(TypeError):
        DetectionEngine().register(object())  # type: ignore[arg-type]


def test_result_helpers() -> None:
    result = build_engine(DetectionConfig()).run(_attack_entries())
    assert result.critical_count == 1
    assert result.suspicious_ips == ["203.0.113.5"]
    assert result.by_severity[Severity.CRITICAL] == 1
    assert result.by_rule[RuleType.ACCOUNT_COMPROMISE] == 1
    assert len(result.alerts_for_ip("203.0.113.5")) == len(result.alerts)
    assert result.to_dict()["total_alerts"] == len(result.alerts)


def test_engine_accepts_generators() -> None:
    result = DetectionEngine([BruteForceDetector(5, 10)]).run(iter(failures(6, 1.0)))  # type: ignore[arg-type]
    assert len(result.alerts) == 1


def test_analyze_file_end_to_end(synthetic_log: Path) -> None:
    result = analyze_file(synthetic_log, DetectionConfig())
    assert result.summary.total_lines == 15
    assert result.summary.critical_alerts == 1
    assert result.summary.security_status == "CRITICAL"
    assert result.evidence.file_name == "synthetic.log"
    assert len(result.evidence.sha256) == 64
    assert not result.ml_alerts and result.ml_status == "disabled"


def test_analyze_file_rejects_missing(tmp_path: Path) -> None:
    with pytest.raises(InputValidationError):
        analyze_file(tmp_path / "missing.log")


def test_config_validation() -> None:
    with pytest.raises(InputValidationError):
        DetectionConfig(brute_force_threshold=1)
    with pytest.raises(InputValidationError):
        DetectionConfig(window_minutes=0)
    with pytest.raises(InputValidationError):
        DetectionConfig(log_year=1800)
    with pytest.raises(InputValidationError):
        DetectionConfig(ml_contamination=0.9)
    cfg = DetectionConfig.from_dict({"brute_force_threshold": 7, "unknown": 1})
    assert cfg.brute_force_threshold == 7
    assert cfg.with_updates(window_minutes=3).window_minutes == 3


def test_ml_features_and_comparison() -> None:
    entries = _attack_entries() + [
        make_entry(i, EventType.ACCEPTED_PUBLICKEY, ip=f"192.0.2.{i}", user="alice") for i in range(10)
    ]
    features = build_features(entries)
    assert {f.ip for f in features} >= {"203.0.113.5", "192.0.2.1"}
    comparison = compare_with_rules([_alert(Severity.LOW, 1, "192.0.2.1")], [_alert(Severity.HIGH, 1)])
    assert comparison == {"both": [], "ml_only": ["192.0.2.1"], "rules_only": ["203.0.113.5"]}


@pytest.mark.skipif(not sklearn_available(), reason="scikit-learn not installed")
def test_ml_detector_flags_outlier() -> None:
    entries = failures(40, 0.1, users=[f"u{i}" for i in range(20)])
    for i in range(15):
        entries.append(make_entry(i, EventType.ACCEPTED_PUBLICKEY, ip=f"192.0.2.{i + 1}", user="alice", line=500 + i))
    alerts = AnomalyDetector(contamination=0.1).detect(entries)
    assert any(a.source_ip == "203.0.113.5" for a in alerts)
    assert all(a.rule is RuleType.ML_ANOMALY for a in alerts)


def test_ml_detector_needs_enough_samples() -> None:
    assert AnomalyDetector().detect(failures(5, 1.0)) == []
    with pytest.raises(ValueError):
        AnomalyDetector(contamination=0.9)


@pytest.mark.skipif(not sklearn_available(), reason="scikit-learn not installed")
def test_pipeline_with_ml_enabled(synthetic_log: Path) -> None:
    result = analyze_file(synthetic_log, DetectionConfig(enable_ml=True))
    assert result.ml_status.startswith(("ok", "skipped"))
