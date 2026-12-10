"""Tests for detectors.brute_force."""

from __future__ import annotations

import pytest

from core.enums import EventType, RuleType, Severity
from detectors.brute_force import BruteForceDetector
from tests.conftest import failures, make_entry


def test_positive_detection() -> None:
    alerts = BruteForceDetector(threshold=5, window_minutes=10).detect(failures(8, 1.0))
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule is RuleType.BRUTE_FORCE
    assert alert.source_ip == "203.0.113.5"
    assert alert.event_count == 8
    assert alert.start_time < alert.end_time
    assert alert.alert_id.startswith("BF-")
    assert "root" in alert.usernames


def test_negative_detection_below_threshold() -> None:
    assert BruteForceDetector(threshold=5, window_minutes=10).detect(failures(4, 1.0)) == []


def test_exact_threshold_triggers() -> None:
    alerts = BruteForceDetector(threshold=5, window_minutes=10).detect(failures(5, 2.0))
    assert len(alerts) == 1 and alerts[0].event_count == 5


def test_exact_window_boundary_is_inclusive() -> None:
    # 5 failures spanning exactly 10 minutes (0, 2.5, 5, 7.5, 10).
    assert len(BruteForceDetector(5, 10).detect(failures(5, 2.5))) == 1


def test_events_outside_window_are_not_counted() -> None:
    # 6 failures, one every 5 minutes: any 10-minute window holds at most 3.
    assert BruteForceDetector(threshold=5, window_minutes=10).detect(failures(6, 5.0)) == []


def test_successes_are_not_counted_as_failures() -> None:
    events = [*failures(4, 1.0), make_entry(5, EventType.ACCEPTED_PASSWORD)]
    assert BruteForceDetector(5, 10).detect(events) == []


def test_ips_are_evaluated_independently() -> None:
    events = failures(3, 1.0, ip="203.0.113.1") + failures(3, 1.0, ip="203.0.113.2")
    assert BruteForceDetector(5, 10).detect(events) == []


def test_separate_bursts_produce_separate_alerts() -> None:
    events = failures(6, 0.5) + failures(6, 0.5, start=120)
    alerts = BruteForceDetector(5, 10).detect(events)
    assert len(alerts) == 2
    assert alerts[0].end_time < alerts[1].start_time


def test_continuous_attack_is_merged_into_one_alert() -> None:
    alerts = BruteForceDetector(5, 10).detect(failures(60, 1.0))
    assert len(alerts) == 1
    assert alerts[0].event_count == 60


def test_unsorted_input_is_handled() -> None:
    events = list(reversed(failures(6, 1.0)))
    assert len(BruteForceDetector(5, 10).detect(events)) == 1


def test_severity_scales_with_volume() -> None:
    medium = BruteForceDetector(5, 10).detect(failures(6, 0.5, users=["alice"]))[0]
    high = BruteForceDetector(5, 10).detect(failures(30, 0.2, users=["alice"]))[0]
    assert medium.severity is Severity.MEDIUM
    assert high.severity is Severity.HIGH


def test_privileged_account_raises_severity() -> None:
    alert = BruteForceDetector(5, 10).detect(failures(10, 0.5, users=["root"]))[0]
    assert alert.severity is Severity.HIGH


def test_entries_without_ip_are_skipped() -> None:
    events = [make_entry(i, ip=None) for i in range(10)]  # type: ignore[arg-type]
    assert BruteForceDetector(5, 10).detect(events) == []


def test_alert_details_and_serialisation() -> None:
    alert = BruteForceDetector(5, 10).detect(failures(5, 1.0))[0]
    data = alert.to_dict()
    assert data["severity"] in {"MEDIUM", "HIGH"}
    assert data["details"]["threshold"] == 5
    assert data["duration_seconds"] == 240


@pytest.mark.parametrize("kwargs", [{"threshold": 1}, {"threshold": 0}, {"window_minutes": 0}, {"threshold": True}])
def test_invalid_parameters(kwargs: dict) -> None:
    with pytest.raises(ValueError):
        BruteForceDetector(**kwargs)


def test_describe() -> None:
    assert BruteForceDetector(7, 3).describe()["threshold"] == 7
    assert "threshold=7" in repr(BruteForceDetector(7, 3))
