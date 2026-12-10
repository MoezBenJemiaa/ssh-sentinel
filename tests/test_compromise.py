"""Tests for detectors.compromise."""

from __future__ import annotations

import pytest

from core.enums import EventType, RuleType, Severity
from detectors.compromise import CompromiseDetector
from tests.conftest import failures, make_entry


def test_failures_followed_by_success() -> None:
    events = [*failures(5, 1.0, users=["admin"]), make_entry(6, EventType.ACCEPTED_PASSWORD, user="admin", line=99)]
    alerts = CompromiseDetector(min_failures=3, window_minutes=10).detect(events)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.severity is Severity.CRITICAL
    assert alert.rule is RuleType.ACCOUNT_COMPROMISE
    assert alert.event_count == 6
    assert alert.details["compromised_user"] == "admin"
    assert alert.details["same_account_guessed"] is True
    assert alert.usernames[0] == "admin"


def test_success_without_previous_failures() -> None:
    events = [make_entry(0, EventType.ACCEPTED_PUBLICKEY, user="alice")]
    assert CompromiseDetector(3, 10).detect(events) == []


def test_success_after_too_few_failures() -> None:
    events = [*failures(2, 1.0), make_entry(3, EventType.ACCEPTED_PASSWORD)]
    assert CompromiseDetector(3, 10).detect(events) == []


def test_success_outside_configured_window() -> None:
    events = [*failures(5, 1.0), make_entry(30, EventType.ACCEPTED_PASSWORD)]
    assert CompromiseDetector(3, 10).detect(events) == []


def test_success_at_window_edge_counts_only_recent_failures() -> None:
    # Failures at 0..4 min, success at 13 min: only failures at >= 3 min are inside 10 min.
    events = [*failures(5, 1.0), make_entry(13, EventType.ACCEPTED_PASSWORD)]
    assert CompromiseDetector(3, 10).detect(events) == []
    assert len(CompromiseDetector(2, 10).detect(events)) == 1


def test_success_from_other_ip_is_ignored() -> None:
    events = [*failures(5, 1.0, ip="203.0.113.5"), make_entry(6, EventType.ACCEPTED_PASSWORD, ip="192.0.2.1")]
    assert CompromiseDetector(3, 10).detect(events) == []


def test_different_account_success_is_reported() -> None:
    events = [*failures(4, 1.0, users=["root"]), make_entry(5, EventType.ACCEPTED_PASSWORD, user="deploy")]
    alert = CompromiseDetector(3, 10).detect(events)[0]
    assert alert.details["same_account_guessed"] is False
    assert "different account" in alert.description


def test_invalid_parameters() -> None:
    with pytest.raises(ValueError):
        CompromiseDetector(0, 10)
    with pytest.raises(ValueError):
        CompromiseDetector(3, 0)


def test_describe() -> None:
    assert CompromiseDetector(4, 15).describe() == {
        "name": "account_compromise",
        "rule": "account_compromise",
        "min_failures": 4,
        "window_minutes": 15,
    }
