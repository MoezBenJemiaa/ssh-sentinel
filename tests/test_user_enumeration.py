"""Tests for detectors.user_enumeration."""

from __future__ import annotations

import pytest

from core.enums import EventType, RuleType, Severity
from detectors.user_enumeration import UserEnumerationDetector
from tests.conftest import make_entry


def _attempts(users: list[str], ip: str = "198.51.100.4", invalid: bool = True) -> list:
    return [make_entry(i, EventType.INVALID_USER, ip=ip, user=u, line=i, invalid=invalid) for i, u in enumerate(users)]


def test_positive_detection() -> None:
    alerts = UserEnumerationDetector(threshold=5).detect(_attempts([f"user{i}" for i in range(7)]))
    assert len(alerts) == 1
    assert alerts[0].rule is RuleType.USER_ENUMERATION
    assert alerts[0].details["distinct_usernames"] == 7
    assert alerts[0].details["invalid_share_pct"] == 100.0


def test_negative_detection() -> None:
    assert UserEnumerationDetector(5).detect(_attempts(["a", "b", "c", "d"])) == []


def test_repeated_same_username_is_not_enumeration() -> None:
    assert UserEnumerationDetector(5).detect(_attempts(["root"] * 50)) == []


def test_exact_distinct_user_threshold() -> None:
    alerts = UserEnumerationDetector(5).detect(_attempts(["a", "b", "c", "d", "e", "a"]))
    assert len(alerts) == 1
    assert alerts[0].severity is Severity.LOW
    assert alerts[0].usernames == ("a", "b", "c", "d", "e")


def test_failed_passwords_also_count() -> None:
    events = [make_entry(i, EventType.FAILED_PASSWORD, user=u) for i, u in enumerate("abcde")]
    assert len(UserEnumerationDetector(5).detect(events)) == 1


def test_successes_do_not_count() -> None:
    events = [make_entry(i, EventType.ACCEPTED_PASSWORD, user=u) for i, u in enumerate("abcdefg")]
    assert UserEnumerationDetector(5).detect(events) == []


def test_severity_levels() -> None:
    det = UserEnumerationDetector(5)
    assert det.detect(_attempts([f"u{i}" for i in range(10)]))[0].severity is Severity.MEDIUM
    assert det.detect(_attempts([f"u{i}" for i in range(20)]))[0].severity is Severity.HIGH


def test_per_ip_isolation() -> None:
    events = _attempts(["a", "b", "c"], ip="198.51.100.1") + _attempts(["d", "e", "f"], ip="198.51.100.2")
    assert UserEnumerationDetector(5).detect(events) == []


def test_invalid_threshold() -> None:
    with pytest.raises(ValueError):
        UserEnumerationDetector(1)


def test_describe() -> None:
    assert UserEnumerationDetector(9).describe()["distinct_user_threshold"] == 9
