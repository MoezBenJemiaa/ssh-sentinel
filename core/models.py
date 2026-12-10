"""Core data models: parsed log entries, alerts and parsing statistics."""

from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from core.enums import EventType, RuleType, Severity


@dataclass(frozen=True, slots=True)
class LogEntry:
    """One normalised SSH event extracted from a log line.

    Instances are immutable so they can be shared safely between the
    detection engine, the analysis layer and the dashboard.
    """

    timestamp: datetime
    event_type: EventType
    raw_line: str
    line_number: int
    hostname: str | None = None
    process: str = "sshd"
    pid: int | None = None
    source_ip: str | None = None
    username: str | None = None
    port: int | None = None
    auth_method: str | None = None
    invalid_user: bool = False
    is_repeat: bool = False

    @property
    def is_failure(self) -> bool:
        """True when the entry is a failed authentication attempt."""
        return self.event_type.is_failure

    @property
    def is_success(self) -> bool:
        """True when the entry is a successful authentication."""
        return self.event_type.is_success

    @property
    def is_auth_attempt(self) -> bool:
        """True when the entry represents one authentication attempt."""
        return self.event_type.is_auth_attempt

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-friendly dictionary."""
        return {
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type.value,
            "hostname": self.hostname,
            "process": self.process,
            "pid": self.pid,
            "source_ip": self.source_ip,
            "username": self.username,
            "port": self.port,
            "auth_method": self.auth_method,
            "invalid_user": self.invalid_user,
            "is_repeat": self.is_repeat,
            "line_number": self.line_number,
            "raw_line": self.raw_line,
        }


def make_alert_id(rule: RuleType, source_ip: str, start: datetime, end: datetime, extra: str = "") -> str:
    """Build a deterministic alert identifier.

    The same rule firing on the same IP for the same time span always gets the
    same ID, which makes de-duplication and cross-run comparison trivial.
    """
    material = f"{rule.value}|{source_ip}|{start.isoformat()}|{end.isoformat()}|{extra}"
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:10].upper()
    return f"{rule.prefix}-{digest}"


@dataclass(frozen=True, slots=True)
class Alert:
    """A security finding raised by a detector."""

    alert_id: str
    rule: RuleType
    severity: Severity
    source_ip: str
    event_count: int
    start_time: datetime
    end_time: datetime
    description: str
    recommended_action: str
    usernames: tuple[str, ...] = ()
    details: dict[str, Any] = field(default_factory=dict, compare=False, hash=False)

    @property
    def duration(self) -> timedelta:
        """Time between the first and last observed event."""
        return self.end_time - self.start_time

    @property
    def sort_key(self) -> tuple[int, datetime, str]:
        """Key placing the most severe, earliest alerts first."""
        return (-self.severity.rank, self.start_time, self.alert_id)

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-friendly dictionary."""
        return {
            "alert_id": self.alert_id,
            "rule": self.rule.value,
            "rule_label": self.rule.label,
            "severity": self.severity.value,
            "source_ip": self.source_ip,
            "event_count": self.event_count,
            "start_time": self.start_time.isoformat(),
            "end_time": self.end_time.isoformat(),
            "duration_seconds": int(self.duration.total_seconds()),
            "usernames": list(self.usernames),
            "description": self.description,
            "recommended_action": self.recommended_action,
            "details": _jsonable(self.details),
        }


def _jsonable(value: Any) -> Any:
    """Convert nested values (datetimes, tuples, enums) into JSON-safe types."""
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [_jsonable(v) for v in value]
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, float):
        return round(value, 4)
    if isinstance(value, str | int | bool) or value is None:
        return value
    return str(value)


@dataclass(slots=True)
class ParseStatistics:
    """Counters maintained by the parser while it streams a log file.

    ``total_lines == recognized_lines + ignored_lines + parse_errors`` always
    holds. ``events_emitted`` can exceed ``recognized_lines`` because
    ``message repeated N times`` lines expand into N events.
    """

    total_lines: int = 0
    recognized_lines: int = 0
    ignored_lines: int = 0
    parse_errors: int = 0
    events_emitted: int = 0
    event_counts: Counter[str] = field(default_factory=Counter)
    first_timestamp: datetime | None = None
    last_timestamp: datetime | None = None
    error_samples: list[tuple[int, str]] = field(default_factory=list)

    MAX_ERROR_SAMPLES = 25

    def record_error(self, line_number: int, reason: str) -> None:
        """Count a parse error and keep a bounded sample for diagnostics."""
        self.parse_errors += 1
        if len(self.error_samples) < self.MAX_ERROR_SAMPLES:
            self.error_samples.append((line_number, reason))

    def record_event(self, entry: LogEntry) -> None:
        """Update counters for an emitted event."""
        self.events_emitted += 1
        self.event_counts[entry.event_type.value] += 1
        if self.first_timestamp is None or entry.timestamp < self.first_timestamp:
            self.first_timestamp = entry.timestamp
        if self.last_timestamp is None or entry.timestamp > self.last_timestamp:
            self.last_timestamp = entry.timestamp

    @property
    def recognition_rate(self) -> float:
        """Percentage of lines recognised as SSH events."""
        return 100.0 * self.recognized_lines / self.total_lines if self.total_lines else 0.0

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-friendly dictionary."""
        return {
            "total_lines": self.total_lines,
            "recognized_lines": self.recognized_lines,
            "ignored_lines": self.ignored_lines,
            "parse_errors": self.parse_errors,
            "events_emitted": self.events_emitted,
            "recognition_rate_pct": round(self.recognition_rate, 2),
            "event_counts": dict(sorted(self.event_counts.items())),
            "first_timestamp": self.first_timestamp.isoformat() if self.first_timestamp else None,
            "last_timestamp": self.last_timestamp.isoformat() if self.last_timestamp else None,
            "error_samples": [{"line": n, "reason": r} for n, r in self.error_samples],
        }
