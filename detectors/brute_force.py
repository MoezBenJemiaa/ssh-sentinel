"""Sliding-window SSH brute-force detection."""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from datetime import timedelta

from core.enums import RuleType, Severity
from core.models import Alert, LogEntry, make_alert_id
from detectors.base import Detector, distinct_usernames, format_users, group_by_ip, require_positive_int

PRIVILEGED_ACCOUNTS = frozenset({"root", "admin", "administrator"})


class BruteForceDetector(Detector):
    """Raise an alert when one IP produces >= ``threshold`` failed
    authentications within any ``window_minutes`` sliding window.

    A ``collections.deque`` holds the indices of failures inside the current
    window, so each IP is processed in O(n). Overlapping triggering windows
    are merged into a single *incident*, so a long attack yields one alert
    rather than one alert per failed attempt.
    """

    rule = RuleType.BRUTE_FORCE
    name = "brute_force"

    def __init__(self, threshold: int = 5, window_minutes: int = 10) -> None:
        self.threshold = require_positive_int("threshold", threshold, 2)
        self.window_minutes = require_positive_int("window_minutes", window_minutes)
        self.window = timedelta(minutes=window_minutes)

    def describe(self) -> dict[str, object]:
        return {**super().describe(), "threshold": self.threshold, "window_minutes": self.window_minutes}

    def detect(self, entries: Sequence[LogEntry]) -> list[Alert]:
        alerts: list[Alert] = []
        for ip, failures in group_by_ip(entries, lambda e: e.is_failure).items():
            alerts.extend(self._scan_ip(ip, failures))
        return alerts

    def _scan_ip(self, ip: str, failures: list[LogEntry]) -> list[Alert]:
        alerts: list[Alert] = []
        window: deque[int] = deque()
        incident_lo: int | None = None
        incident_hi: int | None = None
        peak = 0
        for index, entry in enumerate(failures):
            window.append(index)
            while entry.timestamp - failures[window[0]].timestamp > self.window:
                window.popleft()
            if len(window) < self.threshold:
                continue
            if incident_hi is not None and window[0] <= incident_hi:
                incident_hi = index  # overlapping window: extend the incident
                peak = max(peak, len(window))
                continue
            if incident_lo is not None and incident_hi is not None:
                alerts.append(self._build_alert(ip, failures[incident_lo : incident_hi + 1], peak))
            incident_lo, incident_hi, peak = window[0], index, len(window)
        if incident_lo is not None and incident_hi is not None:
            alerts.append(self._build_alert(ip, failures[incident_lo : incident_hi + 1], peak))
        return alerts

    def _severity(self, count: int, usernames: tuple[str, ...]) -> Severity:
        privileged = bool(PRIVILEGED_ACCOUNTS.intersection(usernames))
        if count >= 5 * self.threshold or (privileged and count >= 2 * self.threshold):
            return Severity.HIGH
        return Severity.MEDIUM

    def _build_alert(self, ip: str, events: list[LogEntry], peak: int) -> Alert:
        start, end = events[0].timestamp, events[-1].timestamp
        usernames = distinct_usernames(events)
        count = len(events)
        severity = self._severity(count, usernames)
        rate = count / max((end - start).total_seconds() / 60.0, 1.0)
        invalid = sum(1 for e in events if e.invalid_user)
        description = (
            f"{count} failed SSH authentication attempts from {ip} between "
            f"{start:%Y-%m-%d %H:%M:%S} and {end:%H:%M:%S} "
            f"(peak {peak} failures within {self.window_minutes} min; threshold {self.threshold}). "
            f"Targeted accounts: {format_users(usernames)}."
        )
        action = (
            f"Confirm whether {ip} belongs to a known administrator or scanner. Check for any "
            "successful login from this IP after the attack window. If malicious, rate-limit or "
            "block it at the firewall/fail2ban after analyst validation and enforce key-based "
            "authentication on targeted accounts."
        )
        return Alert(
            alert_id=make_alert_id(self.rule, ip, start, end),
            rule=self.rule,
            severity=severity,
            source_ip=ip,
            event_count=count,
            start_time=start,
            end_time=end,
            description=description,
            recommended_action=action,
            usernames=usernames,
            details={
                "peak_window_count": peak,
                "attempts_per_minute": round(rate, 2),
                "invalid_user_attempts": invalid,
                "threshold": self.threshold,
                "window_minutes": self.window_minutes,
            },
        )
