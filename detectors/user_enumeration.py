"""Username enumeration / dictionary attack detection."""

from __future__ import annotations

from collections.abc import Sequence

from core.enums import EventType, RuleType, Severity
from core.models import Alert, LogEntry, make_alert_id
from detectors.base import Detector, distinct_usernames, format_users, group_by_ip, require_positive_int


def _is_enumeration_event(entry: LogEntry) -> bool:
    return bool(entry.username) and (entry.is_failure or entry.event_type is EventType.INVALID_USER)


class UserEnumerationDetector(Detector):
    """Raise an alert when one IP tries >= ``threshold`` distinct usernames.

    Considered events are failed authentications and ``Invalid user`` notices
    over the whole analysed period. A high share of non-existent accounts is a
    strong indicator of dictionary-based username guessing.
    """

    rule = RuleType.USER_ENUMERATION
    name = "user_enumeration"

    def __init__(self, threshold: int = 5) -> None:
        self.threshold = require_positive_int("threshold", threshold, 2)

    def describe(self) -> dict[str, object]:
        return {**super().describe(), "distinct_user_threshold": self.threshold}

    def detect(self, entries: Sequence[LogEntry]) -> list[Alert]:
        alerts: list[Alert] = []
        for ip, events in group_by_ip(entries, _is_enumeration_event).items():
            usernames = distinct_usernames(events)
            if len(usernames) >= self.threshold:
                alerts.append(self._build_alert(ip, events, usernames))
        return alerts

    def _severity(self, distinct: int) -> Severity:
        if distinct >= 4 * self.threshold:
            return Severity.HIGH
        if distinct >= 2 * self.threshold:
            return Severity.MEDIUM
        return Severity.LOW

    def _build_alert(self, ip: str, events: list[LogEntry], usernames: tuple[str, ...]) -> Alert:
        start, end = events[0].timestamp, events[-1].timestamp
        invalid_users = {e.username for e in events if e.invalid_user and e.username}
        invalid_share = 100.0 * len(invalid_users) / len(usernames)
        description = (
            f"{ip} attempted authentication with {len(usernames)} distinct usernames "
            f"(threshold {self.threshold}); {len(invalid_users)} of them "
            f"({invalid_share:.0f}%) do not exist on the host. Usernames: {format_users(usernames, 8)}."
        )
        action = (
            "Review whether any of the targeted usernames exist and were later used successfully. "
            "Ensure sshd reveals no difference between valid and invalid users, restrict logins "
            "with AllowUsers/AllowGroups, and consider rate-limiting this source after validation."
        )
        return Alert(
            alert_id=make_alert_id(self.rule, ip, start, end),
            rule=self.rule,
            severity=self._severity(len(usernames)),
            source_ip=ip,
            event_count=len(events),
            start_time=start,
            end_time=end,
            description=description,
            recommended_action=action,
            usernames=usernames,
            details={
                "distinct_usernames": len(usernames),
                "invalid_usernames": len(invalid_users),
                "invalid_share_pct": round(invalid_share, 1),
                "threshold": self.threshold,
            },
        )
