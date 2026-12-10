"""Detection of successful logins that follow suspicious failures."""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from datetime import timedelta

from core.enums import RuleType, Severity
from core.models import Alert, LogEntry, make_alert_id
from detectors.base import Detector, distinct_usernames, format_users, group_by_ip, require_positive_int


class CompromiseDetector(Detector):
    """Raise a CRITICAL alert when an IP authenticates successfully after
    producing at least ``min_failures`` failed attempts within the preceding
    ``window_minutes``.

    This is the classic "brute force that worked" pattern. Every qualifying
    success raises its own alert because each may represent a different
    compromised account.
    """

    rule = RuleType.ACCOUNT_COMPROMISE
    name = "account_compromise"

    def __init__(self, min_failures: int = 3, window_minutes: int = 10) -> None:
        self.min_failures = require_positive_int("min_failures", min_failures)
        self.window_minutes = require_positive_int("window_minutes", window_minutes)
        self.window = timedelta(minutes=window_minutes)

    def describe(self) -> dict[str, object]:
        return {
            **super().describe(),
            "min_failures": self.min_failures,
            "window_minutes": self.window_minutes,
        }

    def detect(self, entries: Sequence[LogEntry]) -> list[Alert]:
        alerts: list[Alert] = []
        groups = group_by_ip(entries, lambda e: e.is_failure or e.is_success)
        for ip, events in groups.items():
            failures: deque[LogEntry] = deque()
            for entry in events:
                while failures and entry.timestamp - failures[0].timestamp > self.window:
                    failures.popleft()
                if entry.is_failure:
                    failures.append(entry)
                elif len(failures) >= self.min_failures:
                    alerts.append(self._build_alert(ip, list(failures), entry))
        return alerts

    def _build_alert(self, ip: str, failures: list[LogEntry], success: LogEntry) -> Alert:
        start, end = failures[0].timestamp, success.timestamp
        user = success.username or "unknown"
        failed_users = distinct_usernames(failures)
        same_account = user in failed_users
        usernames = (user, *[u for u in failed_users if u != user])
        method = success.auth_method or "unknown"
        description = (
            f"Successful {method} login as '{user}' from {ip} at {end:%Y-%m-%d %H:%M:%S} after "
            f"{len(failures)} failed attempts in the preceding {self.window_minutes} min "
            f"(accounts tried: {format_users(failed_users)}). "
            + (
                "The same account was being guessed: likely credential compromise."
                if same_account
                else "A different account than those guessed succeeded: investigate credential reuse."
            )
        )
        action = (
            f"Treat as a potential compromise. Contact the owner of '{user}' to confirm the login, "
            f"review all session activity from {ip} after {end:%H:%M:%S} (shell history, new keys in "
            "authorized_keys, cron jobs, new accounts), rotate the account's credentials and keys, "
            "and escalate to incident response if the login is not legitimate."
        )
        return Alert(
            alert_id=make_alert_id(self.rule, ip, start, end, extra=f"{user}|{success.line_number}"),
            rule=self.rule,
            severity=Severity.CRITICAL,
            source_ip=ip,
            event_count=len(failures) + 1,
            start_time=start,
            end_time=end,
            description=description,
            recommended_action=action,
            usernames=usernames,
            details={
                "compromised_user": user,
                "auth_method": method,
                "failures_before_success": len(failures),
                "same_account_guessed": same_account,
                "success_line": success.line_number,
                "window_minutes": self.window_minutes,
            },
        )
