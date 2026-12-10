"""Enumerations shared by every layer of SSH Sentinel."""

from __future__ import annotations

from enum import StrEnum


class EventType(StrEnum):
    """Normalised SSH authentication event categories recognised by the parser."""

    FAILED_PASSWORD = "failed_password"
    FAILED_PASSWORD_INVALID_USER = "failed_password_invalid_user"
    FAILED_PUBLICKEY = "failed_publickey"
    FAILED_OTHER = "failed_other"
    ACCEPTED_PASSWORD = "accepted_password"
    ACCEPTED_PUBLICKEY = "accepted_publickey"
    ACCEPTED_OTHER = "accepted_other"
    INVALID_USER = "invalid_user"
    PAM_AUTH_FAILURE = "pam_auth_failure"
    TOO_MANY_FAILURES = "too_many_failures"
    BREAK_IN_ATTEMPT = "break_in_attempt"
    CONNECTION_CLOSED = "connection_closed"
    DISCONNECT = "disconnect"
    NO_IDENTIFICATION = "no_identification"
    SESSION_OPENED = "session_opened"
    SESSION_CLOSED = "session_closed"

    @property
    def label(self) -> str:
        """Human-readable label for dashboards and reports."""
        return _EVENT_LABELS[self]

    @property
    def is_failure(self) -> bool:
        """True for a failed authentication attempt (one attempt per event)."""
        return self in _FAILURE_EVENTS

    @property
    def is_success(self) -> bool:
        """True for a successful authentication."""
        return self in _SUCCESS_EVENTS

    @property
    def is_auth_attempt(self) -> bool:
        """True for events that represent one authentication attempt."""
        return self.is_failure or self.is_success


_FAILURE_EVENTS = frozenset(
    {
        EventType.FAILED_PASSWORD,
        EventType.FAILED_PASSWORD_INVALID_USER,
        EventType.FAILED_PUBLICKEY,
        EventType.FAILED_OTHER,
    }
)
_SUCCESS_EVENTS = frozenset({EventType.ACCEPTED_PASSWORD, EventType.ACCEPTED_PUBLICKEY, EventType.ACCEPTED_OTHER})
_EVENT_LABELS: dict[EventType, str] = {
    EventType.FAILED_PASSWORD: "Failed password",
    EventType.FAILED_PASSWORD_INVALID_USER: "Failed password (invalid user)",
    EventType.FAILED_PUBLICKEY: "Failed public key",
    EventType.FAILED_OTHER: "Failed (other method)",
    EventType.ACCEPTED_PASSWORD: "Accepted password",
    EventType.ACCEPTED_PUBLICKEY: "Accepted public key",
    EventType.ACCEPTED_OTHER: "Accepted (other method)",
    EventType.INVALID_USER: "Invalid user",
    EventType.PAM_AUTH_FAILURE: "PAM authentication failure",
    EventType.TOO_MANY_FAILURES: "Too many authentication failures",
    EventType.BREAK_IN_ATTEMPT: "Possible break-in (reverse DNS mismatch)",
    EventType.CONNECTION_CLOSED: "Connection closed",
    EventType.DISCONNECT: "Disconnect",
    EventType.NO_IDENTIFICATION: "No identification string",
    EventType.SESSION_OPENED: "Session opened",
    EventType.SESSION_CLOSED: "Session closed",
}


class Severity(StrEnum):
    """Alert severity levels, ordered from least to most severe."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        """Numeric rank (1 = LOW ... 4 = CRITICAL) used for sorting."""
        return _SEVERITY_RANK[self]

    @property
    def color(self) -> str:
        """Hex colour used consistently in the dashboard, charts and reports."""
        return _SEVERITY_COLORS[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}
_SEVERITY_COLORS: dict[Severity, str] = {
    Severity.LOW: "#3b82f6",
    Severity.MEDIUM: "#eab308",
    Severity.HIGH: "#f97316",
    Severity.CRITICAL: "#ef4444",
}


class RuleType(StrEnum):
    """Detection rules that can raise alerts."""

    BRUTE_FORCE = "brute_force"
    USER_ENUMERATION = "user_enumeration"
    ACCOUNT_COMPROMISE = "account_compromise"
    ML_ANOMALY = "ml_anomaly"

    @property
    def label(self) -> str:
        """Human-readable rule name."""
        return _RULE_LABELS[self]

    @property
    def prefix(self) -> str:
        """Short prefix used when building alert identifiers."""
        return _RULE_PREFIXES[self]


_RULE_LABELS: dict[RuleType, str] = {
    RuleType.BRUTE_FORCE: "SSH Brute Force",
    RuleType.USER_ENUMERATION: "Username Enumeration",
    RuleType.ACCOUNT_COMPROMISE: "Potential Account Compromise",
    RuleType.ML_ANOMALY: "ML Behavioural Anomaly",
}
_RULE_PREFIXES: dict[RuleType, str] = {
    RuleType.BRUTE_FORCE: "BF",
    RuleType.USER_ENUMERATION: "UE",
    RuleType.ACCOUNT_COMPROMISE: "AC",
    RuleType.ML_ANOMALY: "ML",
}
