"""Abstract detector interface and shared helpers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence

from core.enums import RuleType
from core.models import Alert, LogEntry


class Detector(ABC):
    """Base class for every detection rule.

    Subclasses implement :meth:`detect`, which must be a pure function of its
    input: no I/O, no global state, no dependency on the user interface.
    """

    rule: RuleType
    name: str = "detector"

    @abstractmethod
    def detect(self, entries: Sequence[LogEntry]) -> list[Alert]:
        """Analyse ``entries`` and return the alerts raised by this rule."""

    def describe(self) -> dict[str, object]:
        """Return the detector's name and configuration (for reports)."""
        return {"name": self.name, "rule": self.rule.value}

    def __repr__(self) -> str:
        params = ", ".join(f"{k}={v}" for k, v in self.describe().items() if k not in {"name", "rule"})
        return f"{type(self).__name__}({params})"


def group_by_ip(entries: Iterable[LogEntry], predicate: Callable[[LogEntry], bool]) -> dict[str, list[LogEntry]]:
    """Group matching entries by source IP, each group sorted chronologically."""
    groups: dict[str, list[LogEntry]] = defaultdict(list)
    for entry in entries:
        if entry.source_ip and predicate(entry):
            groups[entry.source_ip].append(entry)
    for events in groups.values():
        events.sort(key=lambda e: (e.timestamp, e.line_number))
    return dict(groups)


def distinct_usernames(entries: Iterable[LogEntry]) -> tuple[str, ...]:
    """Return distinct usernames in first-seen order."""
    seen: dict[str, None] = {}
    for entry in entries:
        if entry.username:
            seen.setdefault(entry.username, None)
    return tuple(seen)


def require_positive_int(name: str, value: object, minimum: int = 1) -> int:
    """Validate detector parameters."""
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}")
    return value


def format_users(usernames: Sequence[str], limit: int = 6) -> str:
    """Compact, human-readable username list."""
    if not usernames:
        return "n/a"
    shown = ", ".join(usernames[:limit])
    return shown if len(usernames) <= limit else f"{shown} (+{len(usernames) - limit} more)"
