"""Streaming parser for OpenSSH (sshd) authentication logs.

The parser reads a file line by line through a generator, so memory usage is
independent of the file size. Every line is classified as *recognised*,
*ignored* (valid syslog but not a relevant SSH event) or a *parse error*
(malformed header or timestamp). Malformed input never raises.

Classic syslog timestamps (``Dec 10 06:55:46``) carry no year. The year is an
explicit parser argument (default :data:`DEFAULT_LOG_YEAR`) and the parser
increments it automatically when the log wraps from December to January.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from collections.abc import Iterable, Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

from core.enums import EventType
from core.models import LogEntry, ParseStatistics

logger = logging.getLogger(__name__)

#: Year assumed for syslog timestamps without a year. 2024 is a leap year, so
#: a legitimate "Feb 29" entry is never rejected. Override it per analysis.
DEFAULT_LOG_YEAR = 2024
MIN_YEAR = 1970
MAX_YEAR = 2100

_MONTHS = {
    name: index
    for index, name in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), start=1
    )
}

_IP = r"(?P<ip>[0-9A-Fa-f:.]+)"
_PORT = r"(?: port (?P<port>\d+))?"

SYSLOG_HEADER = re.compile(
    r"^(?P<month>[A-Za-z]{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{1,2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<process>[A-Za-z0-9_.\-/]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<message>.*)$"
)
ISO_HEADER = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<process>[A-Za-z0-9_.\-/]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<message>.*)$"
)
SSH_PROCESS = re.compile(r"^sshd(?:-session|-auth)?$")

REPEATED = re.compile(r"^message repeated (?P<count>\d+) times: \[\s*(?P<inner>.+?)\s*\]\s*$")
FAILED = re.compile(rf"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>.*?) from {_IP}{_PORT}")
ACCEPTED = re.compile(rf"^Accepted (?P<method>\S+) for (?P<user>\S+) from {_IP}{_PORT}")
INVALID_USER = re.compile(rf"^(?:Invalid|Illegal) user (?P<user>.*?) from {_IP}{_PORT}\s*$")
PAM_FAILURE = re.compile(
    r"^(?:pam_unix\(sshd:auth\): authentication failure|PAM \d+ more authentication failures?);"
    r".*?\brhost=(?P<rhost>\S*)(?:\s+user=(?P<user>\S+))?"
)
TOO_MANY = re.compile(
    r"^(?:Disconnecting:? Too many authentication failures(?: for (?:invalid user )?(?P<user>\S+))?"
    rf"|error: maximum authentication attempts exceeded for (?:invalid user )?(?P<user2>\S+) from {_IP}{_PORT})"
)
BREAK_IN = re.compile(
    rf"^(?:reverse mapping checking getaddrinfo for (?P<rhost>\S+) \[{_IP}\] failed"
    r"|Address (?P<ip2>[0-9A-Fa-f:.]+) maps to (?P<rhost2>\S+), but this does not map back)"
)
CONNECTION_CLOSED = re.compile(
    rf"^Connection (?:closed|reset) by (?:(?:invalid |authenticating )?user (?P<user>\S+) )?{_IP}{_PORT}"
)
DISCONNECT = re.compile(
    rf"^(?:(?:error: )?Received disconnect from {_IP}{_PORT}:"
    r"|Disconnected from (?:(?:invalid |authenticating )?user (?P<user>\S+) )?"
    r"(?P<ip2>[0-9A-Fa-f:.]+)(?: port (?P<port2>\d+))?)"
)
NO_IDENT = re.compile(rf"^Did not receive identification string from {_IP}{_PORT}")
SESSION = re.compile(r"^pam_unix\(sshd:session\): session (?P<action>opened|closed) for user (?P<user>\S+)")

_FAILED_METHODS = {"password": EventType.FAILED_PASSWORD, "publickey": EventType.FAILED_PUBLICKEY}
_ACCEPTED_METHODS = {"password": EventType.ACCEPTED_PASSWORD, "publickey": EventType.ACCEPTED_PUBLICKEY}


class LogParseError(ValueError):
    """Raised internally for a malformed line; always caught and counted."""


def normalize_ip(candidate: str | None) -> str | None:
    """Return ``candidate`` as a canonical IP string, or None if it is not an IP."""
    if not candidate:
        return None
    try:
        return str(ipaddress.ip_address(candidate.strip()))
    except ValueError:
        return None


def iter_lines(path: Path, encoding: str = "utf-8") -> Iterator[str]:
    """Yield the lines of ``path`` lazily, replacing undecodable bytes."""
    with path.open("r", encoding=encoding, errors="replace", newline="") as handle:
        yield from handle


class LogParser:
    """Convert raw sshd log lines into :class:`LogEntry` objects.

    Args:
        year: Year applied to syslog timestamps that do not include one.
        handle_year_rollover: Increment the year when the month wraps from
            late in the year to early in the year (e.g. Dec -> Jan).
        expand_repeats: Expand ``message repeated N times: [...]`` into N
            events so repeated failures are counted correctly.
        max_repeat: Upper bound for a single repeat expansion (defensive limit).
    """

    def __init__(
        self,
        year: int = DEFAULT_LOG_YEAR,
        *,
        handle_year_rollover: bool = True,
        expand_repeats: bool = True,
        max_repeat: int = 10_000,
    ) -> None:
        if not isinstance(year, int) or not MIN_YEAR <= year <= MAX_YEAR:
            raise ValueError(f"year must be an integer between {MIN_YEAR} and {MAX_YEAR}")
        if max_repeat < 1:
            raise ValueError("max_repeat must be >= 1")
        self.base_year = year
        self.handle_year_rollover = handle_year_rollover
        self.expand_repeats = expand_repeats
        self.max_repeat = max_repeat
        self.stats = ParseStatistics()
        self._current_year = year
        self._last_month: int | None = None
        self._line_counter = 0

    def reset(self) -> None:
        """Reset statistics and year-rollover state."""
        self.stats = ParseStatistics()
        self._current_year = self.base_year
        self._last_month = None
        self._line_counter = 0

    # ------------------------------------------------------------------ API
    def parse_file(self, path: str | Path, encoding: str = "utf-8") -> Iterator[LogEntry]:
        """Stream entries from a log file without loading it into memory."""
        file_path = Path(path)
        logger.info("Parsing %s (year=%d)", file_path.name, self.base_year)
        yield from self.parse_lines(iter_lines(file_path, encoding))
        logger.info(
            "Parsed %d lines: %d recognised, %d ignored, %d errors",
            self.stats.total_lines,
            self.stats.recognized_lines,
            self.stats.ignored_lines,
            self.stats.parse_errors,
        )

    def parse_lines(self, lines: Iterable[str]) -> Iterator[LogEntry]:
        """Stream entries from any iterable of raw lines.

        Line numbers continue across calls, which lets the file monitor feed
        appended lines incrementally into the same parser.
        """
        for raw in lines:
            self._line_counter += 1
            yield from self.parse_line(raw, self._line_counter)

    def parse_line(self, raw: str, line_number: int) -> list[LogEntry]:
        """Parse one line and update statistics. Never raises on bad input."""
        self.stats.total_lines += 1
        line = raw.rstrip("\r\n")
        if not line.strip() or line.lstrip().startswith("#"):
            self.stats.ignored_lines += 1
            return []
        try:
            entries = self._parse(line, line_number)
        except LogParseError as exc:
            self.stats.record_error(line_number, str(exc))
            return []
        except Exception as exc:  # defensive: never crash on hostile input
            logger.debug("Unexpected parse failure on line %d", line_number, exc_info=True)
            self.stats.record_error(line_number, f"unexpected error: {type(exc).__name__}")
            return []
        if not entries:
            self.stats.ignored_lines += 1
            return []
        self.stats.recognized_lines += 1
        for entry in entries:
            self.stats.record_event(entry)
        return entries

    # ------------------------------------------------------------ internals
    def _parse(self, line: str, line_number: int) -> list[LogEntry]:
        header = SYSLOG_HEADER.match(line)
        if header:
            timestamp = self._syslog_timestamp(header["month"], header["day"], header["time"])
        else:
            header = ISO_HEADER.match(line)
            if not header:
                raise LogParseError("line does not match a syslog header")
            timestamp = self._iso_timestamp(header["iso"])

        process = header["process"]
        if not SSH_PROCESS.match(process):
            return []
        pid = int(header["pid"]) if header["pid"] else None
        common: dict[str, Any] = {
            "timestamp": timestamp,
            "raw_line": line,
            "line_number": line_number,
            "hostname": header["host"],
            "process": process,
            "pid": pid,
        }
        message = header["message"].strip()

        repeat = 1
        repeated = REPEATED.match(message)
        is_repeat = False
        if repeated:
            message = repeated["inner"]
            is_repeat = True
            if self.expand_repeats:
                repeat = min(int(repeated["count"]), self.max_repeat)

        classified = classify_message(message)
        if classified is None:
            return []
        event_type, fields = classified
        entry = LogEntry(event_type=event_type, is_repeat=is_repeat, **common, **fields)
        return [entry] * repeat

    def _syslog_timestamp(self, month_name: str, day: str, time_part: str) -> datetime:
        month = _MONTHS.get(month_name.capitalize())
        if month is None:
            raise LogParseError(f"malformed timestamp: unknown month {month_name!r}")
        if self.handle_year_rollover and self._last_month is not None and self._last_month - month >= 6:
            self._current_year += 1
            logger.info("Year rollover detected; now assuming year %d", self._current_year)
        try:
            hour, minute, second = (int(part) for part in time_part.split(":"))
            stamp = datetime(self._current_year, month, int(day), hour, minute, second)
        except ValueError as exc:
            raise LogParseError(f"malformed timestamp: {exc}") from exc
        self._last_month = month
        return stamp

    @staticmethod
    def _iso_timestamp(value: str) -> datetime:
        try:
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise LogParseError(f"malformed ISO timestamp: {exc}") from exc
        if stamp.tzinfo is not None:
            stamp = stamp.astimezone().replace(tzinfo=None)
        return stamp


def classify_message(message: str) -> tuple[EventType, dict[str, Any]] | None:
    """Map an sshd message body to an :class:`EventType` and extracted fields.

    Returns None for messages that are not relevant SSH authentication events.
    """
    if match := FAILED.match(message):
        method = match["method"]
        invalid = bool(match["invalid"])
        if invalid and method == "password":
            event = EventType.FAILED_PASSWORD_INVALID_USER
        else:
            event = _FAILED_METHODS.get(method, EventType.FAILED_OTHER)
        return event, _fields(match, auth_method=method, invalid_user=invalid)
    if match := ACCEPTED.match(message):
        method = match["method"]
        return _ACCEPTED_METHODS.get(method, EventType.ACCEPTED_OTHER), _fields(match, auth_method=method)
    if match := INVALID_USER.match(message):
        return EventType.INVALID_USER, _fields(match, invalid_user=True)
    if match := PAM_FAILURE.match(message):
        return EventType.PAM_AUTH_FAILURE, {
            "source_ip": normalize_ip(match["rhost"]),
            "username": match["user"] or None,
        }
    if match := TOO_MANY.match(message):
        return EventType.TOO_MANY_FAILURES, {
            "username": match["user"] or match["user2"] or None,
            "source_ip": normalize_ip(match["ip"]),
            "port": _int(match["port"]),
        }
    if match := BREAK_IN.match(message):
        return EventType.BREAK_IN_ATTEMPT, {"source_ip": normalize_ip(match["ip"] or match["ip2"])}
    if match := CONNECTION_CLOSED.match(message):
        return EventType.CONNECTION_CLOSED, _fields(match)
    if match := DISCONNECT.match(message):
        return EventType.DISCONNECT, {
            "source_ip": normalize_ip(match["ip"] or match["ip2"]),
            "port": _int(match["port"] or match["port2"]),
            "username": match["user"] or None,
        }
    if match := NO_IDENT.match(message):
        return EventType.NO_IDENTIFICATION, _fields(match)
    if match := SESSION.match(message):
        event = EventType.SESSION_OPENED if match["action"] == "opened" else EventType.SESSION_CLOSED
        return event, {"username": match["user"]}
    return None


def _fields(match: re.Match[str], **extra: Any) -> dict[str, Any]:
    groups = match.groupdict()
    user = groups.get("user")
    fields: dict[str, Any] = {
        "source_ip": normalize_ip(groups.get("ip")),
        "port": _int(groups.get("port")),
        "username": user.strip() if user and user.strip() else None,
    }
    fields.update(extra)
    return fields


def _int(value: str | None) -> int | None:
    return int(value) if value else None
