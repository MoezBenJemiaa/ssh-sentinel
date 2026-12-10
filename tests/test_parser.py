"""Tests for core.parser."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest

from core.enums import EventType
from core.parser import DEFAULT_LOG_YEAR, LogParser, classify_message, normalize_ip
from tests.conftest import SAMPLE_LINES


@pytest.mark.parametrize("event_type", list(SAMPLE_LINES))
def test_every_supported_event_type(event_type: EventType) -> None:
    parser = LogParser(year=2024)
    entries = parser.parse_line(SAMPLE_LINES[event_type], 1)
    assert len(entries) == 1
    assert entries[0].event_type is event_type
    assert parser.stats.recognized_lines == 1


def test_failed_password_fields() -> None:
    entry = LogParser().parse_line(SAMPLE_LINES[EventType.FAILED_PASSWORD], 7)[0]
    assert entry.timestamp == datetime(DEFAULT_LOG_YEAR, 12, 10, 6, 55, 48)
    assert entry.source_ip == "203.0.113.5"
    assert entry.username == "root"
    assert entry.port == 38926
    assert entry.pid == 24200
    assert entry.hostname == "LabSZ"
    assert entry.auth_method == "password"
    assert entry.line_number == 7
    assert entry.raw_line == SAMPLE_LINES[EventType.FAILED_PASSWORD]
    assert entry.is_failure and entry.is_auth_attempt and not entry.is_success
    assert not entry.invalid_user


def test_invalid_user_failure_is_flagged() -> None:
    entry = LogParser().parse_line(SAMPLE_LINES[EventType.FAILED_PASSWORD_INVALID_USER], 1)[0]
    assert entry.invalid_user
    assert entry.username == "webmaster"


def test_accepted_is_success() -> None:
    entry = LogParser().parse_line(SAMPLE_LINES[EventType.ACCEPTED_PASSWORD], 1)[0]
    assert entry.is_success and entry.username == "curi" and entry.source_ip == "192.0.2.215"


def test_pam_failure_extracts_rhost_and_user() -> None:
    entry = LogParser().parse_line(SAMPLE_LINES[EventType.PAM_AUTH_FAILURE], 1)[0]
    assert entry.source_ip == "203.0.113.9"
    assert entry.username == "root"
    assert not entry.is_auth_attempt  # informational, not double-counted


def test_pam_failure_with_hostname_rhost_has_no_ip() -> None:
    line = (
        "Dec 10 07:11:42 LabSZ sshd[1]: pam_unix(sshd:auth): authentication failure; logname= uid=0 "
        "euid=0 tty=ssh ruser= rhost=5.36.59.76.dynamic-dsl-ip.example.invalid"
    )
    entry = LogParser().parse_line(line, 1)[0]
    assert entry.source_ip is None


def test_message_repeated_expands_into_n_events() -> None:
    parser = LogParser()
    line = "Dec 10 07:27:50 LabSZ sshd[24237]: message repeated 5 times: [ Failed password for root from 203.0.113.3 port 47068 ssh2]"
    entries = parser.parse_line(line, 1)
    assert len(entries) == 5
    assert all(e.is_repeat and e.is_failure for e in entries)
    assert parser.stats.recognized_lines == 1
    assert parser.stats.events_emitted == 5


def test_message_repeated_without_expansion() -> None:
    line = "Dec 10 07:27:50 LabSZ sshd[1]: message repeated 5 times: [ Failed password for root from 203.0.113.3 port 1 ssh2]"
    assert len(LogParser(expand_repeats=False).parse_line(line, 1)) == 1


@pytest.mark.parametrize(
    "line",
    [
        "",
        "   ",
        "# comment",
        "Dec 10 09:00:00 host CRON[1]: pam_unix(cron:session): session opened for user root",
        "Dec 10 09:00:00 host sshd[1]: Server listening on 0.0.0.0 port 22.",
        "Dec 10 09:00:00 host sshd[1]: input_userauth_request: invalid user x [preauth]",
    ],
)
def test_irrelevant_lines_are_ignored(line: str) -> None:
    parser = LogParser()
    assert parser.parse_line(line, 1) == []
    assert parser.stats.ignored_lines == 1
    assert parser.stats.parse_errors == 0


@pytest.mark.parametrize(
    "line",
    [
        "complete garbage",
        "Foo 10 06:55:48 LabSZ sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2",
        "Dec 32 06:55:48 LabSZ sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2",
        "Dec 10 25:61:00 LabSZ sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2",
        "2024-13-45T10:00:00 host sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2",
    ],
)
def test_malformed_lines_count_as_errors(line: str) -> None:
    parser = LogParser()
    assert parser.parse_line(line, 3) == []
    assert parser.stats.parse_errors == 1
    assert parser.stats.error_samples[0][0] == 3


def test_feb_29_depends_on_year() -> None:
    line = "Feb 29 10:00:00 host sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2"
    assert LogParser(year=2024).parse_line(line, 1)[0].timestamp.day == 29
    parser = LogParser(year=2023)
    assert parser.parse_line(line, 1) == []
    assert parser.stats.parse_errors == 1


def test_missing_year_uses_configured_year() -> None:
    entry = LogParser(year=2019).parse_line(SAMPLE_LINES[EventType.INVALID_USER], 1)[0]
    assert entry.timestamp.year == 2019


def test_year_rollover_december_to_january() -> None:
    parser = LogParser(year=2023)
    lines = [
        "Dec 31 23:59:59 h sshd[1]: Invalid user a from 203.0.113.1",
        "Jan  1 00:00:01 h sshd[2]: Invalid user b from 203.0.113.1",
    ]
    entries = list(parser.parse_lines(lines))
    assert [e.timestamp.year for e in entries] == [2023, 2024]


def test_year_rollover_can_be_disabled() -> None:
    parser = LogParser(year=2023, handle_year_rollover=False)
    lines = [
        "Dec 31 23:59:59 h sshd[1]: Invalid user a from 203.0.113.1",
        "Jan  1 00:00:01 h sshd[2]: Invalid user b from 203.0.113.1",
    ]
    assert {e.timestamp.year for e in parser.parse_lines(lines)} == {2023}


def test_iso_timestamps_supported() -> None:
    line = "2024-03-01T10:00:00 host sshd[5]: Failed password for root from 203.0.113.5 port 1 ssh2"
    entry = LogParser().parse_line(line, 1)[0]
    assert entry.timestamp == datetime(2024, 3, 1, 10, 0, 0)


def test_iso_timestamp_with_timezone_is_made_naive() -> None:
    line = "2024-03-01T10:00:00+00:00 host sshd[5]: Accepted publickey for a from 192.0.2.1 port 1 ssh2"
    assert LogParser().parse_line(line, 1)[0].timestamp.tzinfo is None


def test_sshd_session_process_is_recognised() -> None:
    line = "Dec 10 06:55:48 h sshd-session[9]: Failed password for root from 203.0.113.5 port 1 ssh2"
    assert LogParser().parse_line(line, 1)[0].process == "sshd-session"


def test_parsing_counters_on_file(synthetic_log: Path) -> None:
    parser = LogParser()
    entries = list(parser.parse_file(synthetic_log))
    s = parser.stats
    assert s.total_lines == 15
    assert s.recognized_lines == 12
    assert s.ignored_lines == 2  # comment + CRON
    assert s.parse_errors == 1  # garbage line
    assert s.total_lines == s.recognized_lines + s.ignored_lines + s.parse_errors
    assert len(entries) == s.events_emitted == 12
    assert s.event_counts["failed_password"] == 6
    assert s.first_timestamp is not None and s.last_timestamp is not None
    assert 0 < s.recognition_rate <= 100
    assert s.to_dict()["parse_errors"] == 1


def test_parse_file_is_a_generator(synthetic_log: Path) -> None:
    gen = LogParser().parse_file(synthetic_log)
    assert iter(gen) is gen
    assert next(gen).event_type is EventType.FAILED_PASSWORD


def test_line_numbers_continue_across_calls() -> None:
    parser = LogParser()
    first = list(parser.parse_lines([SAMPLE_LINES[EventType.INVALID_USER]]))
    second = list(parser.parse_lines([SAMPLE_LINES[EventType.INVALID_USER]]))
    assert (first[0].line_number, second[0].line_number) == (1, 2)


def test_reset_clears_state() -> None:
    parser = LogParser()
    parser.parse_line("garbage", 1)
    parser.reset()
    assert parser.stats.total_lines == 0


def test_undecodable_bytes_do_not_crash(tmp_path: Path) -> None:
    path = tmp_path / "bad.log"
    path.write_bytes(b"Dec 10 06:55:46 h sshd[1]: Invalid user \xff\xfe from 203.0.113.5\n\x00\x01\x02\n")
    parser = LogParser()
    entries = list(parser.parse_file(path))
    assert len(entries) == 1
    assert parser.stats.parse_errors == 1


@pytest.mark.parametrize("year", [1969, 2101, "2024"])
def test_invalid_year_rejected(year: object) -> None:
    with pytest.raises(ValueError):
        LogParser(year=year)  # type: ignore[arg-type]


def test_invalid_max_repeat_rejected() -> None:
    with pytest.raises(ValueError):
        LogParser(max_repeat=0)


def test_normalize_ip() -> None:
    assert normalize_ip("203.0.113.5") == "203.0.113.5"
    assert normalize_ip("2001:db8::1") == "2001:db8::1"
    assert normalize_ip("not-an-ip") is None
    assert normalize_ip(None) is None


def test_classify_unknown_message() -> None:
    assert classify_message("Server listening on :: port 22.") is None


def test_ipv6_source() -> None:
    line = "Dec 10 06:55:48 h sshd[1]: Failed password for root from 2001:db8::5 port 22 ssh2"
    assert LogParser().parse_line(line, 1)[0].source_ip == "2001:db8::5"


def test_entry_to_dict_is_serialisable() -> None:
    import json

    entry = LogParser().parse_line(SAMPLE_LINES[EventType.ACCEPTED_PUBLICKEY], 1)[0]
    assert json.loads(json.dumps(entry.to_dict()))["event_type"] == "accepted_publickey"
