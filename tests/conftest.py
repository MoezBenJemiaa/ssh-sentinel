"""Shared pytest fixtures and helpers (all data here is synthetic)."""

from __future__ import annotations

import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.enums import EventType  # noqa: E402
from core.models import LogEntry  # noqa: E402

BASE = datetime(2024, 12, 10, 6, 0, 0)

# Representative lines in the Loghub SSH_2k format (synthetic values, RFC 5737 IPs).
SAMPLE_LINES = {
    EventType.FAILED_PASSWORD: "Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for root from 203.0.113.5 port 38926 ssh2",
    EventType.FAILED_PASSWORD_INVALID_USER: (
        "Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for invalid user webmaster from 203.0.113.5 port 38926 ssh2"
    ),
    EventType.FAILED_PUBLICKEY: "Dec 10 07:00:00 LabSZ sshd[24201]: Failed publickey for git from 198.51.100.7 port 4022 ssh2",
    EventType.FAILED_OTHER: "Dec 10 07:00:01 LabSZ sshd[24201]: Failed none for invalid user x from 198.51.100.7 port 4022 ssh2",
    EventType.ACCEPTED_PASSWORD: "Dec 10 09:12:35 LabSZ sshd[24492]: Accepted password for curi from 192.0.2.215 port 52558 ssh2",
    EventType.ACCEPTED_PUBLICKEY: (
        "Dec 10 09:13:00 LabSZ sshd[24493]: Accepted publickey for alice from 192.0.2.10 port 50000 ssh2: RSA SHA256:abc"
    ),
    EventType.ACCEPTED_OTHER: (
        "Dec 10 09:14:00 LabSZ sshd[24494]: Accepted keyboard-interactive/pam for bob from 192.0.2.11 port 50001 ssh2"
    ),
    EventType.INVALID_USER: "Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster from 203.0.113.5",
    EventType.PAM_AUTH_FAILURE: (
        "Dec 10 07:11:42 LabSZ sshd[24224]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 "
        "tty=ssh ruser= rhost=203.0.113.9  user=root"
    ),
    EventType.TOO_MANY_FAILURES: "Dec 10 10:55:44 LabSZ sshd[24910]: Disconnecting: Too many authentication failures for root [preauth]",
    EventType.BREAK_IN_ATTEMPT: (
        "Dec 10 06:55:46 LabSZ sshd[24200]: reverse mapping checking getaddrinfo for ns.example.invalid "
        "[203.0.113.5] failed - POSSIBLE BREAK-IN ATTEMPT!"
    ),
    EventType.CONNECTION_CLOSED: "Dec 10 06:55:48 LabSZ sshd[24200]: Connection closed by 203.0.113.5 [preauth]",
    EventType.DISCONNECT: "Dec 10 07:13:31 LabSZ sshd[24227]: Received disconnect from 203.0.113.9: 11: Bye Bye [preauth]",
    EventType.NO_IDENTIFICATION: "Dec 10 07:20:00 LabSZ sshd[24300]: Did not receive identification string from 198.51.100.1",
    EventType.SESSION_OPENED: "Dec 10 09:12:35 LabSZ sshd[24492]: pam_unix(sshd:session): session opened for user curi by (uid=0)",
    EventType.SESSION_CLOSED: "Dec 10 09:20:00 LabSZ sshd[24492]: pam_unix(sshd:session): session closed for user curi",
}


def make_entry(
    minutes: float,
    event: EventType = EventType.FAILED_PASSWORD,
    ip: str = "203.0.113.5",
    user: str | None = "root",
    line: int = 0,
    invalid: bool = False,
) -> LogEntry:
    """Build a LogEntry ``minutes`` after BASE."""
    return LogEntry(
        timestamp=BASE + timedelta(minutes=minutes),
        event_type=event,
        raw_line=f"synthetic line {line}",
        line_number=line,
        source_ip=ip,
        username=user,
        auth_method="password",
        invalid_user=invalid,
    )


def failures(
    count: int, spacing_min: float, ip: str = "203.0.113.5", start: float = 0.0, users: list[str] | None = None
) -> list[LogEntry]:
    """``count`` failed password events ``spacing_min`` minutes apart."""
    return [
        make_entry(start + i * spacing_min, ip=ip, user=(users[i % len(users)] if users else "root"), line=i)
        for i in range(count)
    ]


@pytest.fixture
def synthetic_log(tmp_path: Path) -> Path:
    """A small synthetic log file containing an attack, a compromise and noise."""
    lines = ["# SYNTHETIC TEST FIXTURE"]
    for i in range(6):
        lines.append(
            f"Dec 10 06:0{i}:00 host sshd[{100 + i}]: Failed password for root from 203.0.113.5 port {4000 + i} ssh2"
        )
    lines.append("Dec 10 06:07:00 host sshd[200]: Accepted password for root from 203.0.113.5 port 4100 ssh2")
    for i, user in enumerate(["a", "b", "c", "d", "e"]):
        lines.append(f"Dec 10 08:0{i}:00 host sshd[{300 + i}]: Invalid user {user} from 198.51.100.4")
    lines.append("Dec 10 09:00:00 host CRON[1]: pam_unix(cron:session): session opened for user root")
    lines.append("garbage line")
    path = tmp_path / "synthetic.log"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path
