"""Generate a SYNTHETIC sshd log fixture for demos and tests.

The output is NOT the Loghub SSH_2k.log dataset. It reproduces the same
syslog/sshd line formats with fabricated events. Attacker addresses come from
the RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) and legitimate users from RFC 1918 space, so no real host is
referenced. Generation is deterministic (fixed seed).

Usage:
    python scripts/generate_synthetic_log.py [--output data/sample_synthetic_ssh.log]
"""

from __future__ import annotations

import argparse
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOST = "sentinel-lab"
DICTIONARY = [
    "admin",
    "test",
    "oracle",
    "guest",
    "user",
    "ubuntu",
    "postgres",
    "ftpuser",
    "git",
    "support",
    "pi",
    "deploy",
    "jenkins",
    "mysql",
    "nagios",
    "tomcat",
    "www",
    "backup",
    "dev",
    "operator",
]
LEGIT_USERS = ["alice", "bob", "carol", "deploy"]

# Use a dedicated RNG; this is test-data generation, not cryptography.
rng = random.Random(20240310)  # nosec B311


class LogWriter:
    """Accumulate (timestamp, message) pairs and render sorted syslog lines."""

    def __init__(self) -> None:
        self.events: list[tuple[datetime, int, str]] = []
        self.pid = 24000

    def next_pid(self) -> int:
        self.pid += rng.randint(1, 7)
        return self.pid

    def add(self, when: datetime, pid: int, message: str) -> None:
        self.events.append((when, pid, message))

    def render(self) -> list[str]:
        lines = []
        for when, pid, message in sorted(self.events, key=lambda e: (e[0], e[1])):
            stamp = f"{when:%b} {when.day:>2} {when:%H:%M:%S}"
            lines.append(f"{stamp} {HOST} sshd[{pid}]: {message}")
        return lines


def failed(w: LogWriter, t: datetime, ip: str, user: str, invalid: bool) -> None:
    pid = w.next_pid()
    port = rng.randint(30000, 65000)
    if invalid:
        w.add(t, pid, f"Invalid user {user} from {ip}")
        w.add(t, pid, f"input_userauth_request: invalid user {user} [preauth]")
        w.add(t, pid, "pam_unix(sshd:auth): check pass; user unknown")
    w.add(
        t,
        pid,
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= "
        f"rhost={ip}" + ("" if invalid else f"  user={user}"),
    )
    t2 = t + timedelta(seconds=2)
    prefix = "invalid user " if invalid else ""
    w.add(t2, pid, f"Failed password for {prefix}{user} from {ip} port {port} ssh2")
    w.add(t2 + timedelta(seconds=1), pid, f"Connection closed by {ip} [preauth]")


def accepted(w: LogWriter, t: datetime, ip: str, user: str, method: str = "publickey") -> None:
    pid = w.next_pid()
    w.add(t, pid, f"Accepted {method} for {user} from {ip} port {rng.randint(30000, 65000)} ssh2")
    w.add(t, pid, f"pam_unix(sshd:session): session opened for user {user} by (uid=0)")
    w.add(t + timedelta(minutes=rng.randint(3, 90)), pid, f"pam_unix(sshd:session): session closed for user {user}")


def build() -> list[str]:
    w = LogWriter()
    start = datetime(2024, 3, 9, 0, 0, 0)

    # Legitimate administrative activity across two days.
    for day in range(2):
        for _ in range(14):
            t = start + timedelta(days=day, hours=rng.randint(7, 19), minutes=rng.randint(0, 59))
            user = rng.choice(LEGIT_USERS)
            ip = f"10.0.{rng.randint(1, 3)}.{rng.randint(10, 60)}"
            if rng.random() < 0.15:  # a typo before a successful login (benign)
                failed(w, t - timedelta(seconds=20), ip, user, invalid=False)
            accepted(w, t, ip, user, "publickey" if rng.random() < 0.8 else "password")

    # 1) Fast brute force on root (HIGH).
    t = start + timedelta(hours=3, minutes=12)
    for i in range(48):
        failed(w, t + timedelta(seconds=7 * i), "203.0.113.45", "root", invalid=False)
    w.add(
        t + timedelta(seconds=340),
        w.next_pid(),
        "message repeated 5 times: [ Failed password for root from 203.0.113.45 port 51122 ssh2]",
    )
    w.add(
        t + timedelta(seconds=345), w.next_pid(), "Disconnecting: Too many authentication failures for root [preauth]"
    )

    # 2) Username enumeration / dictionary attack (HIGH enumeration + brute force).
    t = start + timedelta(hours=9, minutes=40)
    for i, user in enumerate(DICTIONARY):
        failed(w, t + timedelta(seconds=25 * i), "198.51.100.23", user, invalid=True)
    w.add(
        t,
        w.next_pid(),
        "reverse mapping checking getaddrinfo for scan.example.invalid [198.51.100.23] "
        "failed - POSSIBLE BREAK-IN ATTEMPT!",
    )

    # 3) Successful compromise after failures (CRITICAL).
    t = start + timedelta(days=1, hours=2, minutes=5)
    for i, user in enumerate(["admin", "admin", "admin", "backup", "admin", "admin", "admin", "admin"]):
        failed(w, t + timedelta(seconds=40 * i), "192.0.2.77", user, invalid=False)
    accepted(w, t + timedelta(minutes=6), "192.0.2.77", "admin", "password")

    # 4) Low-and-slow attacker (below the window threshold; false-negative demo).
    t = start + timedelta(hours=1)
    for i in range(12):
        failed(w, t + timedelta(minutes=17 * i), "203.0.113.9", "root", invalid=False)

    # 5) Small enumeration (LOW) and assorted noise from documentation ranges.
    t = start + timedelta(days=1, hours=14)
    for i, user in enumerate(["oracle", "test", "guest", "ftp", "web"]):
        failed(w, t + timedelta(minutes=13 * i), "198.51.100.88", user, invalid=True)
    for _ in range(30):
        ip = f"192.0.2.{rng.randint(100, 200)}"
        when = start + timedelta(hours=rng.randint(0, 47), minutes=rng.randint(0, 59))
        choice = rng.random()
        if choice < 0.4:
            w.add(when, w.next_pid(), f"Did not receive identification string from {ip}")
        elif choice < 0.7:
            w.add(when, w.next_pid(), f"Received disconnect from {ip}: 11: Bye Bye [preauth]")
        else:
            failed(w, when, ip, rng.choice(DICTIONARY), invalid=rng.random() < 0.6)

    lines = [
        "# SYNTHETIC TEST FIXTURE - generated by scripts/generate_synthetic_log.py",
        "# NOT the Loghub SSH_2k.log dataset. Fabricated events; RFC 5737 / RFC 1918 addresses only.",
    ]
    lines += w.render()
    # Irrelevant and malformed lines exercise the parser's error handling.
    lines.insert(40, f"Mar  9 03:00:01 {HOST} CRON[1201]: pam_unix(cron:session): session opened for user root")
    lines.insert(80, "this line is not a syslog record")
    lines.insert(120, f"Mar 32 25:61:00 {HOST} sshd[9999]: Failed password for root from 203.0.113.1 port 1 ssh2")
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, default=ROOT / "data" / "sample_synthetic_ssh.log")
    args = parser.parse_args(argv)
    lines = build()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    sys.stdout.write(f"Wrote {len(lines)} synthetic lines to {args.output}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
