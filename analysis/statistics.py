"""pandas-based statistics over parsed SSH events."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any

import pandas as pd

from core.enums import EventType, Severity
from core.models import Alert, LogEntry, ParseStatistics

COLUMNS = [
    "timestamp",
    "event_type",
    "event_label",
    "source_ip",
    "username",
    "port",
    "pid",
    "hostname",
    "auth_method",
    "invalid_user",
    "is_failure",
    "is_success",
    "is_repeat",
    "line_number",
    "raw_line",
]
DAY_ORDER = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]


def entries_to_dataframe(entries: Sequence[LogEntry]) -> pd.DataFrame:
    """Convert entries into a typed DataFrame (one row per event)."""
    if not entries:
        frame = pd.DataFrame({col: pd.Series(dtype="object") for col in COLUMNS})
        frame["timestamp"] = pd.to_datetime(frame["timestamp"])
        for col in ("invalid_user", "is_failure", "is_success", "is_repeat"):
            frame[col] = frame[col].astype(bool)
        return frame
    records = [
        {
            "timestamp": e.timestamp,
            "event_type": e.event_type.value,
            "event_label": e.event_type.label,
            "source_ip": e.source_ip,
            "username": e.username,
            "port": e.port,
            "pid": e.pid,
            "hostname": e.hostname,
            "auth_method": e.auth_method,
            "invalid_user": e.invalid_user,
            "is_failure": e.is_failure,
            "is_success": e.is_success,
            "is_repeat": e.is_repeat,
            "line_number": e.line_number,
            "raw_line": e.raw_line,
        }
        for e in entries
    ]
    frame = pd.DataFrame.from_records(records, columns=COLUMNS)
    frame["timestamp"] = pd.to_datetime(frame["timestamp"])
    frame["port"] = frame["port"].astype("Int64")
    frame["pid"] = frame["pid"].astype("Int64")
    return frame


def _attempts(df: pd.DataFrame) -> pd.DataFrame:
    return df[df["is_failure"] | df["is_success"]]


def top_failed_ips(df: pd.DataFrame, n: int = 10) -> pd.DataFrame:
    """Top ``n`` source IPs by failed authentication attempts."""
    failed = df[df["is_failure"] & df["source_ip"].notna()]
    if failed.empty:
        return pd.DataFrame(columns=["source_ip", "failed_attempts", "distinct_users"])
    grouped = failed.groupby("source_ip").agg(
        failed_attempts=("event_type", "size"), distinct_users=("username", "nunique")
    )
    return grouped.sort_values(["failed_attempts", "distinct_users"], ascending=False).head(n).reset_index()


def top_usernames(df: pd.DataFrame, n: int = 10) -> pd.DataFrame:
    """Most targeted usernames among failed attempts and invalid-user notices."""
    mask = (df["is_failure"] | (df["event_type"] == EventType.INVALID_USER.value)) & df["username"].notna()
    subset = df[mask & ~((df["event_type"] == EventType.INVALID_USER.value) & _has_failed_twin(df))]
    if subset.empty:
        return pd.DataFrame(columns=["username", "attempts", "invalid", "source_ips"])
    grouped = subset.groupby("username").agg(
        attempts=("event_type", "size"), invalid=("invalid_user", "max"), source_ips=("source_ip", "nunique")
    )
    return grouped.sort_values("attempts", ascending=False).head(n).reset_index()


def _has_failed_twin(df: pd.DataFrame) -> pd.Series:
    """Mark Invalid-user notices whose PID also logged a failed password (avoid double counting)."""
    failed_pids = set(df.loc[df["is_failure"] & df["pid"].notna(), "pid"].tolist())
    return df["pid"].isin(failed_pids).fillna(False).astype(bool)


def hourly_distribution(df: pd.DataFrame) -> pd.DataFrame:
    """Failed and successful attempts per hour of day (0-23)."""
    attempts = _attempts(df)
    hours = pd.DataFrame({"hour": range(24)})
    if attempts.empty:
        return hours.assign(failed=0, successful=0)
    by_hour = (
        attempts.assign(hour=attempts["timestamp"].dt.hour)
        .groupby("hour")
        .agg(failed=("is_failure", "sum"), successful=("is_success", "sum"))
    )
    return hours.merge(by_hour, on="hour", how="left").fillna(0).astype(int)


def choose_frequency(df: pd.DataFrame) -> str:
    """Pick a sensible time-bucket size for the analysed time span."""
    if df.empty:
        return "1h"
    span = df["timestamp"].max() - df["timestamp"].min()
    hours = span.total_seconds() / 3600
    if hours <= 2:
        return "5min"
    if hours <= 12:
        return "15min"
    if hours <= 72:
        return "1h"
    if hours <= 24 * 30:
        return "6h"
    return "1D"


def activity_over_time(df: pd.DataFrame, freq: str | None = None) -> pd.DataFrame:
    """Failed / successful attempts per time bucket."""
    attempts = _attempts(df)
    if attempts.empty:
        return pd.DataFrame(columns=["timestamp", "failed", "successful"])
    bucket = freq or choose_frequency(df)
    series = attempts.set_index("timestamp").resample(bucket).agg({"is_failure": "sum", "is_success": "sum"})
    series = series.rename(columns={"is_failure": "failed", "is_success": "successful"}).astype(int)
    return series.reset_index()


def activity_heatmap(df: pd.DataFrame) -> pd.DataFrame:
    """Authentication attempts by day of week (rows) and hour (columns)."""
    attempts = _attempts(df)
    grid = pd.DataFrame(0, index=DAY_ORDER, columns=range(24))
    if attempts.empty:
        return grid
    counts = attempts.groupby([attempts["timestamp"].dt.day_name(), attempts["timestamp"].dt.hour]).size()
    for (day, hour), value in counts.items():
        grid.loc[day, hour] = int(value)
    return grid


def event_type_counts(df: pd.DataFrame) -> pd.DataFrame:
    """Number of events per event type."""
    if df.empty:
        return pd.DataFrame(columns=["event_label", "count"])
    return df.groupby("event_label").size().sort_values(ascending=False).rename("count").reset_index()


def invalid_vs_valid(df: pd.DataFrame) -> dict[str, int]:
    """Failed attempts split into existing vs non-existent usernames."""
    failed = df[df["is_failure"]]
    invalid = int(failed["invalid_user"].sum())
    return {"Valid username": int(len(failed) - invalid), "Invalid username": invalid}


def alerts_dataframe(alerts: Sequence[Alert]) -> pd.DataFrame:
    """Flatten alerts into a DataFrame for tables and exports."""
    cols = [
        "alert_id",
        "severity",
        "rule",
        "source_ip",
        "event_count",
        "start_time",
        "end_time",
        "usernames",
        "description",
        "recommended_action",
    ]
    if not alerts:
        return pd.DataFrame(columns=cols)
    return pd.DataFrame(
        [
            {
                "alert_id": a.alert_id,
                "severity": a.severity.value,
                "rule": a.rule.label,
                "source_ip": a.source_ip,
                "event_count": a.event_count,
                "start_time": a.start_time,
                "end_time": a.end_time,
                "usernames": ", ".join(a.usernames),
                "description": a.description,
                "recommended_action": a.recommended_action,
            }
            for a in alerts
        ],
        columns=cols,
    )


def suspicious_ip_activity(df: pd.DataFrame, alerts: Sequence[Alert]) -> pd.DataFrame:
    """Per-IP activity summary for every IP that raised an alert."""
    cols = [
        "source_ip",
        "max_severity",
        "alerts",
        "attempts",
        "failed",
        "successful",
        "distinct_users",
        "first_seen",
        "last_seen",
    ]
    if not alerts:
        return pd.DataFrame(columns=cols)
    rows = []
    by_ip: dict[str, list[Alert]] = {}
    for alert in alerts:
        by_ip.setdefault(alert.source_ip, []).append(alert)
    for ip, ip_alerts in by_ip.items():
        events = df[df["source_ip"] == ip]
        attempts = _attempts(events)
        rows.append(
            {
                "source_ip": ip,
                "max_severity": max(ip_alerts, key=lambda a: a.severity.rank).severity.value,
                "alerts": len(ip_alerts),
                "attempts": len(attempts),
                "failed": int(attempts["is_failure"].sum()),
                "successful": int(attempts["is_success"].sum()),
                "distinct_users": int(events["username"].nunique()),
                "first_seen": events["timestamp"].min() if not events.empty else None,
                "last_seen": events["timestamp"].max() if not events.empty else None,
            }
        )
    rank = {s.value: s.rank for s in Severity}
    out = pd.DataFrame(rows, columns=cols)
    out["_rank"] = out["max_severity"].map(rank)
    out = out.sort_values(["_rank", "attempts"], ascending=False).drop(columns="_rank")
    return out.reset_index(drop=True)


# ----------------------------------------------------------------- summary
@dataclass(frozen=True)
class SummaryStatistics:
    """Headline figures for the overview dashboard and the report."""

    total_lines: int
    recognized_lines: int
    ignored_lines: int
    parse_errors: int
    total_events: int
    auth_attempts: int
    successful_logins: int
    failed_attempts: int
    invalid_user_attempts: int
    invalid_user_failure_pct: float
    failure_rate_pct: float
    success_failure_ratio: float
    unique_source_ips: int
    suspicious_ips: int
    total_alerts: int
    critical_alerts: int
    alerts_by_severity: dict[str, int] = field(default_factory=dict)
    first_event: datetime | None = None
    last_event: datetime | None = None

    @property
    def security_status(self) -> str:
        """Overall posture derived from the most severe alert."""
        if self.critical_alerts:
            return "CRITICAL"
        if self.alerts_by_severity.get("HIGH"):
            return "HIGH RISK"
        if self.total_alerts:
            return "ELEVATED"
        return "SECURE"

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-friendly dictionary."""
        data = asdict(self)
        data["first_event"] = self.first_event.isoformat() if self.first_event else None
        data["last_event"] = self.last_event.isoformat() if self.last_event else None
        data["security_status"] = self.security_status
        return data


def compute_summary(df: pd.DataFrame, parse_stats: ParseStatistics, alerts: Sequence[Alert]) -> SummaryStatistics:
    """Compute the headline statistics."""
    failed = int(df["is_failure"].sum()) if not df.empty else 0
    success = int(df["is_success"].sum()) if not df.empty else 0
    invalid_failed = int((df["is_failure"] & df["invalid_user"]).sum()) if not df.empty else 0
    invalid_notices = int((df["event_type"] == EventType.INVALID_USER.value).sum()) if not df.empty else 0
    attempts = failed + success
    severity_counts = {s.value: 0 for s in sorted(Severity, key=lambda s: -s.rank)}
    for alert in alerts:
        severity_counts[alert.severity.value] += 1
    return SummaryStatistics(
        total_lines=parse_stats.total_lines,
        recognized_lines=parse_stats.recognized_lines,
        ignored_lines=parse_stats.ignored_lines,
        parse_errors=parse_stats.parse_errors,
        total_events=len(df),
        auth_attempts=attempts,
        successful_logins=success,
        failed_attempts=failed,
        invalid_user_attempts=max(invalid_notices, invalid_failed),
        invalid_user_failure_pct=round(100.0 * invalid_failed / failed, 2) if failed else 0.0,
        failure_rate_pct=round(100.0 * failed / attempts, 2) if attempts else 0.0,
        success_failure_ratio=round(success / failed, 4) if failed else float(success),
        unique_source_ips=int(df["source_ip"].nunique()) if not df.empty else 0,
        suspicious_ips=len({a.source_ip for a in alerts}),
        total_alerts=len(alerts),
        critical_alerts=severity_counts["CRITICAL"],
        alerts_by_severity=severity_counts,
        first_event=df["timestamp"].min().to_pydatetime() if not df.empty else None,
        last_event=df["timestamp"].max().to_pydatetime() if not df.empty else None,
    )


# --------------------------------------------------------- IP investigation
@dataclass
class IPProfile:
    """Everything known about one source IP."""

    ip: str
    total_events: int
    auth_attempts: int
    failed: int
    successful: int
    invalid_user_attempts: int
    usernames: list[str]
    successful_usernames: list[str]
    first_seen: datetime | None
    last_seen: datetime | None
    peak_per_minute: int
    alerts: list[Alert]
    indicators: list[tuple[str, str]]
    country: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-friendly dictionary."""
        return {
            "ip": self.ip,
            "country": self.country,
            "total_events": self.total_events,
            "auth_attempts": self.auth_attempts,
            "failed": self.failed,
            "successful": self.successful,
            "invalid_user_attempts": self.invalid_user_attempts,
            "usernames": self.usernames,
            "successful_usernames": self.successful_usernames,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "peak_attempts_per_minute": self.peak_per_minute,
            "indicators": [{"level": lvl, "text": txt} for lvl, txt in self.indicators],
            "alerts": [a.to_dict() for a in self.alerts],
        }


def ip_profile(df: pd.DataFrame, ip: str, alerts: Sequence[Alert]) -> IPProfile:
    """Build an investigation profile for ``ip``."""
    events = df[df["source_ip"] == ip].sort_values("timestamp")
    attempts = _attempts(events)
    failed = int(attempts["is_failure"].sum())
    success = int(attempts["is_success"].sum())
    users = list(events["username"].dropna().unique().tolist())
    ok_users = attempts.loc[attempts["is_success"], "username"].dropna().unique().tolist()
    invalid = int((events["event_type"] == EventType.INVALID_USER.value).sum())
    peak = int(attempts.set_index("timestamp").resample("1min").size().max()) if not attempts.empty else 0
    ip_alerts = [a for a in alerts if a.source_ip == ip]

    indicators: list[tuple[str, str]] = []
    if failed and success:
        indicators.append(("critical", f"Successful login after {failed} failures ({', '.join(ok_users)})"))
    if "root" in users:
        indicators.append(("high", "Targeted the privileged 'root' account"))
    if len(users) >= 5:
        indicators.append(("high", f"Tried {len(users)} distinct usernames (dictionary pattern)"))
    if attempts.shape[0] and failed / attempts.shape[0] >= 0.9 and failed >= 5:
        indicators.append(("medium", f"Failure rate {100 * failed / attempts.shape[0]:.0f}%"))
    if peak >= 10:
        indicators.append(("medium", f"Automated tempo: up to {peak} attempts per minute"))
    if invalid:
        indicators.append(("medium", f"{invalid} attempts with non-existent usernames"))
    if (events["event_type"] == EventType.BREAK_IN_ATTEMPT.value).any():
        indicators.append(("low", "Reverse DNS does not match (POSSIBLE BREAK-IN ATTEMPT notice)"))
    if (events["event_type"] == EventType.TOO_MANY_FAILURES.value).any():
        indicators.append(("low", "sshd disconnected the client for too many authentication failures"))
    if not indicators:
        indicators.append(("ok", "No suspicious behaviour indicators"))

    return IPProfile(
        ip=ip,
        total_events=len(events),
        auth_attempts=len(attempts),
        failed=failed,
        successful=success,
        invalid_user_attempts=invalid,
        usernames=users,
        successful_usernames=ok_users,
        first_seen=events["timestamp"].min().to_pydatetime() if not events.empty else None,
        last_seen=events["timestamp"].max().to_pydatetime() if not events.empty else None,
        peak_per_minute=peak,
        alerts=ip_alerts,
        indicators=indicators,
    )


def ip_overview(df: pd.DataFrame, alerts: Sequence[Alert]) -> pd.DataFrame:
    """One row per source IP, suspicious IPs first (used by the IP selector)."""
    with_ip = df[df["source_ip"].notna()]
    if with_ip.empty:
        return pd.DataFrame(columns=["source_ip", "events", "failed", "successful", "max_severity"])
    grouped = with_ip.groupby("source_ip").agg(
        events=("event_type", "size"), failed=("is_failure", "sum"), successful=("is_success", "sum")
    )
    rank: dict[str, int] = {}
    for alert in alerts:
        rank[alert.source_ip] = max(rank.get(alert.source_ip, 0), alert.severity.rank)
    names = {s.rank: s.value for s in Severity}
    grouped["severity_rank"] = [rank.get(ip, 0) for ip in grouped.index]
    grouped["max_severity"] = [names.get(rank.get(ip, 0), "") for ip in grouped.index]
    grouped = grouped.sort_values(["severity_rank", "events"], ascending=False).drop(columns="severity_rank")
    return grouped.reset_index()
