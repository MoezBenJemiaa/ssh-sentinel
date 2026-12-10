"""JSON / CSV exports for alerts, statistics, events and investigations."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

import pandas as pd

from core.models import Alert

EXPORT_VERSION = "1.0"


def _default(value: Any) -> Any:
    if isinstance(value, datetime | pd.Timestamp):
        return value.isoformat()
    if isinstance(value, Path):
        return value.name
    if hasattr(value, "to_dict"):
        return value.to_dict()
    return str(value)


def to_json(payload: Any) -> str:
    """Serialise ``payload`` to pretty, deterministic JSON."""
    return json.dumps(payload, indent=2, default=_default, ensure_ascii=False)


def alerts_to_json(
    alerts: Sequence[Alert], metadata: dict[str, Any] | None = None, ml_alerts: Sequence[Alert] = ()
) -> str:
    """Export alerts (and optional ML anomalies) as a JSON document."""
    payload: dict[str, Any] = {
        "generator": "SSH Sentinel",
        "export_version": EXPORT_VERSION,
        "exported_at": datetime.now().replace(microsecond=0).isoformat(),
        "metadata": metadata or {},
        "alert_count": len(alerts),
        "alerts": [a.to_dict() for a in alerts],
    }
    if ml_alerts:
        payload["ml_anomalies"] = {
            "note": "Statistical anomalies are not confirmed attacks and require analyst triage.",
            "items": [a.to_dict() for a in ml_alerts],
        }
    return to_json(payload)


def statistics_to_csv(statistics: dict[str, Any]) -> str:
    """Flatten a statistics dictionary into a two-column ``metric,value`` CSV."""
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["metric", "value"])

    def emit(prefix: str, value: Any) -> None:
        if isinstance(value, dict):
            for key, inner in value.items():
                emit(f"{prefix}.{key}" if prefix else str(key), inner)
        elif isinstance(value, list | tuple):
            writer.writerow([prefix, "; ".join(str(v) for v in value)])
        else:
            writer.writerow([prefix, _default(value) if isinstance(value, datetime) else value])

    emit("", statistics)
    return buffer.getvalue()


def dataframe_to_csv(frame: pd.DataFrame) -> str:
    """Export a DataFrame to CSV, neutralising spreadsheet formula injection."""
    safe = frame.copy()
    for column in safe.select_dtypes(include=["object", "string"]).columns:
        safe[column] = safe[column].map(_neutralise_formula)
    return safe.to_csv(index=False)


def dataframe_to_json(frame: pd.DataFrame) -> str:
    """Export a DataFrame to a JSON array of records."""
    return frame.to_json(orient="records", date_format="iso", indent=2, force_ascii=False)


def _neutralise_formula(value: Any) -> Any:
    """Prefix values that a spreadsheet would interpret as a formula (CWE-1236)."""
    if isinstance(value, str) and value[:1] in {"=", "+", "-", "@", "\t", "\r"}:
        return "'" + value
    return value


def investigation_to_json(profile_dict: dict[str, Any]) -> str:
    """Export an IP investigation profile."""
    return to_json(
        {
            "generator": "SSH Sentinel",
            "export_version": EXPORT_VERSION,
            "exported_at": datetime.now().replace(microsecond=0).isoformat(),
            "investigation": profile_dict,
        }
    )


def write_text(path: Path, content: str) -> Path:
    """Write UTF-8 text, creating parent directories."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path
