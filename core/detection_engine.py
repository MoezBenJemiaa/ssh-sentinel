"""Detection engine: runs detectors, aggregates, de-duplicates and ranks alerts."""

from __future__ import annotations

import logging
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from core.enums import RuleType, Severity
from core.models import Alert, LogEntry
from detectors.base import Detector

logger = logging.getLogger(__name__)


@dataclass
class DetectionResult:
    """Structured output of a detection run."""

    alerts: list[Alert] = field(default_factory=list)
    detectors_run: list[str] = field(default_factory=list)
    detector_errors: dict[str, str] = field(default_factory=dict)
    duplicates_removed: int = 0

    @property
    def by_severity(self) -> dict[Severity, int]:
        """Alert count per severity (every level present, most severe first)."""
        counts = Counter(a.severity for a in self.alerts)
        return {s: counts.get(s, 0) for s in sorted(Severity, key=lambda s: -s.rank)}

    @property
    def by_rule(self) -> dict[RuleType, int]:
        """Alert count per detection rule."""
        return dict(Counter(a.rule for a in self.alerts))

    @property
    def critical_count(self) -> int:
        """Number of CRITICAL alerts."""
        return sum(1 for a in self.alerts if a.severity is Severity.CRITICAL)

    @property
    def suspicious_ips(self) -> list[str]:
        """Distinct source IPs with at least one alert, most severe first."""
        best: dict[str, int] = {}
        for alert in self.alerts:
            best[alert.source_ip] = max(best.get(alert.source_ip, 0), alert.severity.rank)
        return sorted(best, key=lambda ip: (-best[ip], ip))

    def alerts_for_ip(self, ip: str) -> list[Alert]:
        """Alerts whose source is ``ip``."""
        return [a for a in self.alerts if a.source_ip == ip]

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-friendly dictionary."""
        return {
            "total_alerts": len(self.alerts),
            "by_severity": {s.value: n for s, n in self.by_severity.items()},
            "by_rule": {r.value: n for r, n in self.by_rule.items()},
            "detectors_run": list(self.detectors_run),
            "detector_errors": dict(self.detector_errors),
            "duplicates_removed": self.duplicates_removed,
            "alerts": [a.to_dict() for a in self.alerts],
        }


class DetectionEngine:
    """Run a set of independent detectors over the same parsed entries.

    The engine knows nothing about files, Streamlit or the CLI. A failing
    detector is logged and reported in :attr:`DetectionResult.detector_errors`
    without preventing the other detectors from running.
    """

    def __init__(self, detectors: Iterable[Detector] = ()) -> None:
        self._detectors: list[Detector] = []
        for detector in detectors:
            self.register(detector)

    @property
    def detectors(self) -> tuple[Detector, ...]:
        """Registered detectors in execution order."""
        return tuple(self._detectors)

    def register(self, detector: Detector) -> None:
        """Add a detector to the pipeline."""
        if not isinstance(detector, Detector):
            raise TypeError("detector must be an instance of detectors.base.Detector")
        self._detectors.append(detector)

    def run(self, entries: Sequence[LogEntry]) -> DetectionResult:
        """Execute every detector and return aggregated, sorted, unique alerts."""
        materialised = entries if isinstance(entries, list | tuple) else list(entries)
        result = DetectionResult()
        collected: list[Alert] = []
        for detector in self._detectors:
            try:
                found = detector.detect(materialised)
            except Exception as exc:  # isolate faulty detectors
                logger.exception("Detector %s failed", detector.name)
                result.detector_errors[detector.name] = f"{type(exc).__name__}: {exc}"
                continue
            logger.info("Detector %s raised %d alert(s)", detector.name, len(found))
            result.detectors_run.append(detector.name)
            collected.extend(found)

        unique: dict[str, Alert] = {}
        for alert in collected:
            unique.setdefault(alert.alert_id, alert)
        result.duplicates_removed = len(collected) - len(unique)
        result.alerts = sorted(unique.values(), key=lambda a: a.sort_key)
        return result
