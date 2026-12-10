"""End-to-end analysis pipeline shared by the CLI and the dashboard.

hash (evidence) -> stream-parse -> detect -> statistics. The UI layers call
:func:`analyze_file` and never re-implement any of these steps.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import pandas as pd

from analysis.statistics import SummaryStatistics, compute_summary, entries_to_dataframe
from config import DetectionConfig
from core.detection_engine import DetectionEngine, DetectionResult
from core.integrity import FileEvidence, build_evidence
from core.models import Alert, LogEntry, ParseStatistics
from core.parser import LogParser
from core.validation import validate_log_path
from detectors.anomaly_detector import AnomalyDetector, compare_with_rules
from detectors.brute_force import BruteForceDetector
from detectors.compromise import CompromiseDetector
from detectors.user_enumeration import UserEnumerationDetector

logger = logging.getLogger(__name__)


def build_engine(config: DetectionConfig) -> DetectionEngine:
    """Create the rule-based detection engine from a configuration."""
    return DetectionEngine(
        [
            BruteForceDetector(config.brute_force_threshold, config.window_minutes),
            UserEnumerationDetector(config.enumeration_threshold),
            CompromiseDetector(config.compromise_min_failures, config.window_minutes),
        ]
    )


@dataclass
class AnalysisResult:
    """Everything produced by one analysis run."""

    config: DetectionConfig
    evidence: FileEvidence
    parse_stats: ParseStatistics
    entries: list[LogEntry]
    detection: DetectionResult
    dataframe: pd.DataFrame
    summary: SummaryStatistics
    ml_alerts: list[Alert] = field(default_factory=list)
    ml_comparison: dict[str, list[str]] = field(default_factory=dict)
    ml_status: str = "disabled"
    completed_at: datetime = field(default_factory=lambda: datetime.now().replace(microsecond=0))

    @property
    def alerts(self) -> list[Alert]:
        """Rule-based alerts (sorted by severity, then time)."""
        return self.detection.alerts


def run_ml(
    entries: list[LogEntry], rule_alerts: list[Alert], config: DetectionConfig
) -> tuple[list[Alert], dict[str, list[str]], str]:
    """Run the optional ML detector; never raises."""
    if not config.enable_ml:
        return [], {}, "disabled"
    try:
        detector = AnomalyDetector(contamination=config.ml_contamination)
        alerts = sorted(detector.detect(entries), key=lambda a: a.sort_key)
    except Exception as exc:  # optional module must not break the analysis
        logger.exception("ML anomaly detection failed")
        return [], {}, f"error: {type(exc).__name__}"
    status = "ok" if detector.last_scores else "skipped (scikit-learn missing or too few source IPs)"
    return alerts, compare_with_rules(alerts, rule_alerts), status


def analyze_entries(
    entries: list[LogEntry], parse_stats: ParseStatistics, config: DetectionConfig, evidence: FileEvidence
) -> AnalysisResult:
    """Run detection and statistics on already-parsed entries."""
    detection = build_engine(config).run(entries)
    frame = entries_to_dataframe(entries)
    summary = compute_summary(frame, parse_stats, detection.alerts)
    ml_alerts, comparison, ml_status = run_ml(entries, detection.alerts, config)
    return AnalysisResult(
        config=config,
        evidence=evidence,
        parse_stats=parse_stats,
        entries=entries,
        detection=detection,
        dataframe=frame,
        summary=summary,
        ml_alerts=ml_alerts,
        ml_comparison=comparison,
        ml_status=ml_status,
    )


def analyze_file(path: str | Path, config: DetectionConfig | None = None) -> AnalysisResult:
    """Validate, hash, parse and analyse a log file.

    Raises:
        core.validation.InputValidationError: if the path is not an acceptable log file.
    """
    cfg = config or DetectionConfig()
    log_path = validate_log_path(path)
    evidence = build_evidence(log_path, cfg.to_dict())
    parser = LogParser(year=cfg.log_year)
    entries = list(parser.parse_file(log_path))
    result = analyze_entries(entries, parser.stats, cfg, evidence)
    logger.info(
        "Analysis complete: %d events, %d alerts (%d critical)",
        len(entries),
        len(result.alerts),
        result.detection.critical_count,
    )
    return result
