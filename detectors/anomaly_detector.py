"""Optional machine-learning anomaly detection with scikit-learn IsolationForest.

This module is a *bonus* feature: the core application never depends on it
and degrades gracefully when scikit-learn is not installed. Anomalies are
statistical outliers in per-IP behaviour, **not** confirmed attacks; they are
reported separately from rule-based alerts and must be triaged by an analyst.
"""

from __future__ import annotations

import importlib.util
import logging
import math
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime

import numpy as np

from core.enums import EventType, RuleType, Severity
from core.models import Alert, LogEntry, make_alert_id
from detectors.base import Detector, distinct_usernames, format_users

logger = logging.getLogger(__name__)

FEATURE_NAMES = (
    "log_auth_attempts",
    "log_failures",
    "successes",
    "log_distinct_users",
    "failure_ratio",
    "invalid_user_ratio",
    "attempts_per_minute",
    "break_in_flags",
)


@dataclass(frozen=True)
class IPFeatures:
    """Behavioural feature vector for one source IP."""

    ip: str
    vector: tuple[float, ...]
    attempts: int
    failures: int
    successes: int
    usernames: tuple[str, ...]
    first_seen: datetime
    last_seen: datetime


def sklearn_available() -> bool:
    """True when scikit-learn can be imported."""
    return importlib.util.find_spec("sklearn") is not None


def build_features(entries: Iterable[LogEntry]) -> list[IPFeatures]:
    """Aggregate entries into one behavioural feature vector per source IP."""
    by_ip: dict[str, list[LogEntry]] = defaultdict(list)
    for entry in entries:
        if entry.source_ip:
            by_ip[entry.source_ip].append(entry)
    features: list[IPFeatures] = []
    for ip, events in by_ip.items():
        events.sort(key=lambda e: e.timestamp)
        attempts = [e for e in events if e.is_auth_attempt or e.event_type is EventType.INVALID_USER]
        failures = sum(1 for e in events if e.is_failure)
        successes = sum(1 for e in events if e.is_success)
        users = distinct_usernames(attempts)
        invalid = sum(1 for e in attempts if e.invalid_user)
        breakins = sum(1 for e in events if e.event_type is EventType.BREAK_IN_ATTEMPT)
        span_min = max((events[-1].timestamp - events[0].timestamp).total_seconds() / 60.0, 1.0)
        n_attempts = len(attempts)
        vector = (
            math.log1p(n_attempts),
            math.log1p(failures),
            float(successes),
            math.log1p(len(users)),
            failures / n_attempts if n_attempts else 0.0,
            invalid / n_attempts if n_attempts else 0.0,
            n_attempts / span_min,
            float(breakins),
        )
        features.append(
            IPFeatures(ip, vector, n_attempts, failures, successes, users, events[0].timestamp, events[-1].timestamp)
        )
    return features


class AnomalyDetector(Detector):
    """Flag source IPs whose behaviour is anomalous relative to the others."""

    rule = RuleType.ML_ANOMALY
    name = "ml_anomaly"

    def __init__(self, contamination: float = 0.1, random_state: int = 42, min_samples: int = 8) -> None:
        if not 0.0 < contamination <= 0.5:
            raise ValueError("contamination must be in (0, 0.5]")
        self.contamination = contamination
        self.random_state = random_state
        self.min_samples = max(2, int(min_samples))
        self.last_scores: dict[str, float] = {}

    def describe(self) -> dict[str, object]:
        return {**super().describe(), "contamination": self.contamination, "model": "IsolationForest"}

    def detect(self, entries: Sequence[LogEntry]) -> list[Alert]:
        self.last_scores = {}
        if not sklearn_available():
            logger.warning("scikit-learn is not installed; ML anomaly detection skipped")
            return []
        from sklearn.ensemble import IsolationForest

        features = build_features(entries)
        if len(features) < self.min_samples:
            logger.info("ML detection skipped: %d IPs < min_samples=%d", len(features), self.min_samples)
            return []
        matrix = np.array([f.vector for f in features], dtype=float)
        model = IsolationForest(n_estimators=200, contamination=self.contamination, random_state=self.random_state)
        labels = model.fit_predict(matrix)
        scores = -model.score_samples(matrix)  # higher = more anomalous
        self.last_scores = {f.ip: float(s) for f, s in zip(features, scores, strict=True)}
        alerts = [
            self._build_alert(feature, float(score))
            for feature, label, score in zip(features, labels, scores, strict=True)
            if label == -1 and feature.attempts > 0
        ]
        return alerts

    def _build_alert(self, feature: IPFeatures, score: float) -> Alert:
        severity = Severity.MEDIUM if feature.failures and feature.successes else Severity.LOW
        start, end = feature.first_seen, feature.last_seen
        description = (
            f"Behaviour of {feature.ip} is statistically unusual (anomaly score {score:.3f}): "
            f"{feature.attempts} attempts, {feature.failures} failures, {feature.successes} successes, "
            f"{len(feature.usernames)} distinct usernames ({format_users(feature.usernames)}). "
            "An anomaly is not a confirmed attack."
        )
        action = (
            "Triage manually: compare with rule-based alerts for this IP, check whether the activity "
            "matches a known administrator, automation job or scanner, and document the outcome."
        )
        return Alert(
            alert_id=make_alert_id(self.rule, feature.ip, start, end),
            rule=self.rule,
            severity=severity,
            source_ip=feature.ip,
            event_count=feature.attempts,
            start_time=start,
            end_time=end,
            description=description,
            recommended_action=action,
            usernames=feature.usernames,
            details={
                "anomaly_score": round(score, 4),
                **{name: round(v, 4) for name, v in zip(FEATURE_NAMES, feature.vector, strict=True)},
            },
        )


def compare_with_rules(ml_alerts: Sequence[Alert], rule_alerts: Sequence[Alert]) -> dict[str, list[str]]:
    """Compare ML-flagged IPs with IPs flagged by rule-based detectors."""
    ml_ips = {a.source_ip for a in ml_alerts}
    rule_ips = {a.source_ip for a in rule_alerts if a.rule is not RuleType.ML_ANOMALY}
    return {
        "both": sorted(ml_ips & rule_ips),
        "ml_only": sorted(ml_ips - rule_ips),
        "rules_only": sorted(rule_ips - ml_ips),
    }
