"""Pluggable detection rules. Each detector implements ``detect(entries) -> list[Alert]``."""

from detectors.base import Detector
from detectors.brute_force import BruteForceDetector
from detectors.compromise import CompromiseDetector
from detectors.user_enumeration import UserEnumerationDetector

__all__ = ["BruteForceDetector", "CompromiseDetector", "Detector", "UserEnumerationDetector"]
