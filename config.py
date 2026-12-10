"""Application configuration: paths, detection defaults and persisted settings.

All paths are relative to the project root (no hard-coded personal paths).
Defaults are documented in README.md and docs/methodology.md.
"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

from core.parser import DEFAULT_LOG_YEAR, MAX_YEAR, MIN_YEAR
from core.validation import InputValidationError, validate_int_range

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent
DATA_DIR = PROJECT_ROOT / "data"
UPLOAD_DIR = DATA_DIR / "uploads"
DEFAULT_DATASET = DATA_DIR / "SSH_2k.log"
DEFAULT_GEOIP_DB = DATA_DIR / "geoip" / "GeoLite2-Country.mmdb"  # used when no path is configured
SYNTHETIC_DATASET = DATA_DIR / "sample_synthetic_ssh.log"
REPORTS_DIR = PROJECT_ROOT / "reports"
CHARTS_DIR = REPORTS_DIR / "charts"
GENERATED_DIR = REPORTS_DIR / "generated"
TEMPLATES_DIR = REPORTS_DIR / "templates"
SETTINGS_FILE = PROJECT_ROOT / "sentinel_settings.json"
STYLES_FILE = PROJECT_ROOT / "dashboard" / "styles.css"

# Documented detection defaults -------------------------------------------
DEFAULT_BRUTE_FORCE_THRESHOLD = 5  # failed attempts ...
DEFAULT_WINDOW_MINUTES = 10  # ... within this sliding window
DEFAULT_ENUMERATION_THRESHOLD = 5  # distinct usernames from one IP
DEFAULT_COMPROMISE_MIN_FAILURES = 3  # failures before a success within the window
DEFAULT_ML_CONTAMINATION = 0.1


@dataclass(frozen=True)
class DetectionConfig:
    """Detection parameters shared by the CLI and the dashboard. Validated on creation."""

    brute_force_threshold: int = DEFAULT_BRUTE_FORCE_THRESHOLD
    window_minutes: int = DEFAULT_WINDOW_MINUTES
    enumeration_threshold: int = DEFAULT_ENUMERATION_THRESHOLD
    compromise_min_failures: int = DEFAULT_COMPROMISE_MIN_FAILURES
    log_year: int = DEFAULT_LOG_YEAR
    enable_ml: bool = False
    ml_contamination: float = DEFAULT_ML_CONTAMINATION

    def __post_init__(self) -> None:
        validate_int_range("brute_force_threshold", self.brute_force_threshold, 2, 10_000)
        validate_int_range("window_minutes", self.window_minutes, 1, 10_080)
        validate_int_range("enumeration_threshold", self.enumeration_threshold, 2, 10_000)
        validate_int_range("compromise_min_failures", self.compromise_min_failures, 1, 10_000)
        validate_int_range("log_year", self.log_year, MIN_YEAR, MAX_YEAR)
        if not isinstance(self.enable_ml, bool):
            raise InputValidationError("enable_ml must be a boolean.")
        if not isinstance(self.ml_contamination, int | float) or not 0.01 <= float(self.ml_contamination) <= 0.5:
            raise InputValidationError("ml_contamination must be between 0.01 and 0.5.")

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DetectionConfig:
        """Build from a dictionary, ignoring unknown keys."""
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**known)

    def with_updates(self, **changes: Any) -> DetectionConfig:
        """Return a validated copy with ``changes`` applied."""
        return replace(self, **changes)


@dataclass(frozen=True)
class AppSettings:
    """Dashboard-level settings persisted to ``sentinel_settings.json``."""

    detection: DetectionConfig = field(default_factory=DetectionConfig)
    report_dir: str = "reports/generated"
    geoip_db_path: str = ""
    auto_refresh: bool = False
    refresh_seconds: int = 30

    def __post_init__(self) -> None:
        validate_int_range("refresh_seconds", self.refresh_seconds, 5, 3600)
        if not str(self.report_dir).strip():
            raise InputValidationError("Report output directory cannot be empty.")
        if "\x00" in self.report_dir or "\x00" in self.geoip_db_path:
            raise InputValidationError("Paths cannot contain NUL characters.")
        if self.geoip_db_path and Path(self.geoip_db_path).suffix.lower() != ".mmdb":
            raise InputValidationError("The GeoLite2 database must be an .mmdb file.")

    @property
    def report_path(self) -> Path:
        """Resolved report directory (relative paths are relative to the project root)."""
        path = Path(self.report_dir).expanduser()
        return path if path.is_absolute() else (PROJECT_ROOT / path)

    @property
    def geoip_path(self) -> Path | None:
        """Resolved GeoLite2 database path; falls back to data/geoip/ when present, else None."""
        if not self.geoip_db_path.strip():
            return DEFAULT_GEOIP_DB if DEFAULT_GEOIP_DB.is_file() else None
        path = Path(self.geoip_db_path).expanduser()
        return path if path.is_absolute() else (PROJECT_ROOT / path)

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a dictionary."""
        data = asdict(self)
        data["detection"] = self.detection.to_dict()
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AppSettings:
        """Build from a dictionary, ignoring unknown keys."""
        detection = DetectionConfig.from_dict(data.get("detection", {}) or {})
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__ and k != "detection"}
        return cls(detection=detection, **known)


def load_settings(path: Path = SETTINGS_FILE) -> AppSettings:
    """Load persisted settings, falling back to defaults on any problem."""
    if not path.is_file():
        return AppSettings()
    try:
        return AppSettings.from_dict(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError) as exc:
        logger.warning("Ignoring invalid settings file %s: %s", path.name, exc)
        return AppSettings()


def save_settings(settings: AppSettings, path: Path = SETTINGS_FILE) -> None:
    """Persist settings as JSON (atomic replace)."""
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(settings.to_dict(), indent=2), encoding="utf-8")
    tmp.replace(path)


def configure_logging(level: str = "INFO") -> None:
    """Configure root logging once for CLI and dashboard entry points."""
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
