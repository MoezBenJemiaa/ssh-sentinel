"""Session state and cached analysis for the dashboard.

The dashboard never re-implements parsing or detection: it calls
:func:`core.pipeline.analyze_file` and caches the result keyed by file
identity (path, size, mtime) and detection configuration, so a rerun is
instant and a change of thresholds or file content triggers re-analysis.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path

import streamlit as st

from config import (
    DEFAULT_DATASET,
    SYNTHETIC_DATASET,
    UPLOAD_DIR,
    AppSettings,
    DetectionConfig,
    load_settings,
)
from core.pipeline import AnalysisResult, analyze_file
from core.validation import InputValidationError, sanitize_filename, validate_upload

logger = logging.getLogger(__name__)

SOURCE_KEY = "ss_source"
SETTINGS_KEY = "ss_settings"


@dataclass(frozen=True)
class DataSource:
    """The log file currently under analysis."""

    path: Path
    label: str
    kind: str  # "dataset" | "synthetic" | "upload" | "custom"


def get_settings() -> AppSettings:
    """Current settings (loaded once per session from disk)."""
    if SETTINGS_KEY not in st.session_state:
        st.session_state[SETTINGS_KEY] = load_settings()
    return st.session_state[SETTINGS_KEY]


def set_settings(settings: AppSettings) -> None:
    """Replace the session settings."""
    st.session_state[SETTINGS_KEY] = settings


def default_source() -> DataSource | None:
    """SSH_2k.log when present, else the clearly-labelled synthetic fixture."""
    if DEFAULT_DATASET.is_file():
        return DataSource(DEFAULT_DATASET, "SSH_2k.log (Loghub)", "dataset")
    if SYNTHETIC_DATASET.is_file():
        return DataSource(SYNTHETIC_DATASET, "Synthetic sample (not Loghub)", "synthetic")
    return None


def get_source() -> DataSource | None:
    """The active data source."""
    if SOURCE_KEY not in st.session_state:
        st.session_state[SOURCE_KEY] = default_source()
    source = st.session_state[SOURCE_KEY]
    if source is not None and not source.path.is_file():
        st.session_state[SOURCE_KEY] = default_source()
    return st.session_state[SOURCE_KEY]


def set_source(source: DataSource) -> None:
    """Switch the active data source."""
    st.session_state[SOURCE_KEY] = source


def save_upload(name: str, data: bytes) -> DataSource:
    """Validate and store an uploaded log in ``data/uploads`` (sanitised name)."""
    safe = validate_upload(name, len(data))
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    target = (UPLOAD_DIR / sanitize_filename(safe)).resolve()
    if target.parent != UPLOAD_DIR.resolve():  # defence in depth against traversal
        raise InputValidationError("Invalid upload file name.")
    target.write_bytes(data)
    logger.info("Stored upload %s (%d bytes)", target.name, len(data))
    return DataSource(target, f"Upload: {target.name}", "upload")


@st.cache_data(show_spinner=False, max_entries=6)
def _cached_analysis(path: str, size: int, mtime_ns: int, config_json: str) -> AnalysisResult:
    del size, mtime_ns  # cache-key components only
    return analyze_file(Path(path), DetectionConfig.from_dict(json.loads(config_json)))


def run_analysis(source: DataSource, config: DetectionConfig) -> AnalysisResult:
    """Analyse ``source`` with ``config`` (memoised)."""
    stat = source.path.stat()
    key = json.dumps(config.to_dict(), sort_keys=True)
    return _cached_analysis(str(source.path), stat.st_size, stat.st_mtime_ns, key)


def clear_cache() -> None:
    """Drop memoised analyses."""
    _cached_analysis.clear()
