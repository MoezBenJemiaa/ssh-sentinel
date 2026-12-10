"""Input validation helpers shared by the CLI and the dashboard."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

#: Accepted log file suffixes. An empty suffix covers files such as
#: ``/var/log/secure``; numeric suffixes cover rotated logs (``auth.log.1``).
ALLOWED_LOG_SUFFIXES = frozenset({".log", ".txt", ""})
MAX_LOG_BYTES = 2 * 1024**3  # 2 GiB hard limit for analysed files
MAX_UPLOAD_BYTES = 200 * 1024**2  # 200 MiB limit for dashboard uploads

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


class InputValidationError(ValueError):
    """Raised when user-supplied input is rejected."""


def _suffix_allowed(path: Path) -> bool:
    suffix = path.suffix.lower()
    if suffix in ALLOWED_LOG_SUFFIXES:
        return True
    # Rotated logs: auth.log.1, secure.2, ...
    return suffix[1:].isdigit() and (Path(path.stem).suffix.lower() in ALLOWED_LOG_SUFFIXES)


def validate_log_path(path: str | Path, *, max_bytes: int = MAX_LOG_BYTES) -> Path:
    """Validate that ``path`` is an existing, readable, reasonably sized log file.

    Returns the resolved path. Raises :class:`InputValidationError` otherwise.
    """
    if path is None or str(path).strip() == "":
        raise InputValidationError("No input file was provided.")
    candidate = Path(str(path).strip()).expanduser()
    if not candidate.exists():
        raise InputValidationError(f"Input file not found: {candidate.name}")
    if not candidate.is_file():
        raise InputValidationError(f"Input path is not a regular file: {candidate.name}")
    if not _suffix_allowed(candidate):
        raise InputValidationError(f"Unsupported file type '{candidate.suffix}'. Expected a .log or .txt file.")
    size = candidate.stat().st_size
    if size > max_bytes:
        raise InputValidationError(f"File is too large ({size} bytes; limit {max_bytes} bytes).")
    return candidate.resolve()


def sanitize_filename(name: str, default: str = "upload.log") -> str:
    """Reduce an untrusted file name to a safe basename (no directories)."""
    base = Path(str(name).replace("\\", "/")).name
    cleaned = _SAFE_NAME.sub("_", base).strip("._")
    return cleaned[:120] or default


def validate_upload(name: str, size: int, max_bytes: int = MAX_UPLOAD_BYTES) -> str:
    """Validate an uploaded file's name and size; return the sanitised name."""
    safe = sanitize_filename(name)
    if Path(safe).suffix.lower() not in {".log", ".txt"}:
        raise InputValidationError("Only .log and .txt files can be uploaded.")
    if size <= 0:
        raise InputValidationError("The uploaded file is empty.")
    if size > max_bytes:
        raise InputValidationError(f"Upload exceeds the {max_bytes // 1024**2} MiB limit.")
    return safe


def validate_ip(value: str) -> str:
    """Return a canonical IP string or raise :class:`InputValidationError`."""
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError as exc:
        raise InputValidationError(f"Invalid IP address: {value!r}") from exc


def validate_int_range(name: str, value: object, minimum: int, maximum: int) -> int:
    """Validate that ``value`` is an int within ``[minimum, maximum]``."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise InputValidationError(f"{name} must be an integer.")
    if not minimum <= value <= maximum:
        raise InputValidationError(f"{name} must be between {minimum} and {maximum} (got {value}).")
    return value
