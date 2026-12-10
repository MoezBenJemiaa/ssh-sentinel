"""Evidence integrity: SHA-256 hashing of the original log file."""

from __future__ import annotations

import hashlib
import hmac
import logging
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

CHUNK_SIZE = 64 * 1024


def compute_sha256(path: str | Path, chunk_size: int = CHUNK_SIZE) -> str:
    """Return the hex SHA-256 digest of ``path``, reading it in fixed-size blocks."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(chunk_size), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_sha256(path: str | Path, expected: str) -> bool:
    """Check ``path`` against an expected digest using a constant-time comparison."""
    candidate = expected.strip().lower()
    if len(candidate) != 64 or any(c not in "0123456789abcdef" for c in candidate):
        raise ValueError("expected hash must be a 64-character hexadecimal SHA-256 digest")
    return hmac.compare_digest(compute_sha256(path), candidate)


@dataclass(frozen=True)
class FileEvidence:
    """Chain-of-custody metadata recorded before a file is analysed."""

    file_name: str
    file_size: int
    sha256: str
    analysis_time: datetime
    configuration: dict[str, Any] = field(default_factory=dict)
    modified_time: datetime | None = None

    @property
    def size_human(self) -> str:
        """File size formatted with binary units."""
        size = float(self.file_size)
        for unit in ("B", "KiB", "MiB", "GiB"):
            if size < 1024 or unit == "GiB":
                return f"{size:.0f} {unit}" if unit == "B" else f"{size:.2f} {unit}"
            size /= 1024
        return f"{self.file_size} B"  # pragma: no cover

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-friendly dictionary."""
        return {
            "file_name": self.file_name,
            "file_size_bytes": self.file_size,
            "file_size": self.size_human,
            "sha256": self.sha256,
            "modified_time": self.modified_time.isoformat() if self.modified_time else None,
            "analysis_time": self.analysis_time.isoformat(timespec="seconds"),
            "configuration": dict(self.configuration),
        }


def build_evidence(path: str | Path, configuration: dict[str, Any] | None = None) -> FileEvidence:
    """Hash ``path`` and capture its metadata. Only the file *name* is stored,
    never the full local path, so reports do not leak personal directories."""
    file_path = Path(path)
    stat = file_path.stat()
    digest = compute_sha256(file_path)
    logger.info("SHA-256 %s  %s", digest, file_path.name)
    return FileEvidence(
        file_name=file_path.name,
        file_size=stat.st_size,
        sha256=digest,
        analysis_time=datetime.now().replace(microsecond=0),
        configuration=dict(configuration or {}),
        modified_time=datetime.fromtimestamp(stat.st_mtime).replace(microsecond=0),
    )
