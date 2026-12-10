"""Continuous monitoring of a growing local log file (``tail -f`` semantics).

* Only newly appended bytes are read (the file offset is remembered).
* Incomplete trailing lines are buffered until their newline arrives.
* Truncation (size < offset) restarts from the beginning of the file.
* Rotation (file identity change: device/inode) re-opens the new file from 0.
* Purely local: no network access, no subprocesses.
"""

from __future__ import annotations

import codecs
import logging
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from config import DetectionConfig
from core.detection_engine import DetectionResult
from core.models import Alert, LogEntry
from core.parser import LogParser
from core.pipeline import build_engine

logger = logging.getLogger(__name__)

DEFAULT_MAX_READ = 8 * 1024 * 1024  # bytes read per poll at most


class FileMonitor:
    """Incrementally read lines appended to ``path``."""

    def __init__(
        self,
        path: str | Path,
        *,
        from_start: bool = False,
        encoding: str = "utf-8",
        max_read_bytes: int = DEFAULT_MAX_READ,
    ) -> None:
        self.path = Path(path)
        self.encoding = encoding
        self.max_read_bytes = max_read_bytes
        self.rotations = 0
        self.truncations = 0
        self.bytes_read = 0
        self._offset = 0
        self._identity: tuple[int, int] | None = None
        self._pending = ""
        self._decoder = codecs.getincrementaldecoder(encoding)(errors="replace")
        if not from_start and self.path.is_file():
            stat = self.path.stat()
            self._offset = stat.st_size
            self._identity = (stat.st_dev, stat.st_ino)

    @property
    def offset(self) -> int:
        """Current byte offset in the monitored file."""
        return self._offset

    def _reset(self) -> None:
        self._offset = 0
        self._pending = ""
        self._decoder.reset()

    def poll(self) -> list[str]:
        """Return complete lines appended since the previous poll."""
        try:
            stat = self.path.stat()
        except FileNotFoundError:
            logger.debug("%s not present (rotation in progress?)", self.path.name)
            return []
        identity = (stat.st_dev, stat.st_ino)
        if self._identity is not None and identity != self._identity:
            logger.info("Rotation detected on %s; reading new file from the start", self.path.name)
            self.rotations += 1
            self._reset()
        elif stat.st_size < self._offset:
            logger.info("Truncation detected on %s; restarting from offset 0", self.path.name)
            self.truncations += 1
            self._reset()
        self._identity = identity
        if stat.st_size == self._offset:
            return []

        with self.path.open("rb") as handle:
            handle.seek(self._offset)
            data = handle.read(min(stat.st_size - self._offset, self.max_read_bytes))
        self._offset += len(data)
        self.bytes_read += len(data)
        text = self._pending + self._decoder.decode(data)
        lines = text.split("\n")
        self._pending = lines.pop()  # incomplete last line (or "")
        return [line.rstrip("\r") for line in lines]

    def follow(
        self,
        interval: float = 2.0,
        stop: threading.Event | Callable[[], bool] | None = None,
        max_iterations: int | None = None,
    ) -> Iterator[list[str]]:
        """Yield batches of new lines every ``interval`` seconds until stopped."""
        iterations = 0
        while True:
            if isinstance(stop, threading.Event) and stop.is_set():
                return
            if callable(stop) and not isinstance(stop, threading.Event) and stop():
                return
            yield self.poll()
            iterations += 1
            if max_iterations is not None and iterations >= max_iterations:
                return
            time.sleep(max(0.05, interval))


@dataclass
class MonitorUpdate:
    """Result of one monitoring cycle."""

    new_lines: int
    new_entries: list[LogEntry]
    new_alerts: list[Alert]
    total_entries: int
    detection: DetectionResult


@dataclass
class MonitorSession:
    """Couples a :class:`FileMonitor` with the shared parser and detection engine."""

    path: Path
    config: DetectionConfig = field(default_factory=DetectionConfig)
    from_start: bool = False
    max_entries: int = 500_000
    entries: list[LogEntry] = field(default_factory=list)
    seen_alert_ids: set[str] = field(default_factory=set)
    updates: int = 0

    def __post_init__(self) -> None:
        self.monitor = FileMonitor(self.path, from_start=self.from_start)
        self.parser = LogParser(year=self.config.log_year)
        self.engine = build_engine(self.config)
        self.last_detection = DetectionResult()

    def update(self) -> MonitorUpdate:
        """Read appended lines, parse them and re-run detection."""
        lines = self.monitor.poll()
        new_entries = list(self.parser.parse_lines(lines)) if lines else []
        if new_entries:
            self.entries.extend(new_entries)
            if len(self.entries) > self.max_entries:
                del self.entries[: len(self.entries) - self.max_entries]
            self.last_detection = self.engine.run(self.entries)
        new_alerts = [a for a in self.last_detection.alerts if a.alert_id not in self.seen_alert_ids]
        self.seen_alert_ids.update(a.alert_id for a in new_alerts)
        self.updates += 1
        return MonitorUpdate(len(lines), new_entries, new_alerts, len(self.entries), self.last_detection)
