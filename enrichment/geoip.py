"""Optional offline IP geolocation using a local MaxMind GeoLite2 database.

Requires the optional ``geoip2`` package and a ``GeoLite2-Country.mmdb`` or
``GeoLite2-City.mmdb`` file downloaded by the user. No network lookups are
ever performed. When either is missing, :class:`GeoLocator` reports itself as
unavailable and every lookup returns None, so the application keeps working.
"""

from __future__ import annotations

import ipaddress
import logging
from functools import lru_cache
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

PRIVATE_LABEL = "Private / reserved range"


class GeoLocator:
    """Country lookups against a local GeoLite2 database."""

    def __init__(self, db_path: str | Path | None) -> None:
        self.db_path = Path(db_path) if db_path else None
        self.error: str | None = None
        self._reader: Any = None
        if self.db_path is None:
            self.error = "No GeoLite2 database configured."
            return
        if not self.db_path.is_file():
            self.error = f"GeoLite2 database not found: {self.db_path.name}"
            return
        try:
            import geoip2.database  # optional dependency
        except ImportError:
            self.error = "The optional 'geoip2' package is not installed (pip install geoip2)."
            return
        try:
            self._reader = geoip2.database.Reader(str(self.db_path))
        except Exception as exc:  # corrupt or unsupported database file
            self.error = f"Could not open GeoLite2 database: {type(exc).__name__}"
            logger.warning(self.error)

    @property
    def available(self) -> bool:
        """True when lookups can be performed."""
        return self._reader is not None

    def country(self, ip: str) -> str | None:
        """Return the country name for ``ip`` (or a private-range label)."""
        return _lookup(self, ip)

    def close(self) -> None:
        """Release the database handle."""
        if self._reader is not None:
            self._reader.close()
            self._reader = None


@lru_cache(maxsize=4096)
def _lookup(locator: GeoLocator, ip: str) -> str | None:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if address.is_private or address.is_reserved or address.is_loopback or address.is_link_local:
        return PRIVATE_LABEL
    if not locator.available:
        return None
    try:
        record = locator._reader.country(ip)
    except Exception:  # address not in database
        return None
    name = record.country.name or record.country.iso_code
    return str(name) if name else None
