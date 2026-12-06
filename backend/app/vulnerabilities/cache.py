# cache.py: a tiny memory so we never ask the same question twice.
# Why: public APIs have rate limits, and many projects share the same packages.
# Answers live in memory only (they reset when the server restarts) and expire
# after CACHE_TTL_SECONDS so new vulnerabilities still show up the next day.
import time
from typing import Any, Callable

from app.config import CACHE_TTL_SECONDS


class LookupCache:
    """Remembers answers by key for a limited time.

    Example: cache.set(("osv_ids", "lodash", "4.17.15"), ["GHSA-..."]);
             cache.get(("osv_ids", "lodash", "4.17.15")) -> ["GHSA-..."]
    """

    def __init__(self, ttl_seconds: float = CACHE_TTL_SECONDS, clock: Callable[[], float] = time.monotonic) -> None:
        self._ttl_seconds = ttl_seconds
        self._clock = clock
        self._entries: dict[tuple, tuple[float, Any]] = {}

    def get(self, key: tuple) -> Any | None:
        """Return the remembered answer, or None if unknown or expired."""
        entry = self._entries.get(key)
        if entry is None:
            return None
        saved_at, value = entry
        if self._clock() - saved_at > self._ttl_seconds:
            del self._entries[key]
            return None
        return value

    def set(self, key: tuple, value: Any) -> None:
        """Remember an answer."""
        self._entries[key] = (self._clock(), value)


# One shared cache for the whole server.
shared_cache = LookupCache()
