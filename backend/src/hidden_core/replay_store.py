"""Atomic one-time-use storage for workload nonces and PEP permits.

Redis is shared across workers/replicas when HC_REDIS_URL is configured.
The in-memory implementation is a development fallback and is process-local.
"""
from __future__ import annotations

import hashlib
import os
import threading
import time
from typing import Protocol


class ReplayStoreUnavailable(RuntimeError):
    """The configured shared replay store could not enforce atomic consumption."""


class ReplayStore(Protocol):
    def consume_once(self, key: str, ttl_seconds: int) -> bool:
        """Atomically reserve key for its TTL; return False when already reserved."""


class MemoryReplayStore:
    """Bounded process-local replay store for development and single-process tests."""

    def __init__(self, *, max_entries: int = 100_000, clock=None) -> None:
        self.max_entries = max(100, max_entries)
        self.clock = clock or time.monotonic
        self._entries: dict[str, float] = {}
        self._lock = threading.Lock()

    def consume_once(self, key: str, ttl_seconds: int) -> bool:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        now = self.clock()
        with self._lock:
            self._entries = {
                item: expires for item, expires in self._entries.items() if expires > now
            }
            if key in self._entries:
                return False
            if len(self._entries) >= self.max_entries:
                return False
            self._entries[key] = now + ttl_seconds
            return True


class RedisReplayStore:
    """Cross-worker replay protection using Redis SET NX EX (one atomic operation)."""

    def __init__(self, url: str, *, prefix: str = "hidden-core:replay:") -> None:
        try:
            from redis import Redis
        except ImportError as exc:
            raise RuntimeError("Install hidden-core[redis] to use HC_REDIS_URL") from exc
        self.client = Redis.from_url(
            url, decode_responses=True, socket_connect_timeout=2, socket_timeout=2
        )
        self.prefix = prefix

    def consume_once(self, key: str, ttl_seconds: int) -> bool:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        digest = hashlib.sha256(key.encode()).hexdigest()
        try:
            result = self.client.set(self.prefix + digest, "1", nx=True, ex=ttl_seconds)
        except Exception as exc:
            from redis.exceptions import RedisError
            if isinstance(exc, RedisError):
                raise ReplayStoreUnavailable("Redis replay store is unavailable") from exc
            raise
        return bool(result)


def build_replay_store() -> ReplayStore:
    url = os.getenv("HC_REDIS_URL", "").strip()
    if url:
        return RedisReplayStore(url)
    return MemoryReplayStore()
