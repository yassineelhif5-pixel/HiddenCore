"""Thread-safe bounded in-memory hash-chain audit prototype.

For production, export signed checkpoints to immutable durable storage.
"""
import hashlib
import json
import os
import threading
from datetime import UTC, datetime
from typing import Any


class AuditChain:
    """Bounded hash chain with a retained anchor for verification after eviction."""

    def __init__(self, max_events: int | None = None) -> None:
        configured = int(os.getenv("HC_AUDIT_MAX_EVENTS", "10000"))
        self.max_events = max(100, max_events if max_events is not None else configured)
        self._events: list[dict[str, Any]] = []
        self._anchor_sequence = 0
        self._anchor_hash = "0" * 64
        self._lock = threading.RLock()

    def append(
        self,
        *,
        subject: str,
        action: str,
        resource: str,
        decision: str,
    ) -> dict[str, Any]:
        with self._lock:
            previous_hash = self._events[-1]["event_hash"] if self._events else self._anchor_hash
            sequence = self._anchor_sequence + len(self._events) + 1
            event = {
                "sequence": sequence,
                "timestamp": datetime.now(UTC).isoformat(),
                "subject": subject,
                "action": action,
                "resource": resource,
                "decision": decision,
                "previous_hash": previous_hash,
            }
            payload = json.dumps(event, sort_keys=True, separators=(",", ":")).encode()
            event["event_hash"] = hashlib.sha256(payload).hexdigest()
            self._events.append(event)
            if len(self._events) > self.max_events:
                evicted = self._events.pop(0)
                self._anchor_sequence = evicted["sequence"]
                self._anchor_hash = evicted["event_hash"]
            return event.copy()

    def verify(self) -> bool:
        with self._lock:
            previous_hash = self._anchor_hash
            expected_sequence = self._anchor_sequence + 1
            for event in self._events:
                if event["sequence"] != expected_sequence or event["previous_hash"] != previous_hash:
                    return False
                payload = {key: value for key, value in event.items() if key != "event_hash"}
                canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
                digest = hashlib.sha256(canonical).hexdigest()
                if digest != event["event_hash"]:
                    return False
                previous_hash = digest
                expected_sequence += 1
            return True

    def list_events(self) -> list[dict[str, Any]]:
        with self._lock:
            return [event.copy() for event in self._events]
