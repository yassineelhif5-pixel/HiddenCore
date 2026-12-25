"""Process-local hash-chain audit prototype; use durable immutable storage in production."""
import hashlib
import json
import threading
from datetime import UTC, datetime
from typing import Any


class AuditChain:
    """Thread-safe in-memory hash chain; not immutable or trusted durable storage."""

    def __init__(self) -> None:
        self._events: list[dict[str, Any]] = []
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
            previous_hash = self._events[-1]["event_hash"] if self._events else "0" * 64
            event = {
                "sequence": len(self._events) + 1,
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
            return event.copy()

    def verify(self) -> bool:
        with self._lock:
            previous_hash = "0" * 64
            for index, event in enumerate(self._events, start=1):
                if event["sequence"] != index or event["previous_hash"] != previous_hash:
                    return False
                payload = {key: value for key, value in event.items() if key != "event_hash"}
                canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
                digest = hashlib.sha256(canonical).hexdigest()
                if digest != event["event_hash"]:
                    return False
                previous_hash = digest
            return True

    def list_events(self) -> list[dict[str, Any]]:
        with self._lock:
            return [event.copy() for event in self._events]
