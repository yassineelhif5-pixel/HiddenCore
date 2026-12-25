import hashlib
import json
from datetime import datetime, timezone
from typing import Any


class AuditChain:
    """In-memory hash chain demo; this is not immutable or trusted storage."""

    def __init__(self) -> None:
        self._events: list[dict[str, Any]] = []

    def append(
        self,
        *,
        subject: str,
        action: str,
        resource: str,
        decision: str,
    ) -> dict[str, Any]:
        previous_hash = self._events[-1]["event_hash"] if self._events else "0" * 64
        event = {
            "sequence": len(self._events) + 1,
            "timestamp": datetime.now(timezone.utc).isoformat(),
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
        return [event.copy() for event in self._events]
