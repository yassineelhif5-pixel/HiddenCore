from datetime import UTC, datetime
from threading import Lock
from collections import deque
import os
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, Field


class TelemetryEventIn(BaseModel):
    agent_id: str = Field(min_length=1, max_length=160)
    model: str = Field(default="unknown", max_length=160)
    action: str = Field(min_length=1, max_length=200)
    resource: str = Field(default="unspecified", max_length=500)
    decision: Literal["allow", "deny"]
    enforcement: Literal["allowed", "blocked", "not_observed"] = "not_observed"
    observed_effect: bool = False
    severity: Literal["info", "low", "medium", "high", "critical"] = "info"
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0, ge=0)
    trace_id: str | None = Field(default=None, max_length=160)
    details: str = Field(default="", max_length=2000)


class TelemetryEvent(TelemetryEventIn):
    event_id: str
    timestamp: datetime
    total_tokens: int
    possible_bypass: bool


class TelemetryStore:
    """Process-local prototype store. Replace with durable, access-controlled storage."""

    def __init__(self) -> None:
        self.max_events = max(100, int(os.getenv("HC_MEMORY_MAX_EVENTS", "5000")))
        self._events: deque[TelemetryEvent] = deque(maxlen=self.max_events)
        self._lock = Lock()

    def ingest(self, item: TelemetryEventIn) -> TelemetryEvent:
        possible_bypass = item.decision == "deny" and (
            item.enforcement == "allowed" or item.observed_effect
        )
        payload = item.model_dump()
        payload["severity"] = "critical" if possible_bypass else item.severity
        event = TelemetryEvent(
            **payload,
            event_id=str(uuid4()),
            timestamp=datetime.now(UTC),
            total_tokens=item.input_tokens + item.output_tokens,
            possible_bypass=possible_bypass,
        )
        with self._lock:
            self._events.append(event)
        return event

    def list_events(self, limit: int = 100) -> list[TelemetryEvent]:
        with self._lock:
            return list(reversed(list(self._events)[-limit:]))

    def summary(self) -> dict[str, int | float]:
        with self._lock:
            events = list(self._events)
        return {
            "total_events": len(events),
            "allowed": sum(e.decision == "allow" for e in events),
            "denied": sum(e.decision == "deny" for e in events),
            "blocked": sum(e.enforcement == "blocked" for e in events),
            "violations": sum(e.possible_bypass for e in events),
            "tokens": sum(e.total_tokens for e in events),
            "input_tokens": sum(e.input_tokens for e in events),
            "output_tokens": sum(e.output_tokens for e in events),
            "cost_usd": round(sum(e.cost_usd for e in events), 6),
        }


telemetry_store = TelemetryStore()
