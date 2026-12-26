"""HC-RESILIENCE: explainable early-warning and circuit-breaker engine.

Consumes technical runtime metadata only; never inspects business payloads.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from statistics import median
from threading import RLock
from collections.abc import Callable
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, Field


class RuntimeObservation(BaseModel):
    entity_id: str = Field(min_length=1, max_length=160)
    entity_type: Literal["resource", "agent"]
    success: bool
    latency_ms: float = Field(ge=0, le=3_600_000)
    timeout: bool = False
    retry_count: int = Field(default=0, ge=0, le=100)
    queue_depth: int = Field(default=0, ge=0)
    capacity: int | None = Field(default=None, ge=1)
    error_class: str | None = Field(default=None, max_length=100)
    timestamp: datetime | None = None


@dataclass
class EntityWindow:
    observations: deque = field(default_factory=lambda: deque(maxlen=240))
    consecutive_failures: int = 0
    breaker_state: str = "closed"
    opened_at: datetime | None = None
    half_open_successes: int = 0
    latency_ewma: float | None = None
    last_transition: datetime | None = None


class ResilienceEngine:
    """Median/MAD outlier detection, EWMA trend, hysteresis and circuit breaker."""

    def __init__(self, min_samples: int = 12, window_size: int = 240,
                 cooldown_seconds: int = 30, recovery_successes: int = 3,
                 max_entities: int = 5000,
                 clock: Callable[[], datetime] | None = None):
        self.window_size = max(30, window_size)
        self.min_samples = min(self.window_size, max(6, min_samples))
        self.max_entities = max(100, max_entities)
        self.clock = clock or (lambda: datetime.now(UTC))
        self.cooldown = timedelta(seconds=max(5, cooldown_seconds))
        self.recovery_successes = max(2, recovery_successes)
        self._states: dict[tuple[str, str], EntityWindow] = {}
        self._lock = RLock()

    @staticmethod
    def _clamp(value: float) -> float:
        return max(0.0, min(100.0, value))

    @staticmethod
    def _mad(values: list[float], center: float) -> float:
        return median([abs(value - center) for value in values]) if values else 0.0

    def observe(self, observation: RuntimeObservation) -> dict[str, object]:
        # Circuit-breaker timing uses server receive time, never caller-supplied timestamps.
        now = self.clock()
        if now.tzinfo is None:
            now = now.replace(tzinfo=UTC)
        key = (observation.entity_type, observation.entity_id)

        with self._lock:
            state = self._states.get(key)
            if state is None:
                # Bound cardinality so arbitrary IDs cannot exhaust memory.
                if len(self._states) >= self.max_entities:
                    self._states.pop(next(iter(self._states)))
                state = EntityWindow(observations=deque(maxlen=self.window_size))
                self._states[key] = state
            current_sample = {
                "success": observation.success and not observation.timeout,
                "latency_ms": observation.latency_ms,
                "retry_count": observation.retry_count,
                "queue_depth": observation.queue_depth,
                "capacity": observation.capacity,
            }
            state.observations.append(current_sample)
            if observation.success and not observation.timeout:
                state.consecutive_failures = 0
                if state.breaker_state == "half_open":
                    state.half_open_successes += 1
            else:
                state.consecutive_failures += 1
                state.half_open_successes = 0

            samples = list(state.observations)
            error_rate = sum(not x["success"] for x in samples) / len(samples)
            latencies = [float(x["latency_ms"]) for x in samples if x["success"]]
            baseline_values = latencies[:-1] if len(latencies) > 3 else []
            baseline = median(baseline_values) if baseline_values else None
            mad = self._mad(baseline_values, baseline) if baseline is not None else 0.0
            latency_ratio = observation.latency_ms / max(1.0, baseline or observation.latency_ms)
            robust_z = (0.6745 * (observation.latency_ms - baseline) / max(1.0, mad)
                        if baseline is not None else 0.0)
            alpha = 0.2
            state.latency_ewma = (
                observation.latency_ms if state.latency_ewma is None
                else alpha * observation.latency_ms + (1 - alpha) * state.latency_ewma
            )
            queue_ratio = observation.queue_depth / observation.capacity if observation.capacity else 0.0
            retry_rate = sum(x["retry_count"] > 0 for x in samples) / len(samples)
            sample_count = len(samples)
            ewma_ratio = state.latency_ewma / max(1.0, baseline or observation.latency_ms)

            score = (
                48.0 * error_rate
                + 18.0 * min(1.0, max(0.0, (latency_ratio - 1.0) / 3.0))
                + 12.0 * min(1.0, max(0.0, (robust_z - 2.0) / 6.0))
                + 12.0 * min(1.0, max(0.0, (ewma_ratio - 1.0) / 2.0))
                + 14.0 * min(1.0, queue_ratio)
                + 8.0 * retry_rate
            )
            if state.consecutive_failures >= 3:
                score += min(25.0, 8.0 * (state.consecutive_failures - 2))
            score = round(self._clamp(score), 1)
            enough_data = sample_count >= self.min_samples

            recovered = False
            if (state.breaker_state == "open" and state.opened_at
                    and now - state.opened_at >= self.cooldown):
                state.breaker_state = "half_open"
                # The observation that ends the cooldown is itself the first probe
                # when it is successful.
                state.half_open_successes = (
                    1 if observation.success and not observation.timeout else 0
                )
                state.last_transition = now

            if state.breaker_state == "half_open":
                if state.consecutive_failures:
                    state.breaker_state = "open"
                    state.opened_at = now
                    state.last_transition = now
                elif state.half_open_successes >= self.recovery_successes:
                    state.breaker_state = "closed"
                    state.opened_at = None
                    state.last_transition = now
                    # Discard stale pre-recovery failures so they cannot immediately
                    # retrip the breaker after successful half-open probes.
                    state.observations.clear()
                    state.observations.append(current_sample)
                    samples = [current_sample]
                    error_rate = 0.0
                    baseline = None
                    mad = 0.0
                    latency_ratio = 1.0
                    robust_z = 0.0
                    retry_rate = 1.0 if current_sample["retry_count"] > 0 else 0.0
                    ewma_ratio = 1.0
                    sample_count = 1
                    score = round(self._clamp(
                        14.0 * min(1.0, queue_ratio) + 8.0 * retry_rate
                    ), 1)
                    enough_data = False
                    recovered = True

            if not recovered and state.breaker_state == "closed" and (
                state.consecutive_failures >= 5
                or (enough_data and error_rate >= 0.50 and score >= 65)
                or (enough_data and queue_ratio >= 1.0 and error_rate >= 0.20)
            ):
                state.breaker_state = "open"
                state.opened_at = now
                state.last_transition = now

            if state.breaker_state == "open":
                status, recommendation = "critical", "failover_or_hold"
            elif not enough_data:
                status, recommendation = "warming_up", "observe"
            elif score >= 65:
                status, recommendation = "critical", "failover_or_hold"
            elif score >= 40:
                status, recommendation = "degraded", "throttle_and_route_around"
            elif score >= 22:
                status, recommendation = "warning", "monitor_and_reduce_load"
            else:
                status, recommendation = "healthy", "continue"

            signals = []
            if error_rate >= 0.10:
                signals.append("elevated_error_rate")
            if baseline is not None and latency_ratio >= 1.8:
                signals.append("latency_regression")
            if robust_z >= 3:
                signals.append("latency_outlier")
            if ewma_ratio >= 1.5:
                signals.append("latency_trend_degradation")
            if observation.capacity and queue_ratio >= 0.8:
                signals.append("queue_near_capacity")
            if retry_rate >= 0.25:
                signals.append("retry_pressure")
            if state.consecutive_failures >= 3:
                signals.append("consecutive_failures")

            return {
                "observation_id": str(uuid4()),
                "entity_id": observation.entity_id,
                "entity_type": observation.entity_type,
                "status": status,
                "score": score,
                "confidence": "high" if sample_count >= 60 else "medium" if enough_data else "low",
                "sample_count": sample_count,
                "error_rate": round(error_rate, 4),
                "latency_ms": round(observation.latency_ms, 2),
                "baseline_latency_ms": round(baseline, 2) if baseline is not None else None,
                "latency_ewma_ms": round(state.latency_ewma, 2) if state.latency_ewma is not None else None,
                "latency_ewma_ratio": round(ewma_ratio, 2),
                "latency_ratio": round(latency_ratio, 2),
                "queue_ratio": round(queue_ratio, 3),
                "consecutive_failures": state.consecutive_failures,
                "circuit_breaker": state.breaker_state,
                "recommendation": recommendation,
                "signals": signals,
                "business_payload_inspected": False,
                "timestamp": now.isoformat(),
            }

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            entities = []
            for (entity_type, entity_id), state in self._states.items():
                samples = list(state.observations)
                total = len(samples)
                errors = sum(not x["success"] for x in samples)
                entities.append({
                    "entity_id": entity_id, "entity_type": entity_type,
                    "sample_count": total,
                    "error_rate": round(errors / total, 4) if total else 0.0,
                    "circuit_breaker": state.breaker_state,
                    "consecutive_failures": state.consecutive_failures,
                })
            return {
                "engine": "HC-RESILIENCE",
                "algorithm": "median/MAD + EWMA + hysteresis + circuit breaker",
                "entities_tracked": len(entities),
                "max_entities": self.max_entities,
                "entities": sorted(entities, key=lambda x: (x["entity_type"], x["entity_id"])),
                "business_payload_inspected": False,
                "enforcement": "recommendation_only_requires_pep",
            }


resilience_engine = ResilienceEngine()
