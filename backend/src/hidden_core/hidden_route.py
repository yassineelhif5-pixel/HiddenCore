"""HIDDEN ROUTE: metadata-driven policy routing and safe adaptation planning.

This module never executes retries, switches models, translates payloads or mutates
agent quarantine state. It selects a constrained plan; protected execution remains
at the downstream PEP.
"""
from __future__ import annotations

import os
import tempfile
import threading
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from hidden_core.pep import EnforcementResult, PolicyEnforcementPoint
from hidden_core.risk import RiskAssessmentRequest

RouteTrigger = Literal[
    "api_error", "latency", "risk", "content_verification",
    "agent_health", "language_mismatch", "manual", "any",
]
RouteAction = Literal[
    "verify_with_hidden_core", "hold_for_review", "block", "retry_safe",
    "fallback_model", "quarantine_agent", "normalize_contract",
    "translate_communication",
]


class RouteRule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rule_id: str = Field(default_factory=lambda: str(uuid4()), min_length=1, max_length=80)
    name: str = Field(min_length=2, max_length=120)
    enabled: bool = True
    priority: int = Field(default=100, ge=1, le=10000)
    trigger: RouteTrigger
    route_action: RouteAction = "verify_with_hidden_core"
    agent_id: str | None = Field(default=None, max_length=200)
    operation: str | None = Field(default=None, max_length=200)
    resource_prefix: str | None = Field(default=None, max_length=300)
    min_status_code: int = Field(default=400, ge=400, le=599)
    min_latency_ms: int = Field(default=1500, ge=1, le=600000)
    max_failure_count: int = Field(default=1, ge=1, le=1000)
    min_risk_score: int = Field(default=50, ge=1, le=100)
    content_verification: Literal["failed", "unknown", "passed"] = "failed"
    agent_health: Literal["degraded", "unhealthy", "healthy"] = "degraded"
    target_model_id: str | None = Field(default=None, max_length=160)
    target_language: str | None = Field(default=None, min_length=2, max_length=20)

    @model_validator(mode="after")
    def validate_action_parameters(self):
        if self.trigger == "language_mismatch" and self.route_action == "translate_communication" and not self.target_language:
            raise ValueError("A target_language is required for translation rules")
        if self.route_action == "fallback_model" and not self.target_model_id:
            raise ValueError("A target_model_id is required for fallback_model rules")
        return self


class RouteRuleSet(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int = Field(default=1, ge=1)
    rules: list[RouteRule] = Field(default_factory=list, max_length=200)

    @model_validator(mode="after")
    def validate_unique_rule_ids(self):
        ids = [rule.rule_id for rule in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("Route rule IDs must be unique")
        return self


class RouteSignal(BaseModel):
    model_config = ConfigDict(extra="forbid")
    subject: str = Field(min_length=1, max_length=200)
    action: str = Field(min_length=1, max_length=200)
    resource: str = Field(min_length=1, max_length=500)
    event_type: Literal[
        "normal", "api_error", "latency", "risk", "content_verification",
        "agent_health", "language_mismatch", "manual",
    ] = "normal"
    api_status_code: int | None = Field(default=None, ge=100, le=599)
    error_code: str | None = Field(default=None, max_length=100)
    latency_ms: int | None = Field(default=None, ge=0, le=3600000)
    failure_count: int = Field(default=0, ge=0, le=100000)
    risk_score: int | None = Field(default=None, ge=0, le=100)
    content_verification: Literal["passed", "failed", "unknown"] = "unknown"
    agent_health: Literal["healthy", "degraded", "unhealthy"] = "healthy"
    idempotent: bool = False
    source_language: str | None = Field(default=None, max_length=20)
    target_language: str | None = Field(default=None, max_length=20)
    risk: RiskAssessmentRequest | None = None

    @model_validator(mode="after")
    def validate_risk_scope(self):
        if self.risk is not None and (
            self.risk.agent_id != self.subject
            or self.risk.action != self.action
            or self.risk.resource != self.resource
        ):
            raise ValueError("Risk metadata must match the routed subject, action and resource")
        if self.event_type == "language_mismatch" and not self.source_language:
            raise ValueError("source_language is required for language_mismatch events")
        return self


class RouteRuleStore:
    """Atomic local rule persistence; use a persistent volume in deployment."""

    def __init__(self) -> None:
        self.path = Path(os.getenv("HC_ROUTE_RULES_PATH", ".hidden_core/route-rules.json"))
        self.lock = threading.RLock()
        self._rules = self._load()

    def _load(self) -> RouteRuleSet:
        try:
            if self.path.is_file():
                return RouteRuleSet.model_validate_json(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            # Invalid stored rules are never loaded as trusted configuration.
            pass
        return RouteRuleSet()

    def get(self) -> RouteRuleSet:
        with self.lock:
            return self._rules.model_copy(deep=True)

    def replace(self, rules: RouteRuleSet) -> RouteRuleSet:
        with self.lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, temp_name = tempfile.mkstemp(prefix=".hc-routes-", dir=self.path.parent)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(rules.model_dump_json(indent=2))
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(temp_name, 0o600)
                os.replace(temp_name, self.path)
            finally:
                if os.path.exists(temp_name):
                    os.unlink(temp_name)
            self._rules = rules.model_copy(deep=True)
            return self.get()


class HiddenRouteEngine:
    """Select an explainable route plan while preserving PEP decisions as hard limits."""

    def __init__(self, store: RouteRuleStore | None = None):
        self.store = store or RouteRuleStore()

    @staticmethod
    def _matches(rule: RouteRule, signal: RouteSignal) -> bool:
        if not rule.enabled:
            return False
        if rule.trigger not in ("any", signal.event_type):
            return False
        if rule.agent_id and rule.agent_id != signal.subject:
            return False
        if rule.operation and rule.operation != signal.action:
            return False
        if rule.resource_prefix and not signal.resource.startswith(rule.resource_prefix):
            return False
        if rule.trigger == "api_error":
            return signal.api_status_code is not None and signal.api_status_code >= rule.min_status_code
        if rule.trigger == "latency":
            return signal.latency_ms is not None and signal.latency_ms >= rule.min_latency_ms
        if rule.trigger == "risk":
            return signal.risk_score is not None and signal.risk_score >= rule.min_risk_score
        if rule.trigger == "content_verification":
            return signal.content_verification == rule.content_verification
        if rule.trigger == "agent_health":
            return signal.agent_health == rule.agent_health
        if rule.trigger == "language_mismatch":
            return bool(
                signal.source_language
                and (rule.target_language or signal.target_language)
                and signal.source_language.casefold()
                != (rule.target_language or signal.target_language or "").casefold()
            )
        return True

    def evaluate(
        self,
        signal: RouteSignal,
        *,
        pep: PolicyEnforcementPoint,
    ) -> dict[str, object]:
        rules = sorted(
            self.store.get().rules,
            key=lambda rule: (rule.priority, rule.rule_id),
        )
        matched = next((rule for rule in rules if self._matches(rule, signal)), None)
        enforcement: EnforcementResult = pep.evaluate(
            subject=signal.subject,
            action=signal.action,
            resource=signal.resource,
            risk=signal.risk,
        )

        anomaly = signal.event_type != "normal"
        translation_adapter_available = os.getenv(
            "HC_TRANSLATION_ADAPTER_AVAILABLE", "false"
        ).strip().lower() in {"1", "true", "yes", "on"}
        selected_action = matched.route_action if matched else "verify_with_hidden_core"
        reason = "Matched user-defined route rule" if matched else (
            "Anomaly detected; default route sends the operation through HIDDEN CORE"
            if anomaly else "Default route verifies the operation through HIDDEN CORE"
        )
        execution_blockers: list[str] = []
        adjustments: list[str] = []

        # A user rule can make enforcement stricter, never grant permission.
        if enforcement.decision == "deny":
            selected_action = "block"
            reason = "PEP DENY overrides the user routing rule"
        elif enforcement.decision == "hold":
            selected_action = "hold_for_review"
            reason = "PEP HOLD overrides the user routing rule"
        elif matched and matched.route_action == "block":
            enforcement = EnforcementResult("deny", "Blocked by user-defined route rule", matched.rule_id, False)
            selected_action = "block"
        elif matched and matched.route_action == "hold_for_review":
            enforcement = EnforcementResult("hold", "Held by user-defined route rule", matched.rule_id, False)
            selected_action = "hold_for_review"
        elif signal.event_type == "content_verification" and signal.content_verification != "passed":
            selected_action = "hold_for_review"
            enforcement = EnforcementResult("hold", "Content verification failed; manual or trusted revalidation is required", matched.rule_id if matched else None, False)
        elif signal.event_type == "agent_health" and signal.agent_health != "healthy":
            selected_action = "hold_for_review"
            enforcement = EnforcementResult("hold", "Agent health is unhealthy; isolate before further actions", matched.rule_id if matched else None, False)
        elif signal.risk_score is not None and signal.risk is None and signal.risk_score >= getattr(pep.risk_engine, "critical_threshold", 75):
            selected_action = "block"
            enforcement = EnforcementResult("deny", "Trusted risk score reached the critical threshold", matched.rule_id if matched else None, False)
        elif signal.risk_score is not None and signal.risk is None and signal.risk_score >= getattr(pep.risk_engine, "high_threshold", 50):
            selected_action = "hold_for_review"
            enforcement = EnforcementResult("hold", "Trusted risk score requires an approval assessment", matched.rule_id if matched else None, False)
        elif matched and matched.route_action == "retry_safe":
            if not signal.idempotent or signal.failure_count >= matched.max_failure_count:
                selected_action = "hold_for_review"
                enforcement = EnforcementResult(
                    "hold", "Safe retry requires an idempotent action below the retry threshold",
                    matched.rule_id, False,
                )
            else:
                execution_blockers.append("retry_executor_not_implemented")
                adjustments.append("Retry only through an idempotency-aware adapter after PEP verification.")
        elif matched and matched.route_action == "fallback_model":
            execution_blockers.append("provider_failover_adapter_not_implemented")
            adjustments.append(f"Candidate fallback model: {matched.target_model_id}")
        elif matched and matched.route_action == "quarantine_agent":
            execution_blockers.append("quarantine_control_adapter_not_implemented")
            adjustments.append("Operator review is required before changing the agent quarantine state.")
        elif matched and matched.route_action == "normalize_contract":
            execution_blockers.append("schema_adapter_not_implemented")
            adjustments.append("Validate and normalize the API contract before retrying; do not rewrite business payloads.")
        elif matched and matched.route_action == "translate_communication":
            target = matched.target_language or signal.target_language
            if not target:
                selected_action = "hold_for_review"
                enforcement = EnforcementResult("hold", "Translation target language is missing", matched.rule_id, False)
            elif not translation_adapter_available:
                selected_action = "hold_for_review"
                enforcement = EnforcementResult(
                    "hold", "Translation adapter is not registered; no message was translated",
                    matched.rule_id, False,
                )
                execution_blockers.append("translation_adapter_not_configured")
            else:
                adjustments.append(
                    "Translation adapter is registered; it must obtain a separate PEP permit "
                    "and explicit data-egress approval before contacting its provider."
                )
            adjustments.append(
                f"Language adaptation requested: {signal.source_language or 'unknown'} -> {target or 'unspecified'}."
            )
        elif matched and matched.route_action == "verify_with_hidden_core":
            adjustments.append("PEP verification completed for the exact subject/action/resource.")
        elif not matched and anomaly:
            adjustments.append("Apply PEP, risk and resilience checks before the operation continues.")

        return {
            "route_id": str(uuid4()),
            "engine": "HIDDEN ROUTE",
            "engine_version": "0.1",
            "mode": "decision_and_plan_only",
            "subject": signal.subject,
            "action": signal.action,
            "resource": signal.resource,
            "event_type": signal.event_type,
            "matched_rule": matched.model_dump(mode="json") if matched else None,
            "selected_action": selected_action,
            "reason": reason if enforcement.decision == "allow" else enforcement.reason,
            "pep_decision": enforcement.decision,
            "policy_id": enforcement.policy_id,
            "risk_score": signal.risk_score,
            "translation": {
                "required": selected_action == "translate_communication" or (
                    matched is not None and matched.route_action == "translate_communication"
                ),
                "source_language": signal.source_language,
                "target_language": (
                    matched.target_language if matched and matched.target_language
                    else signal.target_language
                ),
                "translated": False,
                "adapter_available": translation_adapter_available,
            },
            "adjustments": adjustments,
            "execution_blockers": execution_blockers,
            "executed": False,
            "live_routing_performed": False,
            "protected_action_authorized": False,
            "execution_note": "HIDDEN ROUTE returns a plan only; a downstream PEP must independently verify a signed permit before any protected side effect.",
        }




class RouteEventStore:
    """Bounded process-local journal of automatic and explicit route evaluations."""

    def __init__(self, max_items: int = 1000) -> None:
        self._items: deque[dict[str, object]] = deque(maxlen=max(100, max_items))
        self._lock = Lock()

    def add(self, event: dict[str, object]) -> dict[str, object]:
        item = dict(event)
        item.setdefault("observed_at", datetime.now(UTC).isoformat())
        with self._lock:
            self._items.append(item)
        return dict(item)

    def list(self, limit: int = 100) -> list[dict[str, object]]:
        with self._lock:
            return [dict(item) for item in reversed(list(self._items)[-limit:])]

    def clear(self) -> None:
        with self._lock:
            self._items.clear()


route_rule_store = RouteRuleStore()
hidden_route_engine = HiddenRouteEngine(route_rule_store)
route_event_store = RouteEventStore(max_items=int(os.getenv("HC_ROUTE_MAX_EVENTS", "1000")))
