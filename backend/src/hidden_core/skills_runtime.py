"""Read-only runtime adapters for the /ghost and /switch agent skills.

These workflows produce preflight decisions only. They never change routes,
credentials, provider configuration, or protected resources.
"""
from __future__ import annotations

import os
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field, model_validator

from hidden_core.models import EvaluationRequest
from hidden_core.optimizer import OptimizationRequest, recommend
from hidden_core.pep import PolicyEnforcementPoint
from hidden_core.policy import PolicyEngine
from hidden_core.resilience import ResilienceEngine
from hidden_core.risk import RiskAssessmentRequest, RiskEngine


class GhostSimulationRequest(EvaluationRequest):
    risk: RiskAssessmentRequest | None = None
    health_entity_id: str | None = Field(default=None, min_length=1, max_length=160)

    @model_validator(mode="after")
    def validate_technical_context(self):
        allowed = {
            "environment", "tenant_id", "region", "channel", "request_type",
            "data_classification", "priority", "model_id", "provider_id",
            "latency_ms", "token_count", "cost_estimate", "request_size_bytes",
        }
        for key, value in self.context.items():
            if key not in allowed:
                raise ValueError("Ghost context accepts technical metadata keys only")
            if not isinstance(value, (str, int, float, bool, type(None))):
                raise ValueError("Ghost context values must be scalar technical metadata")
            if isinstance(value, str) and len(value) > 256:
                raise ValueError("Ghost context strings must not exceed 256 characters")
        return self

    @model_validator(mode="after")
    def validate_risk_scope(self):
        if self.risk is not None and (
            self.risk.agent_id != self.subject
            or self.risk.action != self.action
            or self.risk.resource != self.resource
        ):
            raise ValueError("Risk metadata must match the simulated subject, action and resource")
        return self


class SwitchPreflightRequest(BaseModel):
    subject: str = Field(min_length=1, max_length=200)
    target_model_id: str = Field(min_length=1, max_length=160)
    resource: str = Field(min_length=1, max_length=500)
    optimization: OptimizationRequest
    risk: RiskAssessmentRequest
    credential_reference: str | None = Field(default=None, max_length=200)
    health_entity_id: str | None = Field(default=None, max_length=160)

    @model_validator(mode="after")
    def validate_preflight_scope(self):
        if (
            self.risk.agent_id != self.subject
            or self.risk.action != "model.switch"
            or self.risk.resource != self.resource
        ):
            raise ValueError("Risk metadata must match the model.switch subject and resource")
        if self.target_model_id == self.optimization.current_model_id:
            raise ValueError("Target model must differ from the current model")
        if self.resource != f"model:{self.target_model_id}":
            raise ValueError("Switch resource must exactly match the target model")
        candidate_ids = {candidate.model_id for candidate in self.optimization.candidates}
        if self.target_model_id not in candidate_ids:
            raise ValueError("Target model must exist in the optimizer candidate set")
        if self.optimization.current_model_id not in candidate_ids:
            raise ValueError("Current model must exist in the optimizer candidate set")
        return self


def _entity_health(engine: ResilienceEngine, entity_id: str | None) -> dict[str, Any] | None:
    if not entity_id:
        return None
    snapshot = engine.snapshot()
    return next(
        (item for item in snapshot["entities"] if item["entity_id"] == entity_id),
        None,
    )


def simulate_ghost(
    request: GhostSimulationRequest,
    *,
    policy_engine: PolicyEngine,
    risk_engine: RiskEngine,
    resilience_engine: ResilienceEngine,
) -> dict[str, Any]:
    """Evaluate policy/risk/health without writing telemetry or executing a callback."""
    pep = PolicyEnforcementPoint(policy_engine, risk_engine)
    result = pep.evaluate(
        subject=request.subject,
        action=request.action,
        resource=request.resource,
        context=request.context,
        risk=request.risk,
    )
    risk_result = (
        risk_engine.assess(request.risk).model_dump(mode="json")
        if request.risk is not None
        else None
    )
    health = _entity_health(
        resilience_engine, request.health_entity_id or request.resource
    )
    return {
        "simulation_id": str(uuid4()),
        "skill": "ghost",
        "skill_version": "1.1",
        "mode": "SIMULATED",
        "decision": result.decision,
        "reason": result.reason,
        "policy_id": result.policy_id,
        "risk_assessment": risk_result,
        "resilience": health or {"status": "not_observed", "entity_id": request.health_entity_id or request.resource},
        "executed": False,
        "protected_callback_invoked": False,
        "state_changed": False,
        "tests_to_run": [
            "Verify explicit policy and default-deny behavior.",
            "Validate risk metadata against the authenticated workload and exact resource.",
            "Confirm downstream PEP rejects DENY/HOLD and consumes an ALLOW permit once.",
        ],
        "rollback_plan": "No state was changed; no rollback is required.",
        "business_payload_inspected": False,
    }


def _credential_reference_configured(reference: str | None) -> bool:
    if not reference or not reference.startswith("env:"):
        return False
    name = reference[4:].strip()
    return bool(name and os.getenv(name))


def preflight_switch(
    request: SwitchPreflightRequest,
    *,
    policy_engine: PolicyEngine,
    risk_engine: RiskEngine,
    resilience_engine: ResilienceEngine,
) -> dict[str, Any]:
    """Build a policy/risk/optimizer/health preflight; never switches a live route."""
    enforcement = PolicyEnforcementPoint(policy_engine, risk_engine).evaluate(
        subject=request.subject,
        action="model.switch",
        resource=request.resource,
        risk=request.risk,
    )
    risk_result = risk_engine.assess(request.risk)
    optimization = recommend(request.optimization)
    target = next(
        item for item in optimization.candidates
        if item.model_id == request.target_model_id
    )
    health = _entity_health(
        resilience_engine, request.health_entity_id or request.target_model_id
    )
    credential_ready = _credential_reference_configured(request.credential_reference)
    health_ready = bool(
        health
        and health["entity_type"] == "resource"
        and health["circuit_breaker"] == "closed"
        and health["sample_count"] >= resilience_engine.min_samples
    )
    policy_ready = enforcement.decision == "allow"
    risk_ready = risk_result.recommended_action not in {"require_approval", "block"}
    optimizer_ready = target.eligible and optimization.recommended_model_id == request.target_model_id
    adapter_available = False  # No live provider adapter is registered in this prototype.

    checks = [
        {"name": "policy_and_pep", "passed": policy_ready, "detail": enforcement.reason, "policy_id": enforcement.policy_id},
        {"name": "risk", "passed": risk_ready, "detail": risk_result.recommended_action, "score": risk_result.score},
        {"name": "target_candidate", "passed": target.eligible, "detail": target.exclusion_reasons},
        {"name": "optimizer_preference", "passed": optimizer_ready, "detail": optimization.recommended_model_id},
        {"name": "credential_reference", "passed": credential_ready, "detail": "reference only; secret value never returned"},
        {"name": "resilience_health", "passed": health_ready, "detail": health or "no recent health samples"},
        {"name": "provider_adapter", "passed": adapter_available, "detail": "live provider adapter is not implemented"},
    ]
    preflight_passed = all(item["passed"] for item in checks)
    return {
        "preflight_id": str(uuid4()),
        "skill": "switch",
        "skill_version": "1.1",
        "mode": "DRY_RUN",
        "subject": request.subject,
        "source_model_id": request.optimization.current_model_id,
        "target_model_id": request.target_model_id,
        "policy_id": enforcement.policy_id,
        "risk_assessment": risk_result.model_dump(mode="json"),
        "optimization": optimization.model_dump(mode="json"),
        "target_candidate": target.model_dump(mode="json"),
        "resilience": health or {"status": "not_observed"},
        "checks": checks,
        "preflight_passed": preflight_passed,
        "ready_for_execution": False,
        "recommendation": (
            "switch_candidate" if preflight_passed else
            "hold" if enforcement.decision == "hold"
            else "deny" if enforcement.decision == "deny"
            else "hold"
        ),
        "execution_mode": "recommendation_only",
        "executed": False,
        "live_switch_supported": False,
        "rollback_plan": "No route or provider state was changed. A future adapter must record the prior route and restore it on failed health checks.",
        "business_payload_inspected": False,
    }
