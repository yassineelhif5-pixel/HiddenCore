"""Policy Enforcement Point primitives and short-lived signed decisions.

The PEP executes a protected callback only after policy/risk evaluation. Remote
decision responses are signed for a downstream PEP to verify at the action boundary.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from hidden_core.policy import PolicyEngine
from hidden_core.risk import RiskAssessmentRequest, RiskEngine


@dataclass(frozen=True)
class EnforcementResult:
    decision: str
    reason: str
    policy_id: str | None
    executed: bool
    output: Any = None


@dataclass(frozen=True)
class SignedDecision:
    decision_id: str
    subject: str
    action: str
    resource: str
    decision: str
    reason: str
    policy_id: str | None
    issued_at: int
    expires_at: int
    signature: str


def _decision_payload(decision: SignedDecision) -> dict[str, Any]:
    return {
        "decision_id": decision.decision_id,
        "subject": decision.subject,
        "action": decision.action,
        "resource": decision.resource,
        "decision": decision.decision,
        "reason": decision.reason,
        "policy_id": decision.policy_id,
        "issued_at": decision.issued_at,
        "expires_at": decision.expires_at,
    }


def sign_decision(
    *,
    secret: str,
    subject: str,
    action: str,
    resource: str,
    decision: str,
    reason: str,
    policy_id: str | None,
    ttl_seconds: int = 15,
    now: int | None = None,
) -> SignedDecision:
    issued_at = int(time.time()) if now is None else now
    unsigned = SignedDecision(
        decision_id=str(uuid4()),
        subject=subject,
        action=action,
        resource=resource,
        decision=decision,
        reason=reason,
        policy_id=policy_id,
        issued_at=issued_at,
        expires_at=issued_at + max(1, min(30, ttl_seconds)),
        signature="",
    )
    raw = json.dumps(_decision_payload(unsigned), sort_keys=True, separators=(",", ":")).encode()
    signature = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    return SignedDecision(**{**_decision_payload(unsigned), "signature": signature})


class PolicyEnforcementPoint:
    """Reusable PEP: the protected operation callback is never called on deny/hold."""

    RISK_REQUIRED_ACTIONS = ("delete", "purge", "export", "permission", "credential", "secret", "publish", "share")

    def __init__(self, policy_engine: PolicyEngine, risk_engine: RiskEngine | None = None) -> None:
        self.policy_engine = policy_engine
        self.risk_engine = risk_engine

    def evaluate(
        self,
        *,
        subject: str,
        action: str,
        resource: str,
        context: dict[str, Any] | None = None,
        risk: RiskAssessmentRequest | None = None,
    ) -> EnforcementResult:
        decision, reason, policy_id = self.policy_engine.evaluate(
            subject, action, resource, context or {}
        )
        if decision != "allow":
            return EnforcementResult(decision, reason, policy_id, False)
        if risk is None and any(term in action.lower() for term in self.RISK_REQUIRED_ACTIONS):
            return EnforcementResult(
                "hold", "HC-RISK metadata is required for this high-impact action",
                policy_id, False,
            )
        if risk is not None and self.risk_engine is not None:
            assessment = self.risk_engine.assess(risk)
            if assessment.recommended_action == "block":
                return EnforcementResult(
                    "deny", f"HC-RISK blocked operation (score {assessment.score})",
                    policy_id, False,
                )
            if assessment.recommended_action == "require_approval":
                return EnforcementResult(
                    "hold", f"HC-RISK requires approval (score {assessment.score})",
                    policy_id, False,
                )
        return EnforcementResult("allow", reason, policy_id, False)

    def execute(
        self,
        operation: Callable[[], Any],
        *,
        subject: str,
        action: str,
        resource: str,
        context: dict[str, Any] | None = None,
        risk: RiskAssessmentRequest | None = None,
    ) -> EnforcementResult:
        result = self.evaluate(
            subject=subject, action=action, resource=resource, context=context, risk=risk
        )
        if result.decision != "allow":
            return result
        return EnforcementResult(
            result.decision, result.reason, result.policy_id, True, operation()
        )


class PermitVerifier:
    """Downstream PEP verifier with exact scope, expiry and one-time-use checks."""

    def __init__(self, *, max_consumed: int = 100_000, clock=None) -> None:
        self.max_consumed = max(100, max_consumed)
        self.clock = clock or time.time
        self._consumed: dict[str, int] = {}
        self._lock = threading.Lock()

    def execute(
        self,
        decision: SignedDecision,
        *,
        secret: str,
        subject: str,
        action: str,
        resource: str,
        operation: Callable[[], Any],
    ) -> EnforcementResult:
        if decision.decision != "allow":
            return EnforcementResult(decision.decision, decision.reason, decision.policy_id, False)
        if (decision.subject, decision.action, decision.resource) != (subject, action, resource):
            return EnforcementResult("deny", "permit_scope_mismatch", decision.policy_id, False)
        now = int(self.clock())
        if decision.issued_at > now or decision.expires_at <= now or decision.expires_at - decision.issued_at > 30:
            return EnforcementResult("deny", "permit_expired_or_invalid", decision.policy_id, False)
        raw = json.dumps(_decision_payload(decision), sort_keys=True, separators=(",", ":")).encode()
        expected = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, decision.signature):
            return EnforcementResult("deny", "permit_signature_invalid", decision.policy_id, False)
        with self._lock:
            self._consumed = {
                key: expiry for key, expiry in self._consumed.items() if expiry >= now
            }
            if decision.decision_id in self._consumed:
                return EnforcementResult("deny", "permit_replay_detected", decision.policy_id, False)
            if len(self._consumed) >= self.max_consumed:
                return EnforcementResult("deny", "permit_store_capacity_reached", decision.policy_id, False)
            self._consumed[decision.decision_id] = decision.expires_at
        return EnforcementResult("allow", decision.reason, decision.policy_id, True, operation())


pep_verifier = PermitVerifier()
