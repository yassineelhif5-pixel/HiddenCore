"""Policy Enforcement Point primitives and short-lived signed decisions."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

_KEY_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from hidden_core.policy import PolicyEngine
from hidden_core.replay_store import ReplayStore, ReplayStoreUnavailable, build_replay_store
from hidden_core.risk import RiskAssessmentRequest, RiskEngine
from hidden_core.triad import (
    TriadKeyRegistry,
    TriadVerificationError,
    VerifierAttestation,
    verify_attestation,
)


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
    signature_algorithm: str = "hmac-sha256"
    key_id: str | None = None
    request_id: str | None = None
    request_digest: str | None = None
    policy_version: str | None = None
    approval_waived: bool = False
    approval_required: bool = False


def _decision_payload(decision: SignedDecision) -> dict[str, Any]:
    return {
        "decision_id": decision.decision_id, "subject": decision.subject,
        "action": decision.action, "resource": decision.resource,
        "decision": decision.decision, "reason": decision.reason,
        "policy_id": decision.policy_id, "issued_at": decision.issued_at,
        "expires_at": decision.expires_at,
        "signature_algorithm": decision.signature_algorithm,
        "key_id": decision.key_id,
        "request_id": decision.request_id,
        "request_digest": decision.request_digest,
        "policy_version": decision.policy_version,
        "approval_waived": decision.approval_waived,
        "approval_required": decision.approval_required,
    }


def _decode_key(encoded: str, expected_length: int) -> bytes:
    if not isinstance(encoded, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", encoded):
        raise ValueError("Ed25519 values must use unpadded base64url encoding")
    try:
        padded = encoded + "=" * (-len(encoded) % 4)
        raw = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError("Invalid base64url Ed25519 value") from exc
    if len(raw) != expected_length:
        raise ValueError(f"Ed25519 value must contain exactly {expected_length} bytes")
    return raw


def sign_decision(
    *,
    secret: str | None,
    subject: str,
    action: str,
    resource: str,
    decision: str,
    reason: str,
    policy_id: str | None,
    ttl_seconds: int = 15,
    now: int | None = None,
    algorithm: str = "hmac-sha256",
    ed25519_private_key: str | None = None,
    key_id: str | None = None,
    request_id: str | None = None,
    request_digest: str | None = None,
    policy_version: str | None = None,
    approval_waived: bool = False,
    approval_required: bool = False,
) -> SignedDecision:
    issued_at = int(time.time()) if now is None else now
    unsigned = SignedDecision(
        decision_id=str(uuid4()), subject=subject, action=action, resource=resource,
        decision=decision, reason=reason, policy_id=policy_id, issued_at=issued_at,
        expires_at=issued_at + max(1, min(30, ttl_seconds)), signature="",
        signature_algorithm=algorithm, key_id=key_id,
        request_id=request_id, request_digest=request_digest, policy_version=policy_version,
        approval_waived=approval_waived, approval_required=approval_required,
    )
    raw = json.dumps(_decision_payload(unsigned), sort_keys=True, separators=(",", ":")).encode()
    if algorithm == "hmac-sha256":
        if not secret:
            raise ValueError("HMAC decision signing key is required")
        signature = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    elif algorithm == "ed25519":
        if (
            not ed25519_private_key
            or not key_id
            or not _KEY_ID_PATTERN.fullmatch(key_id)
        ):
            raise ValueError("Ed25519 decision signing requires a valid key ID and private key")
        private_key = Ed25519PrivateKey.from_private_bytes(_decode_key(ed25519_private_key, 32))
        signature = "ed25519=" + base64.urlsafe_b64encode(private_key.sign(raw)).decode().rstrip("=")
    else:
        raise ValueError("Unsupported decision signature algorithm")
    return SignedDecision(**{**_decision_payload(unsigned), "signature": signature})


class PolicyEnforcementPoint:
    """Reusable PEP: DENY/HOLD never invoke the protected callback."""

    RISK_REQUIRED_ACTIONS = (
        "delete", "purge", "export", "permission", "credential", "secret", "publish", "share"
    )

    def __init__(self, policy_engine: PolicyEngine, risk_engine: RiskEngine | None = None) -> None:
        self.policy_engine = policy_engine
        self.risk_engine = risk_engine

    def evaluate(
        self, *, subject: str, action: str, resource: str,
        context: dict[str, Any] | None = None, risk: RiskAssessmentRequest | None = None,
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
                    "deny", f"HC-RISK blocked operation (score {assessment.score})", policy_id, False
                )
            if assessment.recommended_action == "require_approval":
                return EnforcementResult(
                    "hold", f"HC-RISK requires approval (score {assessment.score})",
                    policy_id, False,
                )
        return EnforcementResult("allow", reason, policy_id, False)

    def execute(
        self, operation: Callable[[], Any], *, subject: str, action: str, resource: str,
        context: dict[str, Any] | None = None, risk: RiskAssessmentRequest | None = None,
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
    """Downstream PEP verifier with shared atomic one-time permit consumption."""

    def __init__(
        self, *, max_consumed: int = 100_000, clock=None,
        replay_store: ReplayStore | None = None,
    ) -> None:
        self.max_consumed = max(100, max_consumed)
        self.clock = clock or time.time
        self.replay_store = replay_store or build_replay_store()

    def execute(
        self, decision: SignedDecision, *, secret: str | None, subject: str, action: str,
        resource: str, operation: Callable[[], Any],
        ed25519_public_keys: Mapping[str, str] | None = None,
        triad_attestation: VerifierAttestation | None = None,
        triad_trust_registry: TriadKeyRegistry | None = None,
        require_triad_attestation: bool = False,
    ) -> EnforcementResult:
        if decision.decision != "allow":
            return EnforcementResult(decision.decision, decision.reason, decision.policy_id, False)
        if (decision.subject, decision.action, decision.resource) != (subject, action, resource):
            return EnforcementResult("deny", "permit_scope_mismatch", decision.policy_id, False)
        now = int(self.clock())
        if (
            decision.issued_at > now or decision.expires_at <= now
            or decision.expires_at - decision.issued_at > 30
        ):
            return EnforcementResult("deny", "permit_expired_or_invalid", decision.policy_id, False)
        raw = json.dumps(_decision_payload(decision), sort_keys=True, separators=(",", ":")).encode()
        if decision.signature_algorithm == "hmac-sha256":
            if not secret:
                return EnforcementResult("deny", "permit_verification_key_missing", decision.policy_id, False)
            expected = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
            valid_signature = hmac.compare_digest(expected, decision.signature)
        elif decision.signature_algorithm == "ed25519":
            if (
                not decision.key_id
                or not decision.signature.startswith("ed25519=")
                or (
                    triad_trust_registry is None
                    and (
                        not ed25519_public_keys
                        or decision.key_id not in ed25519_public_keys
                    )
                )
            ):
                return EnforcementResult("deny", "permit_verification_key_missing", decision.policy_id, False)
            try:
                trusted_pdp_key = (
                    triad_trust_registry.resolve(
                        "pdp", "pdp", decision.key_id, now=now
                    )
                    if triad_trust_registry
                    else ed25519_public_keys[decision.key_id]
                )
                public_key = Ed25519PublicKey.from_public_bytes(_decode_key(trusted_pdp_key, 32))
                signature_bytes = _decode_key(decision.signature.removeprefix("ed25519="), 64)
                public_key.verify(signature_bytes, raw)
                valid_signature = True
            except (ValueError, InvalidSignature, TriadVerificationError):
                valid_signature = False
        else:
            return EnforcementResult("deny", "permit_signature_algorithm_unsupported", decision.policy_id, False)
        if not valid_signature:
            return EnforcementResult("deny", "permit_signature_invalid", decision.policy_id, False)
        if require_triad_attestation:
            if decision.signature_algorithm != "ed25519":
                return EnforcementResult(
                    "deny", "triad_requires_ed25519_permit", decision.policy_id, False
                )
            if triad_trust_registry is None:
                return EnforcementResult(
                    "deny", "triad_trust_registry_required", decision.policy_id, False
                )
            if (
                triad_attestation is None
                or not decision.request_id
                or not decision.request_digest
                or not decision.policy_version
            ):
                return EnforcementResult(
                    "deny", "triad_attestation_required", decision.policy_id, False
                )
            if (
                triad_attestation.request_id != decision.request_id
                or triad_attestation.workload_id != subject
                or triad_attestation.pdp_decision_id != decision.decision_id
                or triad_attestation.issued_at < decision.issued_at
                or triad_attestation.expires_at > decision.expires_at
                or not verify_attestation(
                    triad_attestation,
                    trust_registry=triad_trust_registry,
                    expected_request_id=decision.request_id,
                    expected_workload_id=subject,
                    expected_pdp_decision_id=decision.decision_id,
                    expected_request_digest=decision.request_digest,
                    expected_action=action,
                    expected_resource=resource,
                    expected_policy_version=decision.policy_version,
                    clock=self.clock,
                )
            ):
                return EnforcementResult(
                    "deny", "triad_attestation_invalid_or_mismatched", decision.policy_id, False
                )
        try:
            accepted = self.replay_store.consume_once(
                f"permit:{decision.decision_id}", max(1, decision.expires_at - now)
            )
        except ReplayStoreUnavailable:
            return EnforcementResult("deny", "replay_store_unavailable", decision.policy_id, False)
        if not accepted:
            return EnforcementResult("deny", "permit_replay_detected", decision.policy_id, False)
        return EnforcementResult("allow", decision.reason, decision.policy_id, True, operation())


pep_verifier = PermitVerifier()
