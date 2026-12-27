"""Fail-closed client SDK for authorizing protected operations with HIDDEN CORE.

Only technical authorization metadata is sent to HIDDEN CORE. Protected business payloads
stay in the calling service, and the protected callback is never automatically retried.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import secrets
import time
from collections.abc import Callable, Mapping
from typing import Any, Self, TypeVar

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

T = TypeVar("T")
_KEY_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


class PEPClientError(RuntimeError):
    """Base exception for authorization or permit verification failures."""


class AuthorizationDenied(PEPClientError):
    """HIDDEN CORE did not return a verified ALLOW decision."""


class PermitVerificationError(PEPClientError):
    """The returned authorization permit is invalid or cannot be trusted."""


class RouteEvaluationError(PEPClientError):
    """HIDDEN ROUTE could not return a valid route plan."""


def _canonical_json(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _decode_base64url(value: str, expected_length: int, label: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError(f"{label} must use unpadded base64url encoding")
    try:
        raw = base64.b64decode(
            value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
        )
    except (ValueError, binascii.Error) as exc:
        raise ValueError(f"Invalid base64url {label}") from exc
    if len(raw) != expected_length:
        raise ValueError(f"{label} must contain exactly {expected_length} bytes")
    return raw


def _decision_payload(permit: Mapping[str, Any]) -> dict[str, Any]:
    fields = (
        "decision_id", "subject", "action", "resource", "decision", "reason",
        "policy_id", "issued_at", "expires_at", "signature_algorithm", "key_id",
        "request_id", "request_digest", "policy_version", "approval_waived",
        "approval_required",
    )
    try:
        return {key: permit[key] for key in fields}
    except KeyError as exc:
        raise PermitVerificationError(f"Permit is missing required field: {exc.args[0]}") from exc


class PEPClient:
    """Authorize a protected operation before invoking its local callback.

    Workload requests use per-agent HMAC-SHA256 credentials. Decision permits can be
    verified with HMAC-SHA256 or an Ed25519 public key pinned by key ID. All failures
    prevent callback execution.
    """

    def __init__(
        self,
        *,
        base_url: str,
        agent_id: str,
        workload_secret: str,
        decision_verification_key: str | None = None,
        decision_verification_public_keys: Mapping[str, str] | None = None,
        timeout_seconds: float = 5.0,
        clock: Callable[[], float] = time.time,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if len(workload_secret.encode()) < 32:
            raise ValueError("workload_secret must contain at least 32 bytes")
        if decision_verification_key is not None and len(decision_verification_key.encode()) < 32:
            raise ValueError("decision_verification_key must contain at least 32 bytes")
        if not agent_id or len(agent_id) > 200:
            raise ValueError("agent_id must contain between 1 and 200 characters")
        public_keys: dict[str, bytes] = {}
        for key_id, encoded_key in (decision_verification_public_keys or {}).items():
            if not isinstance(key_id, str) or not _KEY_ID_PATTERN.fullmatch(key_id):
                raise ValueError("Ed25519 public-key IDs must be valid key identifiers")
            public_keys[key_id] = _decode_base64url(encoded_key, 32, "Ed25519 public key")
        if decision_verification_key is None and not public_keys:
            raise ValueError("Configure an HMAC decision key or at least one Ed25519 public key")

        self.agent_id = agent_id
        self.workload_secret = workload_secret
        self.decision_verification_key = decision_verification_key
        self.decision_verification_public_keys = public_keys
        self.clock = clock
        self.client = httpx.Client(
            base_url=base_url.rstrip("/"),
            timeout=timeout_seconds,
            follow_redirects=False,
            transport=transport,
        )

    def close(self) -> None:
        self.client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def authorize(
        self,
        *,
        action: str,
        resource: str,
        context: Mapping[str, str | int | float | bool | None] | None = None,
        risk: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Request and verify a short-lived permit; raise unless it is a valid ALLOW."""
        if not action or len(action) > 200 or not resource or len(resource) > 500:
            raise ValueError("action and resource must be non-empty and within API limits")
        payload: dict[str, Any] = {
            "subject": self.agent_id,
            "action": action,
            "resource": resource,
            "context": dict(context or {}),
            # PEPAuthorizationRequest includes this optional field as JSON null when absent.
            "risk": dict(risk) if risk is not None else None,
        }

        timestamp = str(int(self.clock()))
        nonce = secrets.token_urlsafe(24)
        body_hash = hashlib.sha256(_canonical_json(payload)).hexdigest()
        message = (
            f"HC-WORKLOAD-V1\n{self.agent_id}\nPOST\n/v1/pep/authorize\n"
            f"{timestamp}\n{nonce}\n{body_hash}"
        ).encode()
        signature = "sha256=" + hmac.new(
            self.workload_secret.encode(), message, hashlib.sha256
        ).hexdigest()

        try:
            response = self.client.post(
                "/v1/pep/authorize",
                json=payload,
                headers={
                    "X-HC-Agent-ID": self.agent_id,
                    "Authorization": f"Bearer {self.workload_secret}",
                    "X-HC-Timestamp": timestamp,
                    "X-HC-Nonce": nonce,
                    "X-HC-Signature": signature,
                    "X-HC-Signature-Algorithm": "hmac-sha256",
                },
            )
            response.raise_for_status()
            permit = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise AuthorizationDenied("HIDDEN CORE authorization could not be completed") from exc

        if not isinstance(permit, dict):
            raise PermitVerificationError("Authorization response is not an object")
        self._verify_permit(
            permit, subject=self.agent_id, action=action, resource=resource,
            request_id=nonce, request_digest=body_hash,
        )
        return permit

    def evaluate_route(self, signal: Mapping[str, Any]) -> dict[str, Any]:
        """Request a metadata-only HIDDEN ROUTE plan for this authenticated agent.

        This route-plan response is advisory, not a signed execution permit. Any
        protected side effect must still pass through execute() and verify its own PEP
        decision. Message bodies and arbitrary fields are rejected before transmission.
        """
        allowed_fields = {
            "subject", "action", "resource", "event_type", "api_status_code",
            "error_code", "latency_ms", "failure_count", "risk_score",
            "content_verification", "agent_health", "idempotent",
            "source_language", "target_language", "risk",
        }
        payload = dict(signal)
        if set(payload) - allowed_fields:
            raise ValueError("Route signals accept technical metadata fields only")
        if payload.get("subject") != self.agent_id:
            raise ValueError("Route signal subject must match the authenticated agent")
        action = payload.get("action")
        resource = payload.get("resource")
        if not isinstance(action, str) or not action or not isinstance(resource, str) or not resource:
            raise ValueError("Route signal requires non-empty action and resource")

        try:
            response = self.client.post(
                "/v1/route/evaluate",
                json=payload,
                headers={
                    "X-HC-Agent-ID": self.agent_id,
                    "Authorization": f"Bearer {self.workload_secret}",
                    "X-HC-Action": action,
                    "X-HC-Resource": resource,
                },
            )
            response.raise_for_status()
            plan = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise RouteEvaluationError("HIDDEN ROUTE evaluation could not be completed") from exc

        if (
            not isinstance(plan, dict)
            or plan.get("engine") != "HIDDEN ROUTE"
            or plan.get("subject") != self.agent_id
            or plan.get("action") != action
            or plan.get("resource") != resource
            or not isinstance(plan.get("route_id"), str)
        ):
            raise RouteEvaluationError("HIDDEN ROUTE returned a mismatched or invalid plan")
        return plan

    def execute(
        self,
        *,
        action: str,
        resource: str,
        operation: Callable[[], T],
        context: Mapping[str, str | int | float | bool | None] | None = None,
        risk: Mapping[str, Any] | None = None,
    ) -> T:
        """Invoke operation only after receiving a cryptographically verified ALLOW."""
        if not callable(operation):
            raise TypeError("operation must be callable")
        self.authorize(action=action, resource=resource, context=context, risk=risk)
        return operation()

    def _verify_permit(
        self,
        permit: Mapping[str, Any],
        *,
        subject: str,
        action: str,
        resource: str,
        request_id: str,
        request_digest: str,
    ) -> None:
        signed = _decision_payload(permit)
        raw = _canonical_json(signed)
        algorithm = signed["signature_algorithm"]
        signature = permit.get("signature")

        if algorithm == "hmac-sha256":
            if self.decision_verification_key is None:
                raise PermitVerificationError("No HMAC decision verification key is configured")
            if not isinstance(signature, str) or not re.fullmatch(r"sha256=[0-9a-f]{64}", signature):
                raise PermitVerificationError("Missing or malformed HMAC decision signature")
            expected = "sha256=" + hmac.new(
                self.decision_verification_key.encode(), raw, hashlib.sha256
            ).hexdigest()
            if not hmac.compare_digest(expected, signature):
                raise PermitVerificationError("Decision signature verification failed")
        elif algorithm == "ed25519":
            key_id = signed["key_id"]
            if not isinstance(key_id, str) or not _KEY_ID_PATTERN.fullmatch(key_id):
                raise PermitVerificationError("Ed25519 decision key ID is malformed")
            public_key = self.decision_verification_public_keys.get(key_id)
            if public_key is None:
                raise PermitVerificationError("Ed25519 decision key ID is not trusted")
            if not isinstance(signature, str) or not signature.startswith("ed25519="):
                raise PermitVerificationError("Missing or malformed Ed25519 decision signature")
            try:
                signature_bytes = _decode_base64url(
                    signature.removeprefix("ed25519="), 64, "Ed25519 signature"
                )
                Ed25519PublicKey.from_public_bytes(public_key).verify(signature_bytes, raw)
            except (InvalidSignature, ValueError) as exc:
                raise PermitVerificationError("Ed25519 decision signature verification failed") from exc
        else:
            raise PermitVerificationError("Unsupported decision signature algorithm")

        if (
            signed["subject"] != subject
            or signed["action"] != action
            or signed["resource"] != resource
            or signed["request_id"] != request_id
            or signed["request_digest"] != request_digest
        ):
            raise PermitVerificationError("Permit is not bound to this exact operation")
        now = int(self.clock())
        issued_at, expires_at = signed["issued_at"], signed["expires_at"]
        if (
            not isinstance(issued_at, int) or isinstance(issued_at, bool)
            or not isinstance(expires_at, int) or isinstance(expires_at, bool)
            or issued_at > now + 5 or expires_at <= now
            or expires_at <= issued_at or expires_at - issued_at > 30
        ):
            raise PermitVerificationError("Permit is expired or has an invalid validity window")
        if signed["approval_required"] or signed["decision"] != "allow":
            raise AuthorizationDenied(
                f"HIDDEN CORE decision is not ALLOW: {signed['decision']}"
            )
