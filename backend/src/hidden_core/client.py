"""Fail-closed client SDK for authorizing protected operations with HIDDEN CORE.

The SDK sends technical authorization metadata only. It never forwards the protected
operation's business payload to HIDDEN CORE and never retries a protected operation.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable, Mapping
from typing import Any, TypeVar

import httpx

T = TypeVar("T")


class PEPClientError(RuntimeError):
    """Base exception for authorization or permit verification failures."""


class AuthorizationDenied(PEPClientError):
    """HIDDEN CORE did not return a verified ALLOW decision."""


class PermitVerificationError(PEPClientError):
    """The returned authorization permit is invalid or cannot be trusted."""


def _canonical_json(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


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

    HMAC workload authentication and HMAC-SHA256 decision verification are supported.
    Ed25519 decision verification is deliberately rejected until a public-key trust
    registry is configured in this SDK. All failures prevent callback execution.
    """

    def __init__(
        self,
        *,
        base_url: str,
        agent_id: str,
        workload_secret: str,
        decision_verification_key: str,
        timeout_seconds: float = 5.0,
        clock: Callable[[], float] = time.time,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if len(workload_secret.encode("utf-8")) < 32:
            raise ValueError("workload_secret must contain at least 32 bytes")
        if len(decision_verification_key.encode("utf-8")) < 32:
            raise ValueError("decision_verification_key must contain at least 32 bytes")
        if not agent_id or len(agent_id) > 200:
            raise ValueError("agent_id must contain between 1 and 200 characters")
        self.agent_id = agent_id
        self.workload_secret = workload_secret
        self.decision_verification_key = decision_verification_key
        self.clock = clock
        self.client = httpx.Client(
            base_url=base_url.rstrip("/"),
            timeout=timeout_seconds,
            follow_redirects=False,
            transport=transport,
        )

    def close(self) -> None:
        self.client.close()

    def __enter__(self) -> "PEPClient":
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
        }
        if risk is not None:
            payload["risk"] = dict(risk)

        timestamp = str(int(self.clock()))
        nonce = secrets.token_urlsafe(24)
        body_hash = hashlib.sha256(_canonical_json(payload)).hexdigest()
        message = (
            f"HC-WORKLOAD-V1\n{self.agent_id}\nPOST\n/v1/pep/authorize\n"
            f"{timestamp}\n{nonce}\n{body_hash}"
        ).encode("utf-8")
        signature = "sha256=" + hmac.new(
            self.workload_secret.encode("utf-8"), message, hashlib.sha256
        ).hexdigest()

        try:
            response = self.client.post(
                "/v1/pep/authorize",
                json=payload,
                headers={
                    "X-HC-Agent-ID": self.agent_id,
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
        if permit.get("signature_algorithm") != "hmac-sha256":
            raise PermitVerificationError("Unsupported decision signature algorithm")
        signature = permit.get("signature")
        if not isinstance(signature, str) or not signature.startswith("sha256="):
            raise PermitVerificationError("Missing or malformed decision signature")
        raw = _canonical_json(signed)
        expected = "sha256=" + hmac.new(
            self.decision_verification_key.encode("utf-8"), raw, hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected, signature):
            raise PermitVerificationError("Decision signature verification failed")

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
