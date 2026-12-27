import base64
import hashlib
import hmac
import json

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hidden_core.client import (
    AuthorizationDenied,
    PEPClient,
    PermitVerificationError,
    RouteEvaluationError,
)


WORKLOAD_SECRET = "w" * 40
DECISION_KEY = "d" * 40
NOW = 1_800_000_000
ED25519_PRIVATE_KEY = Ed25519PrivateKey.generate()
ED25519_PUBLIC_KEY = base64.urlsafe_b64encode(
    ED25519_PRIVATE_KEY.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
).decode().rstrip("=")


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _mock_transport(decision="allow", tamper=False, expired=False, algorithm="hmac-sha256"):
    def handler(request):
        payload = json.loads(request.content)
        assert request.headers["Authorization"] == f"Bearer {WORKLOAD_SECRET}"
        nonce = request.headers["X-HC-Nonce"]
        digest = hashlib.sha256(_canonical(payload)).hexdigest()
        permit = {
            "decision_id": "decision-1",
            "subject": payload["subject"],
            "action": payload["action"],
            "resource": payload["resource"],
            "decision": decision,
            "reason": "test decision",
            "policy_id": "test-policy",
            "issued_at": NOW - 1,
            "expires_at": NOW - 2 if expired else NOW + 10,
            "signature_algorithm": algorithm,
            "key_id": "decision-key-1" if algorithm == "ed25519" else None,
            "request_id": nonce,
            "request_digest": digest,
            "policy_version": "test-v1",
            "approval_waived": False,
            "approval_required": decision == "hold",
        }
        raw = _canonical(permit)
        if algorithm == "ed25519":
            signature = "ed25519=" + base64.urlsafe_b64encode(
                ED25519_PRIVATE_KEY.sign(raw)
            ).decode().rstrip("=")
            permit["signature"] = "ed25519=" + "A" * 86 if tamper else signature
        else:
            signature = "sha256=" + hmac.new(
                DECISION_KEY.encode(), raw, hashlib.sha256
            ).hexdigest()
            permit["signature"] = "sha256=" + "0" * 64 if tamper else signature
        return httpx.Response(200, json=permit)

    return httpx.MockTransport(handler)


def _client(decision="allow", tamper=False, expired=False, algorithm="hmac-sha256"):
    kwargs = {"decision_verification_key": DECISION_KEY}
    if algorithm == "ed25519":
        kwargs = {"decision_verification_public_keys": {"decision-key-1": ED25519_PUBLIC_KEY}}
    return PEPClient(
        base_url="https://hidden-core.test",
        agent_id="agent:test",
        workload_secret=WORKLOAD_SECRET,
        clock=lambda: NOW,
        transport=_mock_transport(decision, tamper, expired, algorithm),
        **kwargs,
    )


def test_evaluate_route_sends_only_allowlisted_metadata_and_checks_binding():
    captured = []

    def handler(request):
        payload = json.loads(request.content)
        captured.append((payload, dict(request.headers)))
        return httpx.Response(200, json={
            "route_id": "route-123",
            "engine": "HIDDEN ROUTE",
            "subject": "agent:test",
            "action": "message.send",
            "resource": "message:123",
            "selected_action": "translate_communication",
            "pep_decision": "allow",
        })

    with PEPClient(
        base_url="https://hidden-core.test",
        agent_id="agent:test",
        workload_secret=WORKLOAD_SECRET,
        decision_verification_key=DECISION_KEY,
        clock=lambda: NOW,
        transport=httpx.MockTransport(handler),
    ) as client:
        plan = client.evaluate_route({
            "subject": "agent:test",
            "action": "message.send",
            "resource": "message:123",
            "event_type": "language_mismatch",
            "source_language": "en",
            "target_language": "fr",
        })

    payload, headers = captured[0]
    assert plan["route_id"] == "route-123"
    assert payload["source_language"] == "en"
    assert headers["authorization"] == f"Bearer {WORKLOAD_SECRET}"
    assert headers["x-hc-agent-id"] == "agent:test"


def test_evaluate_route_rejects_business_content_before_transmission():
    with PEPClient(
        base_url="https://hidden-core.test",
        agent_id="agent:test",
        workload_secret=WORKLOAD_SECRET,
        decision_verification_key=DECISION_KEY,
        clock=lambda: NOW,
        transport=httpx.MockTransport(lambda request: pytest.fail("unexpected request")),
    ) as client, pytest.raises(ValueError):
        client.evaluate_route({
            "subject": "agent:test",
            "action": "message.send",
            "resource": "message:123",
            "message_body": "must not be sent",
        })


def test_evaluate_route_rejects_mismatched_response_binding():
    with PEPClient(
        base_url="https://hidden-core.test",
        agent_id="agent:test",
        workload_secret=WORKLOAD_SECRET,
        decision_verification_key=DECISION_KEY,
        clock=lambda: NOW,
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={
            "route_id": "route-123",
            "engine": "HIDDEN ROUTE",
            "subject": "agent:other",
            "action": "message.send",
            "resource": "message:123",
        })),
    ) as client, pytest.raises(RouteEvaluationError, match="mismatched or invalid plan"):
        client.evaluate_route({
            "subject": "agent:test",
            "action": "message.send",
            "resource": "message:123",
        })


def test_execute_calls_operation_only_after_verified_allow():
    calls = []
    with _client() as client:
        result = client.execute(
            action="document.read",
            resource="document:123",
            operation=lambda: calls.append("executed") or "ok",
        )
    assert result == "ok"
    assert calls == ["executed"]


def test_ed25519_permit_is_verified_before_execution():
    calls = []
    with _client(algorithm="ed25519") as client:
        result = client.execute(
            action="document.read",
            resource="document:123",
            operation=lambda: calls.append("executed") or "ok",
        )
    assert result == "ok"
    assert calls == ["executed"]


def test_untrusted_ed25519_key_id_never_executes_operation():
    calls = []
    with _client(algorithm="ed25519") as client, pytest.raises(PermitVerificationError):
        client.decision_verification_public_keys.clear()
        client.execute(
            action="document.read",
            resource="document:123",
            operation=lambda: calls.append("executed"),
        )
    assert calls == []


@pytest.mark.parametrize("decision", ["deny", "hold"])
def test_non_allow_decision_never_executes_operation(decision):
    calls = []
    with _client(decision=decision) as client, pytest.raises(AuthorizationDenied):
        client.execute(
            action="document.read",
            resource="document:123",
            operation=lambda: calls.append("executed"),
        )
    assert calls == []


def test_invalid_signature_never_executes_operation():
    calls = []
    with _client(tamper=True) as client, pytest.raises(PermitVerificationError):
        client.execute(
            action="document.read",
            resource="document:123",
            operation=lambda: calls.append("executed"),
        )
    assert calls == []


def test_expired_permit_never_executes_operation():
    calls = []
    with _client(expired=True) as client, pytest.raises(PermitVerificationError):
        client.execute(
            action="document.read",
            resource="document:123",
            operation=lambda: calls.append("executed"),
        )
    assert calls == []


def test_short_secrets_are_rejected():
    with pytest.raises(ValueError):
        PEPClient(
            base_url="https://hidden-core.test",
            agent_id="agent:test",
            workload_secret="short",
            decision_verification_key=DECISION_KEY,
        )
