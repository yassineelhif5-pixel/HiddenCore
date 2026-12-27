import hashlib
import hmac
import json

import httpx
import pytest

from hidden_core.client import (
    AuthorizationDenied,
    PEPClient,
    PermitVerificationError,
)


WORKLOAD_SECRET = "w" * 40
DECISION_KEY = "d" * 40
NOW = 1_800_000_000


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _mock_transport(decision="allow", tamper=False, expired=False):
    def handler(request):
        payload = json.loads(request.content)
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
            "signature_algorithm": "hmac-sha256",
            "key_id": None,
            "request_id": nonce,
            "request_digest": digest,
            "policy_version": "test-v1",
            "approval_waived": False,
            "approval_required": decision == "hold",
        }
        signature = "sha256=" + hmac.new(DECISION_KEY.encode(), _canonical(permit), hashlib.sha256).hexdigest()
        permit["signature"] = "sha256=" + "0" * 64 if tamper else signature
        return httpx.Response(200, json=permit)

    return httpx.MockTransport(handler)


def _client(decision="allow", tamper=False, expired=False):
    return PEPClient(
        base_url="https://hidden-core.test",
        agent_id="agent:test",
        workload_secret=WORKLOAD_SECRET,
        decision_verification_key=DECISION_KEY,
        clock=lambda: NOW,
        transport=_mock_transport(decision, tamper, expired),
    )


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


@pytest.mark.parametrize("decision", ["deny", "hold"])
def test_non_allow_decision_never_executes_operation(decision):
    calls = []
    with _client(decision=decision) as client:
        with pytest.raises(AuthorizationDenied):
            client.execute(
                action="document.read",
                resource="document:123",
                operation=lambda: calls.append("executed"),
            )
    assert calls == []


def test_invalid_signature_never_executes_operation():
    calls = []
    with _client(tamper=True) as client:
        with pytest.raises(PermitVerificationError):
            client.execute(
                action="document.read",
                resource="document:123",
                operation=lambda: calls.append("executed"),
            )
    assert calls == []


def test_expired_permit_never_executes_operation():
    calls = []
    with _client(expired=True) as client:
        with pytest.raises(PermitVerificationError):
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
