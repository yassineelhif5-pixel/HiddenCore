import json
import time

from fastapi.testclient import TestClient

from hidden_core.main import PEPAuthorizationRequest, app
from hidden_core.pep import PermitVerifier, PolicyEnforcementPoint, SignedDecision, sign_decision
from hidden_core.policy import Policy, PolicyEngine
from hidden_core.risk import RiskAssessmentRequest, RiskEngine
from hidden_core.workload_auth import WorkloadAuthenticator

client = TestClient(app)


def _signed_request(monkeypatch, *, nonce="nonce-123456789012345", action="document.read"):
    secret = "agent-test-secret-with-enough-entropy"
    agent_id = "agent:invoice-reader"
    monkeypatch.setenv("HC_AGENT_TOKENS", json.dumps({agent_id: secret}))
    monkeypatch.setenv("HC_PEP_SIGNING_KEY", "server-pep-signing-secret-with-entropy-123")
    request = PEPAuthorizationRequest(
        subject=agent_id,
        action=action,
        resource="document:invoice-123",
        context={"environment": "test"},
    )
    timestamp = str(int(time.time()))
    payload = request.model_dump(mode="json")
    signature = WorkloadAuthenticator.sign(
        secret, agent_id, "POST", "/v1/pep/authorize",
        timestamp, nonce, payload,
    )
    headers = {
        "Authorization": f"Bearer {secret}",
        "X-HC-Agent-ID": agent_id,
        "X-HC-Timestamp": timestamp,
        "X-HC-Nonce": nonce,
        "X-HC-Signature": signature,
    }
    return request, headers, secret


def test_workload_authentication_accepts_valid_signature_and_rejects_replay(monkeypatch):
    request, headers, _ = _signed_request(monkeypatch)
    response = client.post(
        "/v1/pep/authorize",
        json=request.model_dump(mode="json"),
        headers=headers,
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "allow"
    permit = SignedDecision(**response.json())
    verifier = PermitVerifier()
    assert verifier.execute(
        permit, secret="server-pep-signing-secret-with-entropy-123",
        subject=request.subject, action=request.action, resource=request.resource,
        operation=lambda: "protected-effect",
    ).executed
    forged = PermitVerifier().execute(
        permit, secret=headers["Authorization"].removeprefix("Bearer "),
        subject=request.subject, action=request.action, resource=request.resource,
        operation=lambda: "forged-effect",
    )
    assert forged.decision == "deny"
    assert forged.reason == "permit_signature_invalid"
    replay = client.post(
        "/v1/pep/authorize",
        json=request.model_dump(mode="json"),
        headers=headers,
    )
    assert replay.status_code == 401
    assert replay.json()["detail"] == "request_replay_detected"


def test_workload_authentication_rejects_tampered_payload(monkeypatch):
    request, headers, _ = _signed_request(monkeypatch)
    payload = request.model_dump(mode="json")
    payload["resource"] = "document:other"
    response = client.post("/v1/pep/authorize", json=payload, headers=headers)
    assert response.status_code == 401
    assert response.json()["detail"] == "invalid_request_signature"


def test_workload_authentication_rejects_subject_spoofing(monkeypatch):
    request, headers, _ = _signed_request(monkeypatch)
    payload = request.model_dump(mode="json")
    payload["subject"] = "agent:admin"
    response = client.post("/v1/pep/authorize", json=payload, headers=headers)
    assert response.status_code == 403


def test_workload_authenticator_rejects_stale_timestamp(monkeypatch):
    secret = "agent-test-secret-with-enough-entropy"
    monkeypatch.setenv("HC_AGENT_TOKENS", json.dumps({"agent:test": secret}))
    auth = WorkloadAuthenticator(clock=lambda: 10_000)
    payload = {"action": "observe"}
    timestamp, nonce = "1", "nonce-123456789012345"
    signature = auth.sign(secret, "agent:test", "POST", "/v1/test", timestamp, nonce, payload)
    valid, reason = auth.verify(
        agent_id="agent:test", method="POST", path="/v1/test",
        timestamp=timestamp, nonce=nonce, signature=signature, payload=payload,
    )
    assert not valid
    assert reason == "request_timestamp_out_of_window"


def test_pep_never_executes_operation_when_policy_denies():
    pep = PolicyEnforcementPoint(PolicyEngine())
    called = []
    result = pep.execute(
        lambda: called.append("executed"),
        subject="agent:unknown",
        action="document.read",
        resource="document:invoice-123",
    )
    assert result.decision == "deny"
    assert result.executed is False
    assert called == []


def test_pep_holds_high_risk_operation_for_approval():
    policy = PolicyEngine([
        Policy("allow-export", "agent:finance", "document.export", "document:", "allow")
    ])
    pep = PolicyEnforcementPoint(policy, RiskEngine())
    called = []
    risk = RiskAssessmentRequest(
        agent_id="agent:finance",
        action="document.export",
        resource="document:invoice-123",
        data_sensitivity="confidential",
        privilege_level="admin",
        external_destination=True,
    )
    result = pep.execute(
        lambda: called.append("executed"),
        subject="agent:finance",
        action="document.export",
        resource="document:invoice-123",
        risk=risk,
    )
    assert result.decision == "hold"
    assert not result.executed
    assert called == []


def test_signed_permit_is_scoped_short_lived_and_one_time():
    now = 1_000
    permit = sign_decision(
        secret="permit-secret",
        subject="agent:invoice-reader",
        action="document.read",
        resource="document:invoice-123",
        decision="allow",
        reason="matched",
        policy_id="policy-1",
        ttl_seconds=15,
        now=now,
    )
    verifier = PermitVerifier(clock=lambda: now)
    called = []
    wrong_scope = verifier.execute(
        permit, secret="permit-secret", subject="agent:invoice-reader",
        action="document.delete", resource="document:invoice-123",
        operation=lambda: called.append("wrong"),
    )
    assert wrong_scope.decision == "deny"
    assert called == []

    result = verifier.execute(
        permit, secret="permit-secret", subject="agent:invoice-reader",
        action="document.read", resource="document:invoice-123",
        operation=lambda: called.append("read"),
    )
    assert result.decision == "allow"
    assert result.executed
    assert called == ["read"]

    replay = verifier.execute(
        permit, secret="permit-secret", subject="agent:invoice-reader",
        action="document.read", resource="document:invoice-123",
        operation=lambda: called.append("replay"),
    )
    assert replay.decision == "deny"
    assert replay.reason == "permit_replay_detected"
    assert called == ["read"]


def test_signed_permit_rejects_tampering_and_expiry():
    now = 1_000
    permit = sign_decision(
        secret="permit-secret", subject="agent:invoice-reader",
        action="document.read", resource="document:invoice-123",
        decision="allow", reason="matched", policy_id="policy-1",
        ttl_seconds=15, now=now,
    )
    tampered = SignedDecision(**{**permit.__dict__, "resource": "document:other"})
    verifier = PermitVerifier(clock=lambda: now)
    result = verifier.execute(
        tampered, secret="permit-secret", subject="agent:invoice-reader",
        action="document.read", resource="document:other",
        operation=lambda: "executed",
    )
    assert result.decision == "deny"
    assert result.reason == "permit_signature_invalid"

    expired_verifier = PermitVerifier(clock=lambda: now + 16)
    expired = expired_verifier.execute(
        permit, secret="permit-secret", subject="agent:invoice-reader",
        action="document.read", resource="document:invoice-123",
        operation=lambda: "executed",
    )
    assert expired.decision == "deny"
    assert expired.reason == "permit_expired_or_invalid"


def test_workload_authentication_rejects_short_shared_secret(monkeypatch):
    monkeypatch.setenv("HC_AGENT_TOKENS", json.dumps({"agent:test": "too-short"}))
    auth = WorkloadAuthenticator()
    payload = {"action": "observe"}
    timestamp = str(int(time.time()))
    nonce = "nonce-123456789012345"
    signature = auth.sign("too-short", "agent:test", "POST", "/v1/test", timestamp, nonce, payload)
    valid, reason = auth.verify(
        agent_id="agent:test", method="POST", path="/v1/test",
        timestamp=timestamp, nonce=nonce, signature=signature, payload=payload,
    )
    assert not valid
    assert reason == "workload_secret_too_short"


def test_workload_authentication_fails_closed_without_pep_signing_key(monkeypatch):
    request, headers, _ = _signed_request(monkeypatch, nonce="nonce-no-pep-key-0001")
    monkeypatch.delenv("HC_PEP_SIGNING_KEY", raising=False)
    response = client.post(
        "/v1/pep/authorize",
        json=request.model_dump(mode="json"),
        headers=headers,
    )
    assert response.status_code == 503
    assert "HC_PEP_SIGNING_KEY" in response.json()["detail"]


def test_workload_authentication_rejects_malformed_signature_header(monkeypatch):
    secret = "agent-test-secret-with-enough-entropy"
    monkeypatch.setenv("HC_AGENT_TOKENS", json.dumps({"agent:test": secret}))
    auth = WorkloadAuthenticator()
    payload = {"action": "observe"}
    timestamp = str(int(time.time()))
    valid, reason = auth.verify(
        agent_id="agent:test", method="POST", path="/v1/test",
        timestamp=timestamp, nonce="nonce-123456789012345",
        signature="sha256=not-a-digest", payload=payload,
    )
    assert not valid
    assert reason == "invalid_signature_headers"


def test_pep_holds_high_impact_action_when_risk_metadata_is_missing():
    policy = PolicyEngine([
        Policy("allow-export", "agent:finance", "document.export", "document:", "allow")
    ])
    pep = PolicyEnforcementPoint(policy, RiskEngine())
    called = []
    result = pep.execute(
        lambda: called.append("executed"),
        subject="agent:finance",
        action="document.export",
        resource="document:invoice-123",
    )
    assert result.decision == "hold"
    assert result.reason == "HC-RISK metadata is required for this high-impact action"
    assert not result.executed
    assert called == []
