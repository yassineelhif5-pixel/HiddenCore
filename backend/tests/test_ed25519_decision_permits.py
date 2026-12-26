import base64
import json
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from hidden_core.main import PEPAuthorizationRequest, app
from hidden_core.pep import PermitVerifier, SignedDecision, sign_decision
from hidden_core.replay_store import MemoryReplayStore
from hidden_core.workload_auth import WorkloadAuthenticator


def _keys():
    private = Ed25519PrivateKey.generate()
    private_raw = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_raw = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    def encode(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).decode().rstrip("=")

    return encode(private_raw), encode(public_raw)


def test_ed25519_permit_executes_once_with_independent_public_key():
    private_key, public_key = _keys()
    now = 4_000
    permit = sign_decision(
        secret=None,
        subject="agent:triad",
        action="document.read",
        resource="document:123",
        decision="allow",
        reason="policy matched",
        policy_id="policy-1",
        now=now,
        algorithm="ed25519",
        ed25519_private_key=private_key,
        key_id="pep-2026-01",
    )
    verifier = PermitVerifier(clock=lambda: now, replay_store=MemoryReplayStore(clock=lambda: now))
    calls = []
    args = {
        "decision": permit,
        "secret": None,
        "subject": "agent:triad",
        "action": "document.read",
        "resource": "document:123",
        "operation": lambda: calls.append("executed"),
        "ed25519_public_keys": {"pep-2026-01": public_key},
    }
    assert verifier.execute(**args).executed
    replay = verifier.execute(**args)
    assert replay.decision == "deny"
    assert replay.reason == "permit_replay_detected"
    assert calls == ["executed"]


def test_ed25519_permit_rejects_tampering_and_wrong_key():
    private_key, public_key = _keys()
    _, other_public_key = _keys()
    now = 4_100
    permit = sign_decision(
        secret=None,
        subject="agent:triad",
        action="document.read",
        resource="document:123",
        decision="allow",
        reason="policy matched",
        policy_id="policy-1",
        now=now,
        algorithm="ed25519",
        ed25519_private_key=private_key,
        key_id="pep-2026-01",
    )
    verifier = PermitVerifier(clock=lambda: now, replay_store=MemoryReplayStore(clock=lambda: now))
    called = []
    common = {
        "secret": None,
        "subject": "agent:triad",
        "action": "document.read",
        "resource": "document:123",
        "operation": lambda: called.append("executed"),
    }
    assert verifier.execute(permit, **common, ed25519_public_keys={"pep-2026-01": other_public_key}).reason == "permit_signature_invalid"
    tampered = SignedDecision(**{**permit.__dict__, "reason": "forged reason"})
    assert verifier.execute(tampered, **common, ed25519_public_keys={"pep-2026-01": public_key}).reason == "permit_signature_invalid"
    assert called == []


def test_ed25519_permit_rejects_untrusted_key_id_and_missing_signature_prefix():
    private_key, public_key = _keys()
    permit = sign_decision(
        secret=None,
        subject="agent:triad",
        action="document.read",
        resource="document:123",
        decision="allow",
        reason="policy matched",
        policy_id="policy-1",
        now=4_150,
        algorithm="ed25519",
        ed25519_private_key=private_key,
        key_id="pep-2026-01",
    )
    verifier = PermitVerifier(clock=lambda: 4_150, replay_store=MemoryReplayStore(clock=lambda: 4_150))
    args = {
        "secret": None,
        "subject": "agent:triad",
        "action": "document.read",
        "resource": "document:123",
        "operation": lambda: None,
    }
    unknown_key = verifier.execute(
        permit, **args, ed25519_public_keys={"pep-2026-02": public_key}
    )
    assert unknown_key.reason == "permit_verification_key_missing"
    unprefixed = SignedDecision(**{**permit.__dict__, "signature": permit.signature.removeprefix("ed25519=")})
    invalid_prefix = verifier.execute(
        unprefixed, **args, ed25519_public_keys={"pep-2026-01": public_key}
    )
    assert invalid_prefix.reason == "permit_verification_key_missing"


def test_ed25519_permit_fails_closed_without_verification_key():
    private_key, _ = _keys()
    permit = sign_decision(
        secret=None,
        subject="agent:triad",
        action="document.read",
        resource="document:123",
        decision="allow",
        reason="policy matched",
        policy_id="policy-1",
        now=4_200,
        algorithm="ed25519",
        ed25519_private_key=private_key,
        key_id="pep-2026-01",
    )
    verifier = PermitVerifier(clock=lambda: 4_200, replay_store=MemoryReplayStore(clock=lambda: 4_200))
    result = verifier.execute(
        permit,
        secret=None,
        subject="agent:triad",
        action="document.read",
        resource="document:123",
        operation=lambda: None,
    )
    assert result.decision == "deny"
    assert result.reason == "permit_verification_key_missing"


def test_api_can_issue_ed25519_signed_pep_decision(monkeypatch):
    agent_id = "agent:ed25519-permit-api"
    agent_secret = "agent-token-with-sufficient-test-entropy-123"
    private_key, public_key = _keys()
    monkeypatch.setenv("HC_AGENT_TOKENS", json.dumps({agent_id: agent_secret}))
    monkeypatch.setenv("HC_PEP_DECISION_ALGORITHM", "ed25519")
    monkeypatch.setenv("HC_PEP_ED25519_PRIVATE_KEY", private_key)
    monkeypatch.setenv("HC_PEP_ED25519_KEY_ID", "pep-2026-01")
    request = PEPAuthorizationRequest(
        subject=agent_id,
        action="document.read",
        resource="document:api-test",
        context={"environment": "test"},
    )
    payload = request.model_dump(mode="json")
    timestamp = str(int(time.time()))
    nonce = "nonce-pep-ed25519-api-001"
    signature = WorkloadAuthenticator.sign(
        agent_secret, agent_id, "POST", "/v1/pep/authorize", timestamp, nonce, payload
    )
    response = TestClient(app).post(
        "/v1/pep/authorize",
        json=payload,
        headers={
            "Authorization": f"Bearer {agent_secret}",
            "X-HC-Agent-ID": agent_id,
            "X-HC-Timestamp": timestamp,
            "X-HC-Nonce": nonce,
            "X-HC-Signature": signature,
        },
    )
    assert response.status_code == 200
    permit = SignedDecision(**response.json())
    assert permit.signature_algorithm == "ed25519"
    assert permit.key_id == "pep-2026-01"
    verifier = PermitVerifier(clock=lambda: int(time.time()), replay_store=MemoryReplayStore())
    result = verifier.execute(
        permit,
        secret=None,
        subject=agent_id,
        action="document.read",
        resource="document:api-test",
        operation=lambda: "executed",
        ed25519_public_keys={"pep-2026-01": public_key},
    )
    assert result.decision == "deny"
    assert not result.executed
