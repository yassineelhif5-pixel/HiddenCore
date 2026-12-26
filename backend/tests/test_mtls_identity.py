import json

import pytest
from fastapi.testclient import TestClient

from hidden_core.main import app
from hidden_core.shield import ShieldHiddenCore


AGENT = "agent:finance"
TOKEN = "agent-token-with-sufficient-test-entropy"
FINGERPRINT = "0123456789abcdef" * 4


def _configure(monkeypatch, *, required="true", fingerprints=None):
    monkeypatch.setenv("HC_AGENT_TOKENS", json.dumps({AGENT: TOKEN}))
    monkeypatch.setenv("HC_MTLS_REQUIRED", required)
    monkeypatch.setenv(
        "HC_MTLS_AGENT_CERTS",
        json.dumps({AGENT: fingerprints or [FINGERPRINT]}),
    )
    monkeypatch.delenv("HC_BLOCKED_AGENT_IDS", raising=False)


def test_mtls_required_accepts_only_registered_certificate_and_agent_token(monkeypatch):
    _configure(monkeypatch)
    assert ShieldHiddenCore.validate_agent(
        AGENT, f"Bearer {TOKEN}", FINGERPRINT
    )
    assert ShieldHiddenCore.validate_agent(
        AGENT, f"Bearer {TOKEN}", ":".join(
            FINGERPRINT[index:index + 2] for index in range(0, 64, 2)
        )
    )


@pytest.mark.parametrize(
    ("authorization", "fingerprint"),
    [
        (f"Bearer {TOKEN}", None),
        (f"Bearer {TOKEN}", "f" * 64),
        ("Bearer wrong-token", FINGERPRINT),
        ("", FINGERPRINT),
    ],
)
def test_mtls_required_rejects_missing_or_untrusted_proof(
    monkeypatch, authorization, fingerprint
):
    _configure(monkeypatch)
    assert not ShieldHiddenCore.validate_agent(AGENT, authorization, fingerprint)


def test_mtls_optional_preserves_legacy_bearer_authentication(monkeypatch):
    _configure(monkeypatch, required="false")
    assert ShieldHiddenCore.validate_agent(AGENT, f"Bearer {TOKEN}")
    assert ShieldHiddenCore.validate_agent(AGENT, f"Bearer {TOKEN}", "not-a-fingerprint")


def test_mtls_certificate_rotation_accepts_overlap_and_revokes_removed_fingerprint(monkeypatch):
    previous = FINGERPRINT
    current = "fedcba9876543210" * 4
    _configure(monkeypatch, fingerprints=[previous, current])
    assert ShieldHiddenCore.validate_agent(AGENT, f"Bearer {TOKEN}", previous)
    assert ShieldHiddenCore.validate_agent(AGENT, f"Bearer {TOKEN}", current)

    monkeypatch.setenv("HC_MTLS_AGENT_CERTS", json.dumps({AGENT: [current]}))
    assert not ShieldHiddenCore.validate_agent(AGENT, f"Bearer {TOKEN}", previous)
    assert ShieldHiddenCore.validate_agent(AGENT, f"Bearer {TOKEN}", current)


def test_mtls_registry_fails_closed_when_malformed(monkeypatch):
    monkeypatch.setenv("HC_AGENT_TOKENS", json.dumps({AGENT: TOKEN}))
    monkeypatch.setenv("HC_MTLS_REQUIRED", "true")
    monkeypatch.setenv("HC_MTLS_AGENT_CERTS", "{not-json")
    with pytest.raises(RuntimeError, match="HC_MTLS_AGENT_CERTS"):
        ShieldHiddenCore.validate_agent(AGENT, f"Bearer {TOKEN}", FINGERPRINT)


def test_mtls_registry_rejects_wrong_top_level_type(monkeypatch):
    monkeypatch.setenv("HC_AGENT_TOKENS", json.dumps({AGENT: TOKEN}))
    monkeypatch.setenv("HC_MTLS_REQUIRED", "true")
    monkeypatch.setenv("HC_MTLS_AGENT_CERTS", "[]")
    with pytest.raises(TypeError, match="HC_MTLS_AGENT_CERTS"):
        ShieldHiddenCore.validate_agent(AGENT, f"Bearer {TOKEN}", FINGERPRINT)


def test_mtls_rejects_invalid_fingerprint_registry_entry(monkeypatch):
    _configure(monkeypatch, fingerprints=["not-a-sha256-fingerprint"])
    with pytest.raises(RuntimeError, match="invalid SHA-256"):
        ShieldHiddenCore.validate_agent(AGENT, f"Bearer {TOKEN}", FINGERPRINT)


def test_quarantined_agent_is_rejected_even_with_valid_certificate(monkeypatch):
    _configure(monkeypatch)
    monkeypatch.setenv("HC_BLOCKED_AGENT_IDS", AGENT)
    assert not ShieldHiddenCore.validate_agent(AGENT, f"Bearer {TOKEN}", FINGERPRINT)


def test_mtls_api_boundary_requires_gateway_verified_certificate(monkeypatch):
    _configure(monkeypatch)
    request = {
        "subject": AGENT,
        "action": "document.read",
        "resource": "document:123",
        "context": {"environment": "test"},
    }
    client = TestClient(app)
    headers = {
        "X-HC-Agent-ID": AGENT,
        "Authorization": f"Bearer {TOKEN}",
    }
    rejected = client.post("/v1/policies/evaluate", json=request, headers=headers)
    assert rejected.status_code == 403

    accepted = client.post(
        "/v1/policies/evaluate",
        json=request,
        headers={**headers, "X-HC-Client-Cert-Fingerprint": FINGERPRINT},
    )
    assert accepted.status_code == 200
