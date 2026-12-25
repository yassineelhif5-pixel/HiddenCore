from fastapi.testclient import TestClient

from hidden_core.main import app

client = TestClient(app, headers={"Authorization": "Bearer test-api-token"})


def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_policy_endpoint_denies_unmatched_request():
    response = client.post(
        "/v1/policies/evaluate",
        json={
            "subject": "agent:unknown",
            "action": "document.read",
            "resource": "document:invoice-123",
            "context": {},
        },
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "deny"


def test_audit_verification_endpoint():
    response = client.get("/v1/audit/verify")
    assert response.status_code == 200
    assert response.json()["valid"] is True
