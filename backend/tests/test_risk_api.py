from fastapi.testclient import TestClient

from hidden_core.main import app

client = TestClient(app, headers={"Authorization": "Bearer test-api-token"})


def test_risk_assessment_endpoint_returns_explanation():
    response = client.post(
        "/v1/risk/assess",
        json={
            "agent_id": "agent:finance",
            "action": "document.export",
            "resource": "vault:confidential",
            "data_sensitivity": "confidential",
            "privilege_level": "admin",
            "external_destination": True,
            "bulk_operation": True,
            "context_verified": True,
        },
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["score"] >= 50
    assert payload["level"] in ("high", "critical")
    assert payload["recommended_action"] in ("require_approval", "block")
    assert payload["factors"]
