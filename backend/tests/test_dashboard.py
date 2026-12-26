from fastapi.testclient import TestClient

from hidden_core.main import app

client = TestClient(app, headers={"Authorization": "Bearer test-api-token"})


def test_dashboard_is_served():
    response = client.get("/")
    assert response.status_code == 200
    assert "Security Control Center" in response.text


def test_dashboard_stylesheet_is_served():
    response = client.get("/assets/styles.css")
    assert response.status_code == 200
    assert "--bg:#090f1d" in response.text


def test_telemetry_ingestion_flags_policy_enforcement_mismatch():
    response = client.post(
        "/v1/telemetry/events",
        json={
            "agent_id": "agent:probe",
            "model": "test-model",
            "action": "document.export",
            "resource": "document:confidential",
            "decision": "deny",
            "enforcement": "allowed",
            "input_tokens": 40,
            "output_tokens": 20,
            "cost_usd": 0.001,
        },
    )
    assert response.status_code == 200
    assert response.json()["possible_bypass"] is True
    assert response.json()["severity"] == "critical"
