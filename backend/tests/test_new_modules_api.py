from fastapi.testclient import TestClient
from hidden_core.main import app

client = TestClient(app, headers={"Authorization": "Bearer test-api-token"})

def test_optimizer_api_returns_recommendation_only():
    response = client.post("/v1/optimizer/recommend", json={
        "task_type": "classification", "current_model_id": "premium",
        "input_tokens": 1000, "output_tokens": 100,
        "candidates": [
            {"model_id": "premium", "provider": "p", "input_usd_per_million": 10,
             "output_usd_per_million": 20, "quality_score": 0.99, "estimated_latency_ms": 400},
            {"model_id": "economy", "provider": "q", "input_usd_per_million": 1,
             "output_usd_per_million": 2, "quality_score": 0.91, "estimated_latency_ms": 300}
        ]
    })
    assert response.status_code == 200
    assert response.json()["execution_mode"] == "recommendation_only"
    assert response.json()["recommended_model_id"] == "economy"

def test_data_source_api_enforces_approved_fields():
    registered = client.post("/v1/data/sources", json={
        "source_id": "ci-monitoring", "connector_type": "custom",
        "display_name": "CI monitoring", "credential_reference": "secret://ci",
        "approved_fields": ["region"]
    })
    assert registered.status_code == 200
    rejected = client.post("/v1/data/events", json={
        "source_id": "ci-monitoring", "event_type": "usage",
        "attributes": {"prompt": "must not be collected"}
    })
    assert rejected.status_code == 422

def test_alert_api_records_without_unconfigured_delivery():
    response = client.post("/v1/alerts", json={
        "source": "test", "event_type": "policy.denied", "severity": "high",
        "message": "Test alert", "channels": []
    })
    assert response.status_code == 200
    assert response.json()["created"] is True
