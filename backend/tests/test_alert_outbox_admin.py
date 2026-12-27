from fastapi.testclient import TestClient

from hidden_core.main import app


def test_alert_outbox_metrics_requires_admin_token(monkeypatch):
    monkeypatch.setenv("HC_ADMIN_TOKEN", "test-admin-token")
    client = TestClient(app)

    response = client.get("/v1/admin/alerts/outbox")

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid administrator credentials"


def test_alert_outbox_metrics_reports_disabled_mode(monkeypatch):
    monkeypatch.setenv("HC_ADMIN_TOKEN", "test-admin-token")
    app.state.alert_outbox = None
    client = TestClient(app, headers={"Authorization": "Bearer test-admin-token"})

    response = client.get("/v1/admin/alerts/outbox")

    assert response.status_code == 200
    assert response.json() == {"enabled": False, "counts": {}}


def test_alert_outbox_metrics_reports_durable_counts(monkeypatch):
    class FakeOutbox:
        @staticmethod
        def stats():
            return {
                "pending": 2,
                "processing": 1,
                "sent": 8,
                "skipped": 0,
                "dead": 3,
            }

    monkeypatch.setenv("HC_ADMIN_TOKEN", "test-admin-token")
    app.state.alert_outbox = FakeOutbox()
    client = TestClient(app, headers={"Authorization": "Bearer test-admin-token"})

    response = client.get("/v1/admin/alerts/outbox")

    assert response.status_code == 200
    assert response.json() == {
        "enabled": True,
        "counts": {
            "pending": 2,
            "processing": 1,
            "sent": 8,
            "skipped": 0,
            "dead": 3,
        },
    }
    app.state.alert_outbox = None
