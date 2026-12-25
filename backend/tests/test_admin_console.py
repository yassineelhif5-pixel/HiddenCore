import pytest
from fastapi.testclient import TestClient

from hidden_core.admin_settings import AdminSettings, AdminSettingsStore
from hidden_core.main import app

client = TestClient(app)


def test_admin_api_requires_token(monkeypatch):
    monkeypatch.setenv("HC_ADMIN_TOKEN", "test-admin-token")
    assert client.get("/v1/admin/settings").status_code == 401
    assert client.get(
        "/v1/admin/settings",
        headers={"Authorization": "Bearer test-admin-token"},
    ).status_code == 200


def test_admin_api_fails_closed_when_token_missing(monkeypatch):
    monkeypatch.delenv("HC_ADMIN_TOKEN", raising=False)
    assert client.get("/v1/admin/overview").status_code == 503


def test_admin_settings_persist_without_secrets(tmp_path):
    store = AdminSettingsStore()
    store.path = tmp_path / "settings.json"
    settings = AdminSettings.model_validate({
        "model": {
            "provider": "azure_openai",
            "model_id": "gpt-4.1",
            "api_key_ref": "env:AZURE_OPENAI_KEY",
        },
        "database": {
            "engine": "postgresql",
            "connection_secret_ref": "secret://database/primary",
            "pool_size": 10,
        },
        "cache": {
            "backend": "redis",
            "redis_secret_ref": "env:HC_REDIS_URL",
        },
        "risk": {"medium_threshold": 20, "high_threshold": 55, "critical_threshold": 80},
    })
    store.update(settings)
    raw = store.path.read_text()
    assert "AZURE_OPENAI_KEY" in raw
    assert "secret://database/primary" in raw
    assert "super-secret-password" not in raw
    assert store.get().database.pool_size == 10


def test_admin_settings_reject_raw_credentials_and_invalid_thresholds():
    with pytest.raises(ValueError):
        AdminSettings.model_validate({
            "model": {"api_key_ref": "sk-live-secret"},
        })
    with pytest.raises(ValueError):
        AdminSettings.model_validate({
            "risk": {"medium_threshold": 60, "high_threshold": 50, "critical_threshold": 75},
        })


def test_admin_page_is_served():
    response = client.get("/admin")
    assert response.status_code == 200
    assert "Administration" in response.text
