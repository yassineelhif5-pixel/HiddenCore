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



def test_admin_settings_apply_risk_thresholds(monkeypatch, tmp_path):
    from hidden_core.main import risk_engine

    monkeypatch.setenv("HC_ADMIN_TOKEN", "test-admin-token")
    from hidden_core.admin_settings import admin_settings_store
    admin_settings_store.path = tmp_path / "admin-settings.json"
    payload = {
        "model": {"provider": "openai", "model_id": "test-model"},
        "database": {"engine": "sqlite"},
        "cache": {"backend": "memory"},
        "risk": {"medium_threshold": 30, "high_threshold": 60, "critical_threshold": 90},
    }
    response = client.put(
        "/v1/admin/settings",
        headers={"Authorization": "Bearer test-admin-token"},
        json=payload,
    )
    assert response.status_code == 200
    assert (risk_engine.medium_threshold, risk_engine.high_threshold, risk_engine.critical_threshold) == (30, 60, 90)
    risk_engine.configure_thresholds(25, 50, 75)


def test_api_routes_require_api_token(monkeypatch):
    monkeypatch.setenv("HC_API_TOKEN", "test-api-token")
    assert client.get("/v1/risk/summary").status_code == 401
    assert client.get(
        "/v1/risk/summary",
        headers={"Authorization": "Bearer test-api-token"},
    ).status_code == 200


def test_api_routes_fail_closed_without_api_token(monkeypatch):
    monkeypatch.delenv("HC_API_TOKEN", raising=False)
    assert client.get("/v1/risk/summary").status_code == 503


def test_openrouter_key_validation_requires_server_key(monkeypatch):
    monkeypatch.setenv("HC_ADMIN_TOKEN", "test-admin-token")
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    response = client.post(
        "/v1/admin/openrouter/test",
        headers={"Authorization": "Bearer test-admin-token"},
    )
    assert response.status_code == 503
    assert "OPENROUTER_API_KEY" in response.json()["detail"]


def test_openrouter_key_validation_calls_metadata_endpoint(monkeypatch):
    import httpx

    monkeypatch.setenv("HC_ADMIN_TOKEN", "test-admin-token")
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-v1-" + "a" * 64)

    def fake_get(url, headers, timeout):
        assert url == "https://openrouter.ai/api/v1/key"
        assert headers["Authorization"].startswith("Bearer sk-or-v1-")
        return httpx.Response(200, json={"data": {"label": "hc-test", "usage": 0.1, "limit": 5, "limit_remaining": 4.9, "limit_reset": "monthly"}})

    monkeypatch.setattr("hidden_core.main.httpx.get", fake_get)
    response = client.post(
        "/v1/admin/openrouter/test",
        headers={"Authorization": "Bearer test-admin-token"},
    )
    assert response.status_code == 200
    assert response.json()["valid"] is True
    assert response.json()["limit_remaining"] == 4.9


def test_freepool_filters_only_public_free_models(monkeypatch):
    import httpx
    from hidden_core.freepool import FreePool

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, url):
            assert url == "https://openrouter.ai/api/v1/models"
            return httpx.Response(200, request=httpx.Request("GET", url), json={"data": [
                {"id": "vendor/free-model:free", "name": "Free model", "pricing": {"prompt": "0", "completion": "0"}},
                {"id": "vendor/paid-model", "name": "Paid model", "pricing": {"prompt": "0.1", "completion": "0.2"}},
            ]})

    monkeypatch.setattr("hidden_core.freepool.httpx.AsyncClient", lambda **kwargs: FakeClient())

    import asyncio
    pool = FreePool()
    result = asyncio.run(pool.refresh())
    assert result["count"] == 1
    assert result["models"][0]["id"] == "vendor/free-model:free"
    assert result["refresh_interval_seconds"] == 1800
    assert result["credential_harvesting"] is False


def test_freepool_html_page_is_served():
    response = client.get("/freepool")
    assert response.status_code == 200
    assert "HC-FREEPOOL" in response.text
    assert "/v1/admin/freepool" in response.text


def test_shield_blocks_suspicious_paths():
    response = client.get("/.env")
    assert response.status_code == 404
    assert response.json()["detail"] == "Resource not found"


def test_shield_rejects_unprovisioned_agent(monkeypatch):
    monkeypatch.setenv("HC_API_TOKEN", "shared-api-token")
    monkeypatch.setenv("HC_AGENT_TOKENS", '{"agent-approved":"agent-secret"}')
    response = client.get(
        "/v1/risk/summary",
        headers={"X-HC-Agent-ID": "agent-unknown", "Authorization": "Bearer shared-api-token"},
    )
    assert response.status_code == 403


def test_shield_accepts_provisioned_agent_token(monkeypatch):
    monkeypatch.setenv("HC_AGENT_TOKENS", '{"agent-approved":"agent-secret"}')
    response = client.get(
        "/v1/risk/summary",
        headers={"X-HC-Agent-ID": "agent-approved", "Authorization": "Bearer agent-secret"},
    )
    assert response.status_code == 200


def test_shield_adds_security_headers():
    response = client.get("/health")
    assert response.headers["x-hc-shield"] == "active"
    assert response.headers["x-content-type-options"] == "nosniff"


def test_shield_rate_limit_is_sliding_window():
    from hidden_core.shield import ShieldHiddenCore

    shield = ShieldHiddenCore(limit=2, window_seconds=10)
    assert shield.allow_rate("client", now=1)
    assert shield.allow_rate("client", now=2)
    assert not shield.allow_rate("client", now=3)
    assert shield.allow_rate("client", now=12)


def test_shield_rejects_oversized_cookie_header():
    response = client.get("/health", headers={"Cookie": "session=" + "x" * 8200})
    assert response.status_code == 431


def test_shield_quarantines_blocked_agent(monkeypatch):
    from hidden_core.shield import ShieldHiddenCore

    monkeypatch.setenv("HC_AGENT_TOKENS", '{"agent-bad":"agent-secret"}')
    monkeypatch.setenv("HC_BLOCKED_AGENT_IDS", "agent-bad")
    assert ShieldHiddenCore.validate_agent("agent-bad", "Bearer agent-secret") is False


def test_telemetry_retention_is_bounded(monkeypatch):
    from hidden_core.telemetry import TelemetryStore, TelemetryEventIn

    monkeypatch.setenv("HC_MEMORY_MAX_EVENTS", "100")
    store = TelemetryStore()
    for i in range(105):
        store.ingest(TelemetryEventIn(agent_id="agent-test", action=f"read.{i}", decision="allow"))
    assert len(store.list_events(1000)) == 100
    assert store.list_events(1)[0].action == "read.104"


def test_memory_cache_evicts_oldest_entry(monkeypatch):
    from hidden_core.cache import MemoryCache

    cache = MemoryCache(max_entries=2)
    cache.set_json("one", {"v": 1}, 60)
    cache.set_json("two", {"v": 2}, 60)
    cache.set_json("three", {"v": 3}, 60)
    assert cache.get_json("one") is None
    assert cache.get_json("two") == {"v": 2}
    assert cache.get_json("three") == {"v": 3}


def test_shield_browser_cache_is_only_for_static_assets(monkeypatch):
    monkeypatch.setenv("HC_BROWSER_CACHE_TTL_SECONDS", "600")
    asset = client.get("/assets/styles.css")
    api = client.get("/health")
    assert asset.headers["cache-control"] == "private, max-age=600, must-revalidate"
    assert api.headers["cache-control"] == "no-store, max-age=0"


def test_freepool_preserves_last_good_catalogue_on_malformed_response(monkeypatch):
    import httpx
    from hidden_core.freepool import FreePool

    class FakeClient:
        def __init__(self, payload):
            self.payload = payload

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, url):
            return httpx.Response(200, request=httpx.Request("GET", url), json=self.payload)

    pool = FreePool()
    pool.models = [{"id": "vendor/known-free:free", "name": "Known free"}]

    monkeypatch.setattr(
        "hidden_core.freepool.httpx.AsyncClient",
        lambda **kwargs: FakeClient({"data": "not-a-list"}),
    )
    result = __import__("asyncio").run(pool.refresh())
    assert result["count"] == 1
    assert result["models"][0]["id"] == "vendor/known-free:free"
    assert result["last_error"] == "TypeError"


def test_shield_bounds_rate_limit_identity_memory():
    from hidden_core.shield import ShieldHiddenCore

    shield = ShieldHiddenCore(limit=10, window_seconds=60, max_rate_keys=100)
    for index in range(150):
        assert shield.allow_rate(f"source-{index}", now=1)
    assert len(shield._hits) == 100
    assert "source-0" not in shield._hits
    assert "source-149" in shield._hits
