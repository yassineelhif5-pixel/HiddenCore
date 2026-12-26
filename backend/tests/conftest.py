import pytest


@pytest.fixture(autouse=True)
def configure_test_api_token(monkeypatch):
    monkeypatch.setenv("HC_API_TOKEN", "test-api-token")
