import json
import time

from fastapi import FastAPI, Response
from fastapi.testclient import TestClient

from hidden_core.hidden_route import RouteRule, RouteRuleSet, route_event_store, route_rule_store
from hidden_core.main import RouteObservationMiddleware, app

observer_test_app = FastAPI()
observer_test_app.add_middleware(RouteObservationMiddleware)


@observer_test_app.get("/v1/test-route-observer-error")
def _test_route_observer_error():
    return Response(status_code=503)


@observer_test_app.get("/v1/test-route-observer-latency")
def _test_route_observer_latency():
    time.sleep(0.02)
    return {"ok": True}


def _headers():
    return {
        "X-HC-Agent-ID": "agent:invoice-reader",
        "Authorization": "Bearer route-observer-test-token",
        "X-HC-Action": "document.read",
        "X-HC-Resource": "document:invoice-123",
    }


def test_api_5xx_is_automatically_routed_and_journaled(monkeypatch):
    monkeypatch.setenv(
        "HC_AGENT_TOKENS",
        json.dumps({"agent:invoice-reader": "route-observer-test-token"}),
    )
    route_event_store.clear()
    client = TestClient(observer_test_app)
    response = client.get("/v1/test-route-observer-error", headers=_headers())
    assert response.status_code == 503
    events = route_event_store.list()
    assert len(events) == 1
    assert events[0]["event_type"] == "api_error"
    assert events[0]["http_status_code"] == 503
    assert events[0]["observation_source"] == "automatic_api_response"
    assert events[0]["executed"] is False


def test_latency_rule_automatically_routes_slow_api_response(monkeypatch):
    monkeypatch.setenv(
        "HC_AGENT_TOKENS",
        json.dumps({"agent:invoice-reader": "route-observer-test-token"}),
    )
    previous = route_rule_store.get()
    route_rule_store.replace(
        RouteRuleSet(
            rules=[
                RouteRule(
                    name="Slow API response",
                    trigger="latency",
                    route_action="hold_for_review",
                    min_latency_ms=1,
                )
            ]
        )
    )
    route_event_store.clear()
    try:
        client = TestClient(observer_test_app)
        response = client.get("/v1/test-route-observer-latency", headers=_headers())
        assert response.status_code == 200
        events = route_event_store.list()
        assert len(events) == 1
        assert events[0]["event_type"] == "latency"
        assert events[0]["selected_action"] == "hold_for_review"
        assert events[0]["executed"] is False
    finally:
        route_rule_store.replace(previous)


def test_admin_can_read_automatic_route_event_journal(monkeypatch):
    monkeypatch.setenv("HC_ADMIN_TOKEN", "route-admin-test-token")
    route_event_store.clear()
    route_event_store.add({
        "route_id": "test-route-event",
        "event_type": "api_error",
        "observation_source": "automatic_api_response",
    })
    client = TestClient(app)
    response = client.get(
        "/v1/admin/route-events",
        headers={"Authorization": "Bearer route-admin-test-token"},
    )
    assert response.status_code == 200
    assert response.json()[0]["route_id"] == "test-route-event"
