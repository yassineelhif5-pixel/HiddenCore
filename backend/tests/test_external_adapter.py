import json

import httpx
import pytest

from hidden_core.adapter import GuardedHTTPClient, OriginNotAllowed
from hidden_core.client import AuthorizationDenied


class FakePEP:
    agent_id = "agent:billing"
    workload_secret = "a" * 24

    def __init__(self, allow=True):
        self.allow = allow
        self.calls = []

    def execute(self, *, action, resource, operation, context=None, risk=None):
        self.calls.append((action, resource))
        if not self.allow:
            raise AuthorizationDenied("denied")
        return operation()


def _client(pep, downstream, telemetry):
    return GuardedHTTPClient(
        pep_client=pep,
        allowed_origins=["https://api.partner.test"],
        control_plane_url="https://hidden-core.test",
        transport=downstream,
        telemetry_transport=telemetry,
        observe_latency_ms=60_000,
    )


def test_downstream_call_runs_only_after_pep_allow():
    downstream_calls = []
    telemetry_payloads = []

    def downstream_handler(request):
        downstream_calls.append(request)
        return httpx.Response(200, json={"ok": True})

    def telemetry_handler(request):
        telemetry_payloads.append(json.loads(request.content))
        return httpx.Response(200, json={"selected_action": "verify_with_hidden_core"})

    pep = FakePEP()
    with _client(
        pep,
        httpx.MockTransport(downstream_handler),
        httpx.MockTransport(telemetry_handler),
    ) as client:
        response = client.request(
            "POST",
            "https://api.partner.test/invoices",
            action="invoice.create",
            resource="invoice:123",
            json={"amount": 100},
        )

    assert response.status_code == 200
    assert len(downstream_calls) == 1
    assert pep.calls == [("invoice.create", "invoice:123")]
    assert telemetry_payloads == []


def test_pep_deny_prevents_any_downstream_call():
    downstream_calls = []
    pep = FakePEP(allow=False)
    with _client(
        pep,
        httpx.MockTransport(lambda request: downstream_calls.append(request)),
        httpx.MockTransport(lambda request: httpx.Response(200)),
    ) as client, pytest.raises(AuthorizationDenied):
        client.request(
            "POST",
            "https://api.partner.test/invoices",
            action="invoice.create",
            resource="invoice:123",
            json={"amount": 100},
        )
    assert downstream_calls == []


def test_429_sends_metadata_only_route_observation():
    observations = []

    def downstream_handler(request):
        assert request.content == b'{"private":"business-data"}'
        return httpx.Response(429, json={"private": "response-body"})

    def telemetry_handler(request):
        observations.append(json.loads(request.content))
        return httpx.Response(200, json={"executed": False})

    with _client(
        FakePEP(),
        httpx.MockTransport(downstream_handler),
        httpx.MockTransport(telemetry_handler),
    ) as client:
        response = client.request(
            "POST",
            "https://api.partner.test/invoices",
            action="invoice.create",
            resource="invoice:123",
            json={"private": "business-data"},
        )

    assert response.status_code == 429
    assert len(observations) == 1
    serialized = json.dumps(observations[0])
    assert "private" not in serialized
    assert "business-data" not in serialized
    assert observations[0]["event_type"] == "api_error"
    assert observations[0]["api_status_code"] == 429


def test_telemetry_failure_does_not_mask_downstream_response():
    def telemetry_handler(request):
        raise httpx.ConnectError("telemetry offline", request=request)

    with _client(
        FakePEP(),
        httpx.MockTransport(lambda request: httpx.Response(503)),
        httpx.MockTransport(telemetry_handler),
    ) as client:
        response = client.request(
            "GET",
            "https://api.partner.test/health",
            action="partner.health",
            resource="partner:api",
        )
    assert response.status_code == 503


def test_unlisted_origin_is_rejected_before_authorization():
    pep = FakePEP()
    with _client(
        pep,
        httpx.MockTransport(lambda request: httpx.Response(200)),
        httpx.MockTransport(lambda request: httpx.Response(200)),
    ) as client, pytest.raises(OriginNotAllowed):
        client.request(
            "GET",
            "https://attacker.test/steal",
            action="data.read",
            resource="secret:1",
        )
    assert pep.calls == []


def test_http_and_redirect_origins_are_not_followed():
    pep = FakePEP()
    with _client(
        pep,
        httpx.MockTransport(lambda request: httpx.Response(200)),
        httpx.MockTransport(lambda request: httpx.Response(200)),
    ) as client, pytest.raises(OriginNotAllowed):
        client.request(
            "GET",
            "http://api.partner.test/invoices",
            action="invoice.read",
            resource="invoice:1",
        )
    assert pep.calls == []


def test_response_size_limit_is_enforced():
    telemetry = []

    def telemetry_handler(request):
        telemetry.append(json.loads(request.content))
        return httpx.Response(200)

    with _client(
        FakePEP(),
        httpx.MockTransport(lambda request: httpx.Response(200, content=b"123456")),
        httpx.MockTransport(telemetry_handler),
    ) as client:
        client.max_response_bytes = 5
        from hidden_core.adapter import ResponseTooLarge

        with pytest.raises(ResponseTooLarge):
            client.request(
                "GET",
                "https://api.partner.test/large",
                action="file.read",
                resource="file:large",
            )
    assert telemetry[0]["error_code"] == "downstream_response_too_large"
