import json

import httpx
import pytest

from hidden_core.adapter import GuardedHTTPClient
from hidden_core.translation import (
    DeepLTranslationAdapter,
    TranslationDisabled,
    TranslationPlanRejected,
    TranslationProviderError,
)


class FakePEP:
    agent_id = "agent:translator"
    workload_secret = "w" * 40

    def __init__(self, allow=True, route_plan=None):
        self.allow = allow
        self.route_plan = route_plan or _route_plan()
        self.calls = []
        self.route_signals = []

    def evaluate_route(self, signal):
        self.route_signals.append(dict(signal))
        return self.route_plan

    def execute(self, *, action, resource, operation, context=None, risk=None):
        self.calls.append((action, resource))
        if not self.allow:
            from hidden_core.client import AuthorizationDenied

            raise AuthorizationDenied("denied")
        return operation()


def _route_plan(**overrides):
    value = {
        "engine": "HIDDEN ROUTE",
        "route_id": "route-123",
        "subject": "agent:translator",
        "action": "agent.message.send",
        "resource": "message:123",
        "selected_action": "translate_communication",
        "pep_decision": "allow",
        "translation": {
            "required": True,
            "source_language": "en",
            "target_language": "fr",
            "translated": False,
            "adapter_available": True,
        },
    }
    value.update(overrides)
    return value


def _adapter(provider_handler, pep=None, enabled=True, approved=True, endpoint="https://api-free.deepl.com"):
    pep = pep or FakePEP()
    guarded = GuardedHTTPClient(
        pep_client=pep,
        allowed_origins=[endpoint],
        control_plane_url="https://hidden-core.test",
        transport=httpx.MockTransport(provider_handler),
        telemetry_transport=httpx.MockTransport(lambda request: httpx.Response(200)),
        observe_latency_ms=60_000,
    )
    adapter = DeepLTranslationAdapter(
        guarded_client=guarded,
        api_key="deepl-test-api-key-123456",
        endpoint=endpoint,
        enabled=enabled,
        data_egress_approved=approved,
    )
    return adapter, guarded, pep


def test_translate_signal_runs_route_evaluation_then_separate_translation_pep():
    provider_requests = []
    pep = FakePEP(route_plan=_route_plan())

    def provider(request):
        provider_requests.append(request)
        return httpx.Response(
            200,
            json={"translations": [{"text": "Bonjour", "detected_source_language": "EN"}]},
        )

    adapter, guarded, _ = _adapter(provider, pep=pep)
    signal = {
        "subject": "agent:translator",
        "action": "agent.message.send",
        "resource": "message:123",
        "event_type": "language_mismatch",
        "source_language": "en",
        "target_language": "fr",
    }
    try:
        result = adapter.translate_signal(signal=signal, text="Hello")
    finally:
        guarded.close()

    assert result.text == "Bonjour"
    assert pep.route_signals == [signal]
    assert pep.calls == [("communication.translate", "message:123")]
    assert len(provider_requests) == 1


def test_route_message_translates_only_after_route_plan_and_pep_allow():
    provider_requests = []

    def provider(request):
        provider_requests.append(request)
        assert request.headers["Authorization"] == "DeepL-Auth-Key deepl-test-api-key-123456"
        body = json.loads(request.content)
        assert body["text"] == ["Hello from one agent"]
        assert body["target_lang"] == "FR"
        assert body["source_lang"] == "EN"
        return httpx.Response(
            200,
            json={"translations": [{"text": "Bonjour d’un agent", "detected_source_language": "EN"}]},
        )

    adapter, guarded, pep = _adapter(provider)
    try:
        result = adapter.translate_route_message(
            route_plan=_route_plan(),
            text="Hello from one agent",
        )
    finally:
        guarded.close()

    assert result.text == "Bonjour d’un agent"
    assert result.source_language == "EN"
    assert result.target_language == "FR"
    assert pep.calls == [("communication.translate", "message:123")]
    assert len(provider_requests) == 1


@pytest.mark.parametrize(
    ("enabled", "approved"),
    [(False, True), (True, False)],
)
def test_translation_requires_explicit_feature_and_egress_opt_in(enabled, approved):
    calls = []
    adapter, guarded, pep = _adapter(
        lambda request: calls.append(request) or httpx.Response(200),
        enabled=enabled,
        approved=approved,
    )
    try:
        with pytest.raises(TranslationDisabled):
            adapter.translate_route_message(
                route_plan=_route_plan(),
                text="Private message",
            )
    finally:
        guarded.close()
    assert calls == []
    assert pep.calls == []


@pytest.mark.parametrize(
    "plan",
    [
        _route_plan(pep_decision="hold"),
        _route_plan(pep_decision="deny"),
        _route_plan(selected_action="hold_for_review"),
        _route_plan(translation={"required": True, "target_language": "fr", "adapter_available": False}),
    ],
)
def test_translation_rejects_non_authorized_route_plans(plan):
    calls = []
    adapter, guarded, pep = _adapter(
        lambda request: calls.append(request) or httpx.Response(200)
    )
    try:
        with pytest.raises(TranslationPlanRejected):
            adapter.translate_route_message(route_plan=plan, text="Hello")
    finally:
        guarded.close()
    assert calls == []
    assert pep.calls == []


def test_pep_denial_prevents_provider_call():
    provider_calls = []
    pep = FakePEP(allow=False)
    adapter, guarded, _ = _adapter(
        lambda request: provider_calls.append(request) or httpx.Response(200),
        pep=pep,
    )
    try:
        from hidden_core.client import AuthorizationDenied

        with pytest.raises(AuthorizationDenied):
            adapter.translate_route_message(route_plan=_route_plan(), text="Hello")
    finally:
        guarded.close()
    assert provider_calls == []


def test_provider_error_does_not_expose_provider_response_body():
    adapter, guarded, _ = _adapter(
        lambda request: httpx.Response(403, json={"message": "secret provider detail"})
    )
    try:
        with pytest.raises(TranslationProviderError, match="HTTP 403") as exc:
            adapter.translate_route_message(route_plan=_route_plan(), text="Hello")
    finally:
        guarded.close()
    assert "secret provider detail" not in str(exc.value)


def test_unsupported_provider_endpoint_is_rejected():
    with pytest.raises(ValueError):
        _adapter(
            lambda request: httpx.Response(200),
            endpoint="https://attacker.example",
        )


def test_message_size_and_empty_text_are_rejected_before_provider_call():
    calls = []
    adapter, guarded, _ = _adapter(
        lambda request: calls.append(request) or httpx.Response(200)
    )
    try:
        with pytest.raises(ValueError):
            adapter.translate_route_message(route_plan=_route_plan(), text=" ")
        with pytest.raises(ValueError):
            adapter.translate_route_message(
                route_plan=_route_plan(),
                text="x" * 30001,
            )
    finally:
        guarded.close()
    assert calls == []
