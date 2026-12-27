import json

import pytest
from fastapi.testclient import TestClient

from hidden_core.hidden_route import (
    HiddenRouteEngine,
    RouteRule,
    RouteRuleSet,
    RouteRuleStore,
    RouteSignal,
)
from hidden_core.main import app
from hidden_core.pep import PolicyEnforcementPoint
from hidden_core.policy import Policy, PolicyEngine
from hidden_core.risk import RiskEngine


def _pep(allowed=True):
    policies = (
        [Policy("allow-read", "agent:reader", "document.read", "document:", "allow")]
        if allowed else []
    )
    return PolicyEnforcementPoint(PolicyEngine(policies), RiskEngine())


def _signal(**overrides):
    values = {
        "subject": "agent:reader",
        "action": "document.read",
        "resource": "document:invoice-123",
    }
    values.update(overrides)
    return RouteSignal(**values)


def _engine(*rules):
    return HiddenRouteEngine(
        store=_MemoryRuleStore(RouteRuleSet(rules=list(rules))),
    )


class _MemoryRuleStore:
    def __init__(self, rules):
        self.rules = rules

    def get(self):
        return self.rules.model_copy(deep=True)


def test_api_error_routes_to_user_selected_fallback_without_executing():
    rule = RouteRule(
        name="API error fallback",
        trigger="api_error",
        route_action="fallback_model",
        min_status_code=500,
        target_model_id="model-safe",
        operation="document.read",
    )
    result = _engine(rule).evaluate(
        _signal(event_type="api_error", api_status_code=503), pep=_pep()
    )
    assert result["selected_action"] == "fallback_model"
    assert result["pep_decision"] == "allow"
    assert result["execution_blockers"] == ["provider_failover_adapter_not_implemented"]
    assert result["executed"] is False
    assert result["live_routing_performed"] is False
    assert result["protected_action_authorized"] is False


def test_pep_deny_overrides_user_retry_rule():
    rule = RouteRule(
        name="Retry after error",
        trigger="api_error",
        route_action="retry_safe",
    )
    result = _engine(rule).evaluate(
        _signal(event_type="api_error", api_status_code=500, idempotent=True),
        pep=_pep(allowed=False),
    )
    assert result["selected_action"] == "block"
    assert result["pep_decision"] == "deny"
    assert result["executed"] is False


def test_failed_content_verification_fails_closed_even_when_policy_allows():
    rule = RouteRule(
        name="Content verification",
        trigger="content_verification",
        route_action="verify_with_hidden_core",
    )
    result = _engine(rule).evaluate(
        _signal(event_type="content_verification", content_verification="failed"),
        pep=_pep(),
    )
    assert result["selected_action"] == "hold_for_review"
    assert result["pep_decision"] == "hold"
    assert result["protected_action_authorized"] is False


def test_critical_risk_score_without_full_risk_record_is_denied():
    result = _engine().evaluate(
        _signal(event_type="risk", risk_score=90), pep=_pep()
    )
    assert result["selected_action"] == "block"
    assert result["pep_decision"] == "deny"


def test_high_risk_score_without_full_risk_record_is_held():
    result = _engine().evaluate(
        _signal(event_type="risk", risk_score=60), pep=_pep()
    )
    assert result["selected_action"] == "hold_for_review"
    assert result["pep_decision"] == "hold"


def test_retry_rule_requires_idempotency_and_attempt_budget():
    rule = RouteRule(
        name="Safe retry",
        trigger="api_error",
        route_action="retry_safe",
        max_failure_count=2,
    )
    result = _engine(rule).evaluate(
        _signal(event_type="api_error", api_status_code=502, idempotent=False),
        pep=_pep(),
    )
    assert result["selected_action"] == "hold_for_review"
    assert result["pep_decision"] == "hold"

    safe = _engine(rule).evaluate(
        _signal(event_type="api_error", api_status_code=502, idempotent=True, failure_count=1),
        pep=_pep(),
    )
    assert safe["selected_action"] == "retry_safe"
    assert safe["executed"] is False
    assert "retry_executor_not_implemented" in safe["execution_blockers"]


def test_language_mismatch_requires_translation_adapter_and_never_fakes_translation():
    rule = RouteRule(
        name="Normalize agent language",
        trigger="language_mismatch",
        route_action="translate_communication",
        target_language="fr",
    )
    result = _engine(rule).evaluate(
        _signal(
            event_type="language_mismatch",
            source_language="en",
            target_language="fr",
        ),
        pep=_pep(),
    )
    assert result["selected_action"] == "hold_for_review"
    assert result["translation"]["required"] is True
    assert result["translation"]["translated"] is False
    assert result["pep_decision"] == "hold"
    assert "translation_adapter_not_configured" in result["execution_blockers"]


def test_registered_translation_adapter_is_offered_only_when_explicitly_enabled(monkeypatch):
    monkeypatch.setenv("HC_TRANSLATION_ADAPTER_AVAILABLE", "true")
    rule = RouteRule(
        name="Translate for receiving agent",
        trigger="language_mismatch",
        route_action="translate_communication",
        target_language="fr",
    )
    result = _engine(rule).evaluate(
        _signal(
            event_type="language_mismatch",
            source_language="en",
            target_language="de",
        ),
        pep=_pep(),
    )
    assert result["selected_action"] == "translate_communication"
    assert result["pep_decision"] == "allow"
    assert result["translation"]["adapter_available"] is True
    assert result["translation"]["translated"] is False
    assert result["execution_blockers"] == []
    assert result["executed"] is False
    assert result["protected_action_authorized"] is False


def test_pep_deny_overrides_registered_translation_adapter(monkeypatch):
    monkeypatch.setenv("HC_TRANSLATION_ADAPTER_AVAILABLE", "true")
    rule = RouteRule(
        name="Translate for receiving agent",
        trigger="language_mismatch",
        route_action="translate_communication",
        target_language="fr",
    )
    result = _engine(rule).evaluate(
        _signal(
            event_type="language_mismatch",
            source_language="en",
            target_language="fr",
        ),
        pep=_pep(allowed=False),
    )
    assert result["selected_action"] == "block"
    assert result["pep_decision"] == "deny"
    assert result["translation"]["adapter_available"] is True
    assert result["executed"] is False


def test_language_mismatch_rule_can_target_the_signal_language():
    rule = RouteRule(
        name="Translate for receiving agent",
        trigger="language_mismatch",
        route_action="translate_communication",
        target_language="fr",
    )
    result = _engine(rule).evaluate(
        _signal(
            event_type="language_mismatch",
            source_language="en",
            target_language="de",
        ),
        pep=_pep(),
    )
    assert result["translation"]["target_language"] == "fr"
    assert result["translation"]["translated"] is False
    assert result["translation"]["adapter_available"] is False
    assert result["pep_decision"] == "hold"
    assert result["executed"] is False
    assert result["execution_blockers"] == ["translation_adapter_not_configured"]


def test_agent_unhealthy_is_held_before_action():
    rule = RouteRule(
        name="Quarantine unhealthy agent",
        trigger="agent_health",
        route_action="quarantine_agent",
        agent_health="unhealthy",
    )
    result = _engine(rule).evaluate(
        _signal(event_type="agent_health", agent_health="unhealthy"), pep=_pep()
    )
    assert result["selected_action"] == "hold_for_review"
    assert result["pep_decision"] == "hold"


def test_route_rule_store_persists_atomically(tmp_path, monkeypatch):
    path = tmp_path / "route-rules.json"
    monkeypatch.setenv("HC_ROUTE_RULES_PATH", str(path))
    store = RouteRuleStore()
    expected = RouteRuleSet(rules=[
        RouteRule(name="API 5xx", trigger="api_error", route_action="hold_for_review")
    ])
    saved = store.replace(expected)
    reloaded = RouteRuleStore()
    assert saved.model_dump(mode="json") == expected.model_dump(mode="json")
    assert reloaded.get().model_dump(mode="json") == expected.model_dump(mode="json")
    assert path.exists()


def test_route_rule_rejects_missing_fallback_target():
    with pytest.raises(ValueError, match="target_model_id"):
        RouteRule(name="Fallback", trigger="api_error", route_action="fallback_model")


def test_route_signal_rejects_risk_metadata_for_another_resource():
    from hidden_core.risk import RiskAssessmentRequest

    with pytest.raises(ValueError, match="Risk metadata must match"):
        _signal(
            risk=RiskAssessmentRequest(
                agent_id="agent:reader",
                action="document.read",
                resource="document:other",
            )
        )


def test_admin_route_rules_api_and_authenticated_evaluation(monkeypatch, tmp_path):
    monkeypatch.setenv("HC_ADMIN_TOKEN", "admin-test-token-long-enough")
    monkeypatch.setenv("HC_AGENT_TOKENS", json.dumps({"agent:invoice-reader": "agent-test-token-long-enough"}))
    monkeypatch.setattr("hidden_core.main.route_rule_store.path", tmp_path / "route-rules.json")
    client = TestClient(app)
    admin = {"Authorization": "Bearer admin-test-token-long-enough"}
    saved = client.put(
        "/v1/admin/route-rules",
        headers=admin,
        json={
            "version": 1,
            "rules": [{
                "name": "Block failed verification",
                "trigger": "content_verification",
                "route_action": "hold_for_review",
                "content_verification": "failed",
            }],
        },
    )
    assert saved.status_code == 200
    assert len(saved.json()["rules"]) == 1
    listed = client.get("/v1/admin/route-rules", headers=admin)
    assert listed.status_code == 200
    assert listed.json()["rules"][0]["route_action"] == "hold_for_review"

    result = client.post(
        "/v1/route/evaluate",
        headers={
            "X-HC-Agent-ID": "agent:invoice-reader",
            "Authorization": "Bearer agent-test-token-long-enough",
        },
        json={
            "subject": "agent:invoice-reader",
            "action": "document.read",
            "resource": "document:invoice-123",
            "event_type": "content_verification",
            "content_verification": "failed",
        },
    )
    assert result.status_code == 200
    assert result.json()["selected_action"] == "hold_for_review"
    assert result.json()["pep_decision"] == "hold"
    assert result.json()["executed"] is False


def test_route_evaluation_rejects_mismatched_authenticated_agent(monkeypatch):
    monkeypatch.setenv("HC_AGENT_TOKENS", json.dumps({"agent:reader": "agent-test-token-long-enough"}))
    client = TestClient(app)
    result = client.post(
        "/v1/route/evaluate",
        headers={
            "X-HC-Agent-ID": "agent:reader",
            "Authorization": "Bearer agent-test-token-long-enough",
        },
        json={
            "subject": "agent:other",
            "action": "document.read",
            "resource": "document:invoice-123",
        },
    )
    assert result.status_code == 403
