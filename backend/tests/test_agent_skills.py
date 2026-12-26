import json
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from hidden_core.main import app
from hidden_core.optimizer import OptimizationRequest
from hidden_core.policy import Policy, PolicyEngine
from hidden_core.resilience import ResilienceEngine, RuntimeObservation
from hidden_core.risk import RiskAssessmentRequest, RiskEngine, risk_store
from hidden_core.skills_runtime import (
    GhostSimulationRequest,
    SwitchPreflightRequest,
    preflight_switch,
    simulate_ghost,
)
from hidden_core.telemetry import telemetry_store


def _optimization():
    return OptimizationRequest(
        task_type="reasoning",
        current_model_id="model-current",
        input_tokens=1000,
        output_tokens=1000,
        minimum_quality=0.8,
        candidates=[
            {
                "model_id": "model-current",
                "provider": "provider-a",
                "input_usd_per_million": 5,
                "output_usd_per_million": 10,
                "quality_score": 0.9,
                "estimated_latency_ms": 200,
                "data_region": "eu",
            },
            {
                "model_id": "model-target",
                "provider": "provider-b",
                "input_usd_per_million": 1,
                "output_usd_per_million": 2,
                "quality_score": 0.95,
                "estimated_latency_ms": 100,
                "data_region": "eu",
            },
        ],
    )


def _switch_request(**overrides):
    values = {
        "subject": "agent:finance",
        "target_model_id": "model-target",
        "resource": "model:model-target",
        "optimization": _optimization(),
        "risk": RiskAssessmentRequest(
            agent_id="agent:finance",
            action="model.switch",
            resource="model:model-target",
            data_sensitivity="public",
            privilege_level="standard",
        ),
        "credential_reference": "env:TARGET_PROVIDER_KEY",
        "health_entity_id": "model-target",
    }
    values.update(overrides)
    return SwitchPreflightRequest(**values)


def _healthy_engine():
    now = datetime(2026, 12, 26, tzinfo=UTC)
    engine = ResilienceEngine(min_samples=6, clock=lambda: now)
    for index in range(6):
        engine.observe(
            RuntimeObservation(
                entity_id="model-target",
                entity_type="resource",
                success=True,
                latency_ms=100 + index,
                timestamp=now - timedelta(seconds=6 - index),
            )
        )
    return engine


def test_ghost_simulation_is_read_only_and_returns_pep_decision():
    policy = PolicyEngine([
        Policy("allow-read", "agent:reader", "document.read", "document:", "allow")
    ])
    request = GhostSimulationRequest(
        subject="agent:reader",
        action="document.read",
        resource="document:invoice-123",
    )
    risk_before = risk_store.summary()
    telemetry_before = telemetry_store.summary()
    resilience = ResilienceEngine()
    result = simulate_ghost(
        request,
        policy_engine=policy,
        risk_engine=RiskEngine(),
        resilience_engine=resilience,
    )
    assert result["mode"] == "SIMULATED"
    assert result["decision"] == "allow"
    assert result["executed"] is False
    assert result["protected_callback_invoked"] is False
    assert result["state_changed"] is False
    assert risk_store.summary() == risk_before
    assert telemetry_store.summary() == telemetry_before


def test_ghost_holds_high_impact_action_when_risk_metadata_is_missing():
    policy = PolicyEngine([
        Policy("allow-export", "agent:finance", "document.export", "document:", "allow")
    ])
    request = GhostSimulationRequest(
        subject="agent:finance",
        action="document.export",
        resource="document:invoice-123",
    )
    result = simulate_ghost(
        request,
        policy_engine=policy,
        risk_engine=RiskEngine(),
        resilience_engine=ResilienceEngine(),
    )
    assert result["decision"] == "hold"
    assert result["executed"] is False


def test_ghost_rejects_business_payload_in_context():
    with pytest.raises(ValueError, match="technical metadata keys only"):
        GhostSimulationRequest(
            subject="agent:reader",
            action="document.read",
            resource="document:123",
            context={"prompt": "private customer text"},
        )


def test_ghost_rejects_nested_context_values():
    with pytest.raises(ValueError):
        GhostSimulationRequest(
            subject="agent:reader",
            action="document.read",
            resource="document:123",
            context={"environment": {"customer": "private"}},
        )


def test_ghost_rejects_risk_metadata_for_another_scope():
    try:
        GhostSimulationRequest(
            subject="agent:finance",
            action="document.read",
            resource="document:123",
            risk=RiskAssessmentRequest(
                agent_id="agent:other",
                action="document.read",
                resource="document:123",
            ),
        )
    except ValueError as exc:
        assert "Risk metadata must match" in str(exc)
    else:
        raise AssertionError("Mismatched risk scope should be rejected")


def test_switch_preflight_is_policy_aware_and_never_enables_live_execution(monkeypatch):
    monkeypatch.setenv("TARGET_PROVIDER_KEY", "test-secret")
    policy = PolicyEngine([
        Policy("allow-switch", "agent:finance", "model.switch", "model:", "allow")
    ])
    result = preflight_switch(
        _switch_request(),
        policy_engine=policy,
        risk_engine=RiskEngine(),
        resilience_engine=_healthy_engine(),
    )
    checks = {item["name"]: item["passed"] for item in result["checks"]}
    assert checks["policy_and_pep"]
    assert checks["risk"]
    assert checks["target_candidate"]
    assert checks["optimizer_preference"]
    assert checks["credential_reference"]
    assert checks["resilience_health"]
    assert not checks["provider_adapter"]
    assert result["preflight_passed"] is True
    assert result["ready_for_execution"] is False
    assert result["recommendation"] == "switch_candidate"
    assert result["execution_blockers"] == ["provider_adapter_not_implemented"]
    assert result["execution_mode"] == "recommendation_only"
    assert result["executed"] is False
    assert result["live_switch_supported"] is False


def test_switch_preflight_denies_without_explicit_policy():
    result = preflight_switch(
        _switch_request(),
        policy_engine=PolicyEngine([]),
        risk_engine=RiskEngine(),
        resilience_engine=_healthy_engine(),
    )
    assert result["recommendation"] == "deny"
    assert result["ready_for_execution"] is False
    assert not next(item for item in result["checks"] if item["name"] == "policy_and_pep")["passed"]


def test_switch_preflight_holds_when_risk_requires_approval(monkeypatch):
    monkeypatch.setenv("TARGET_PROVIDER_KEY", "test-secret")
    request = _switch_request(
        risk=RiskAssessmentRequest(
            agent_id="agent:finance",
            action="model.switch",
            resource="model:model-target",
            data_sensitivity="restricted",
            privilege_level="admin",
            external_destination=True,
            irreversible=True,
        )
    )
    result = preflight_switch(
        request,
        policy_engine=PolicyEngine([
            Policy("allow-switch", "agent:finance", "model.switch", "model:", "allow")
        ]),
        risk_engine=RiskEngine(),
        resilience_engine=_healthy_engine(),
    )
    assert result["recommendation"] in {"hold", "deny"}
    assert result["ready_for_execution"] is False


def test_switch_preflight_holds_without_credential_or_health_evidence(monkeypatch):
    monkeypatch.delenv("TARGET_PROVIDER_KEY", raising=False)
    request = _switch_request(credential_reference=None, health_entity_id=None)
    result = preflight_switch(
        request,
        policy_engine=PolicyEngine([
            Policy("allow-switch", "agent:finance", "model.switch", "model:", "allow")
        ]),
        risk_engine=RiskEngine(),
        resilience_engine=ResilienceEngine(),
    )
    checks = {item["name"]: item["passed"] for item in result["checks"]}
    assert not checks["credential_reference"]
    assert not checks["resilience_health"]
    assert result["ready_for_execution"] is False


def test_switch_request_requires_target_candidate_and_matching_risk_scope():
    try:
        _switch_request(
            target_model_id="model-missing",
            resource="model:model-missing",
            risk=RiskAssessmentRequest(
                agent_id="agent:finance",
                action="model.switch",
                resource="model:model-missing",
                data_sensitivity="public",
            ),
        )
    except ValueError as exc:
        assert "Target model must exist" in str(exc)
    else:
        raise AssertionError("Unknown target model should be rejected")


def test_ghost_and_switch_api_endpoints_require_authenticated_agent(monkeypatch):
    agent_id = "agent:invoice-reader"
    token = "agent-test-token-with-sufficient-entropy"
    monkeypatch.setenv("HC_AGENT_TOKENS", json.dumps({agent_id: token}))
    monkeypatch.setenv("HC_MTLS_REQUIRED", "false")
    client = TestClient(app)
    headers = {"X-HC-Agent-ID": agent_id, "Authorization": f"Bearer {token}"}
    ghost = client.post(
        "/v1/skills/ghost/simulate",
        headers=headers,
        json={
            "subject": agent_id,
            "action": "document.read",
            "resource": "document:123",
        },
    )
    assert ghost.status_code == 200
    assert ghost.json()["mode"] == "SIMULATED"
    assert ghost.json()["executed"] is False

    mismatch = client.post(
        "/v1/skills/ghost/simulate",
        headers=headers,
        json={
            "subject": "agent:other",
            "action": "document.read",
            "resource": "document:123",
        },
    )
    assert mismatch.status_code == 403

    switch = client.post(
        "/v1/skills/switch/preflight",
        headers=headers,
        json={
            "subject": agent_id,
            "target_model_id": "model-target",
            "resource": "model:model-target",
            "optimization": _optimization().model_dump(mode="json"),
            "risk": RiskAssessmentRequest(
                agent_id=agent_id,
                action="model.switch",
                resource="model:model-target",
                data_sensitivity="public",
            ).model_dump(mode="json"),
        },
    )
    assert switch.status_code == 200
    assert switch.json()["execution_mode"] == "recommendation_only"
    assert switch.json()["executed"] is False
    assert switch.json()["ready_for_execution"] is False


def test_mcp_ghost_tool_uses_read_only_runtime():
    pytest.importorskip("mcp")
    from hidden_core.mcp_server import ghost_simulate

    result = ghost_simulate(
        subject="agent:invoice-reader",
        action="document.read",
        resource="document:invoice-123",
    )
    assert result["skill"] == "ghost"
    assert result["mode"] == "SIMULATED"
    assert result["executed"] is False
    assert result["state_changed"] is False


def test_mcp_switch_tool_never_performs_live_switch():
    pytest.importorskip("mcp")
    from hidden_core.mcp_server import switch_preflight

    result = switch_preflight(
        subject="agent:finance",
        target_model_id="model-target",
        resource="model:model-target",
        optimization=_optimization().model_dump(mode="json"),
        risk=RiskAssessmentRequest(
            agent_id="agent:finance",
            action="model.switch",
            resource="model:model-target",
            data_sensitivity="public",
        ).model_dump(mode="json"),
    )
    assert result["skill"] == "switch"
    assert result["execution_mode"] == "recommendation_only"
    assert result["executed"] is False
    assert result["live_switch_supported"] is False
