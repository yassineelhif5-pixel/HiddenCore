from datetime import UTC, datetime, timedelta

from hidden_core.resilience import ResilienceEngine, RuntimeObservation


def test_resilience_waits_for_minimum_sample_count():
    engine = ResilienceEngine(min_samples=6)
    result = engine.observe(RuntimeObservation(
        entity_id="db-primary", entity_type="resource", success=True, latency_ms=20
    ))
    assert result["status"] == "warming_up"
    assert result["confidence"] == "low"
    assert result["recommendation"] == "observe"


def test_resilience_opens_breaker_after_consecutive_failures():
    engine = ResilienceEngine(min_samples=6)
    now = datetime.now(UTC)
    for i in range(12):
        engine.observe(RuntimeObservation(
            entity_id="agent-a", entity_type="agent", success=True,
            latency_ms=100, timestamp=now + timedelta(seconds=i)
        ))
    result = None
    for i in range(5):
        result = engine.observe(RuntimeObservation(
            entity_id="agent-a", entity_type="agent", success=False,
            latency_ms=500, timeout=True, timestamp=now + timedelta(seconds=20+i)
        ))
    assert result["circuit_breaker"] == "open"
    assert result["status"] == "critical"
    assert result["recommendation"] == "failover_or_hold"
    assert "consecutive_failures" in result["signals"]


def test_resilience_breaker_recovers_only_after_probe_successes():
    engine = ResilienceEngine(min_samples=6, cooldown_seconds=5, recovery_successes=3)
    clock_now = [datetime.now(UTC)]
    engine = ResilienceEngine(
        min_samples=6, cooldown_seconds=5, recovery_successes=3,
        clock=lambda: clock_now[0],
    )
    for _ in range(12):
        engine.observe(RuntimeObservation(
            entity_id="storage-x", entity_type="resource", success=True, latency_ms=25
        ))
    for _ in range(5):
        result = engine.observe(RuntimeObservation(
            entity_id="storage-x", entity_type="resource", success=False,
            latency_ms=80,
        ))
    assert result["circuit_breaker"] == "open"

    clock_now[0] += timedelta(seconds=6)
    for _ in range(2):
        result = engine.observe(RuntimeObservation(
            entity_id="storage-x", entity_type="resource", success=True, latency_ms=25
        ))
        assert result["circuit_breaker"] == "half_open"
    result = engine.observe(RuntimeObservation(
        entity_id="storage-x", entity_type="resource", success=True, latency_ms=25
    ))
    assert result["circuit_breaker"] == "closed"


def test_resilience_separates_agent_and_resource_baselines():
    engine = ResilienceEngine(min_samples=6)
    for _ in range(8):
        engine.observe(RuntimeObservation(
            entity_id="shared-id", entity_type="resource", success=True, latency_ms=30
        ))
        engine.observe(RuntimeObservation(
            entity_id="shared-id", entity_type="agent", success=True, latency_ms=300
        ))
    snapshot = engine.snapshot()
    assert snapshot["entities_tracked"] == 2
    assert {item["entity_type"] for item in snapshot["entities"]} == {"agent", "resource"}
    assert snapshot["business_payload_inspected"] is False


def test_resilience_breaker_open_is_critical_even_during_warmup():
    engine = ResilienceEngine(min_samples=12)
    result = None
    for _ in range(5):
        result = engine.observe(RuntimeObservation(
            entity_id="new-agent", entity_type="agent", success=False,
            latency_ms=900, timeout=True
        ))
    assert result["sample_count"] == 5
    assert result["circuit_breaker"] == "open"
    assert result["status"] == "critical"
    assert result["recommendation"] == "failover_or_hold"


def test_resilience_api_requires_api_token_and_accepts_metadata():
    from fastapi.testclient import TestClient
    from hidden_core.main import app

    client = TestClient(app, headers={"Authorization": "Bearer test-api-token"})
    response = client.post("/v1/resilience/observe", json={
        "entity_id": "api-test-resource", "entity_type": "resource",
        "success": True, "latency_ms": 42, "retry_count": 0
    })
    assert response.status_code == 200
    assert response.json()["entity_id"] == "api-test-resource"
    assert response.json()["business_payload_inspected"] is False


def test_resilience_bounds_entity_cardinality():
    engine = ResilienceEngine(min_samples=6, max_entities=100)
    for index in range(105):
        engine.observe(RuntimeObservation(
            entity_id=f"ephemeral-{index}", entity_type="agent",
            success=True, latency_ms=10
        ))
    snapshot = engine.snapshot()
    assert snapshot["entities_tracked"] == 100
    assert snapshot["max_entities"] == 100


def test_resilience_ewma_detects_sustained_latency_degradation():
    engine = ResilienceEngine(min_samples=6)
    for _ in range(12):
        engine.observe(RuntimeObservation(
            entity_id="slow-resource", entity_type="resource",
            success=True, latency_ms=100
        ))
    result = None
    for _ in range(10):
        result = engine.observe(RuntimeObservation(
            entity_id="slow-resource", entity_type="resource",
            success=True, latency_ms=500
        ))
    assert result["latency_ewma_ratio"] > 1.5
    assert "latency_trend_degradation" in result["signals"]
    assert result["score"] >= 40


def test_resilience_caller_timestamp_cannot_bypass_breaker_cooldown():
    clock_now = [datetime.now(UTC)]
    engine = ResilienceEngine(min_samples=6, cooldown_seconds=30, clock=lambda: clock_now[0])
    for _ in range(5):
        result = engine.observe(RuntimeObservation(
            entity_id="clock-guard", entity_type="agent",
            success=False, latency_ms=100, timestamp=clock_now[0] + timedelta(days=5),
        ))
    assert result["circuit_breaker"] == "open"
    result = engine.observe(RuntimeObservation(
        entity_id="clock-guard", entity_type="agent",
        success=True, latency_ms=10, timestamp=clock_now[0] + timedelta(days=10),
    ))
    assert result["circuit_breaker"] == "open"
