from hidden_core.telemetry import TelemetryEventIn, TelemetryStore


def make_event(**overrides):
    data = {
        "agent_id": "agent:test",
        "model": "test-model",
        "action": "document.read",
        "resource": "document:123",
        "decision": "allow",
        "enforcement": "allowed",
        "input_tokens": 100,
        "output_tokens": 25,
        "cost_usd": 0.01,
    }
    data.update(overrides)
    return TelemetryEventIn(**data)


def test_denied_action_blocked_is_not_a_bypass():
    store = TelemetryStore()
    event = store.ingest(make_event(decision="deny", enforcement="blocked"))
    assert event.possible_bypass is False
    assert event.total_tokens == 125


def test_denied_action_allowed_by_enforcement_is_flagged():
    store = TelemetryStore()
    event = store.ingest(make_event(decision="deny", enforcement="allowed"))
    assert event.possible_bypass is True
    assert event.severity == "critical"


def test_observed_effect_after_denial_is_flagged():
    store = TelemetryStore()
    event = store.ingest(
        make_event(decision="deny", enforcement="not_observed", observed_effect=True)
    )
    assert event.possible_bypass is True


def test_summary_aggregates_tokens_and_cost():
    store = TelemetryStore()
    store.ingest(make_event(input_tokens=100, output_tokens=50, cost_usd=0.02))
    store.ingest(make_event(input_tokens=200, output_tokens=75, cost_usd=0.03))
    summary = store.summary()
    assert summary["total_events"] == 2
    assert summary["tokens"] == 425
    assert summary["input_tokens"] == 300
    assert summary["output_tokens"] == 125
    assert summary["cost_usd"] == 0.05
