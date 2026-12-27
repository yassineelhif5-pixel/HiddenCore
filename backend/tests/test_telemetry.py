from concurrent.futures import ThreadPoolExecutor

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


def test_sqlite_telemetry_survives_restart_and_keeps_summary(tmp_path):
    database = tmp_path / "trace.sqlite3"
    first = TelemetryStore(database_path=database)
    first.ingest(make_event(input_tokens=10, output_tokens=5))
    first.ingest(make_event(decision="deny", enforcement="blocked"))

    reopened = TelemetryStore(database_path=database)
    events = reopened.list_events()
    assert len(events) == 2
    assert events[0].decision == "deny"
    assert reopened.summary()["tokens"] == 140
    assert reopened.summary()["denied"] == 1


def test_sqlite_telemetry_concurrent_writers_are_retained(tmp_path):
    database = tmp_path / "trace.sqlite3"
    stores = [TelemetryStore(database_path=database) for _ in range(4)]
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(stores[i % 4].ingest, make_event()) for i in range(40)]
        [future.result() for future in futures]
    assert stores[0].summary()["total_events"] == 40
    assert len(stores[1].list_events(100)) == 40


def test_sqlite_telemetry_retention_is_bounded(tmp_path):
    database = tmp_path / "trace.sqlite3"
    store = TelemetryStore(max_events=100, database_path=database)
    for _ in range(105):
        store.ingest(make_event())
    assert store.summary()["total_events"] == 100
