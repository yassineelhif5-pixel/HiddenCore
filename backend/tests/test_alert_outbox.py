from hidden_core.alert_outbox import AlertOutbox
from hidden_core.alerts import AlertIn, AlertRecord, DeliveryResult


def make_alert() -> AlertRecord:
    request = AlertIn(
        source="unit-test",
        event_type="provider_down",
        severity="high",
        message="Provider unavailable",
        channels=["api", "email"],
    )
    return AlertRecord(
        **request.model_dump(),
        alert_id="alert-test-1",
        fingerprint="fingerprint-test",
        created_at=1000.0,
        deliveries=[],
    )


def test_outbox_persists_alert_and_channel_deliveries(tmp_path):
    path = tmp_path / "alerts.sqlite3"
    alert = make_alert()
    first = AlertOutbox(path)
    first.enqueue(alert)
    assert first.stats()["pending"] == 2

    reopened = AlertOutbox(path)
    item = reopened.claim()
    assert item is not None
    assert item["alert"].alert_id == alert.alert_id
    assert item["channel"] in {"api", "email"}
    reopened.complete(
        item["delivery_id"],
        DeliveryResult(channel=item["channel"], status="sent", detail="accepted"),
        item["attempt"],
    )
    assert reopened.stats()["sent"] == 1
    assert reopened.stats()["pending"] == 1


def test_outbox_retries_then_moves_delivery_to_dead_letter(tmp_path):
    outbox = AlertOutbox(tmp_path / "alerts.sqlite3", max_attempts=2)
    outbox.enqueue(make_alert())
    item = outbox.claim()
    assert item is not None
    outbox.complete(
        item["delivery_id"],
        DeliveryResult(channel=item["channel"], status="failed", detail="provider_error"),
        item["attempt"],
    )
    assert outbox.stats()["pending"] == 2

    # Make the retry immediately eligible without sleeping.
    import sqlite3
    with sqlite3.connect(outbox.path) as db:
        db.execute("UPDATE hc_alert_deliveries SET available_at=0 WHERE state='pending'")
    retry = outbox.claim()
    assert retry is not None
    outbox.complete(
        retry["delivery_id"],
        DeliveryResult(channel=retry["channel"], status="failed", detail="provider_error"),
        retry["attempt"],
    )
    assert outbox.stats()["dead"] == 1


def test_outbox_claim_is_exclusive_across_instances(tmp_path):
    path = tmp_path / "alerts.sqlite3"
    first, second = AlertOutbox(path), AlertOutbox(path)
    first.enqueue(make_alert())
    left, right = first.claim(), second.claim()
    assert left is not None
    assert right is not None
    assert left["delivery_id"] != right["delivery_id"]
