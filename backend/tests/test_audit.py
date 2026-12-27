import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor

from hidden_core.audit import AuditChain


def append_event(chain: AuditChain, index: int):
    return chain.append(
        subject=f"agent:{index}",
        action="document.read",
        resource=f"document:{index}",
        decision="allow",
    )


def test_empty_chain_is_valid():
    assert AuditChain().verify()


def test_appended_events_verify():
    chain = AuditChain()
    append_event(chain, 1)
    append_event(chain, 2)
    assert chain.verify()


def test_tampering_is_detected():
    chain = AuditChain()
    append_event(chain, 1)
    chain._events[0]["decision"] = "deny"
    assert not chain.verify()


def test_sqlite_chain_survives_restart(tmp_path):
    database = tmp_path / "audit.sqlite3"
    first = AuditChain(database_path=database)
    first_event = append_event(first, 1)
    append_event(first, 2)

    reopened = AuditChain(database_path=database)
    assert reopened.verify()
    assert reopened.list_events() == [first_event, *reopened.list_events()[1:]]
    assert len(reopened.list_events()) == 2
    assert reopened.list_events()[0]["event_hash"] == first_event["event_hash"]


def test_sqlite_chain_detects_tampering(tmp_path):
    database = tmp_path / "audit.sqlite3"
    chain = AuditChain(database_path=database)
    append_event(chain, 1)

    with sqlite3.connect(database) as connection:
        row = connection.execute(
            "SELECT event_json FROM hc_audit_events WHERE sequence = 1"
        ).fetchone()
        event = json.loads(row[0])
        event["decision"] = "deny"
        connection.execute(
            "UPDATE hc_audit_events SET event_json = ? WHERE sequence = 1",
            (json.dumps(event),),
        )

    assert not AuditChain(database_path=database).verify()


def test_sqlite_concurrent_writers_keep_contiguous_chain(tmp_path):
    database = tmp_path / "audit.sqlite3"
    chains = [AuditChain(database_path=database) for _ in range(4)]
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [
            pool.submit(append_event, chains[index % len(chains)], index)
            for index in range(40)
        ]
        for future in futures:
            future.result()

    reopened = AuditChain(database_path=database)
    events = reopened.list_events()
    assert len(events) == 40
    assert [event["sequence"] for event in events] == list(range(1, 41))
    assert reopened.verify()
