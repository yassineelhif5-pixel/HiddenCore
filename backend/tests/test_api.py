from fastapi.testclient import TestClient

from hidden_core.main import app

client = TestClient(app, headers={"Authorization": "Bearer test-api-token"})


def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_policy_endpoint_denies_unmatched_request():
    response = client.post(
        "/v1/policies/evaluate",
        json={
            "subject": "agent:unknown",
            "action": "document.read",
            "resource": "document:invoice-123",
            "context": {},
        },
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "deny"


def test_audit_verification_endpoint():
    response = client.get("/v1/audit/verify")
    assert response.status_code == 200
    assert response.json()["valid"] is True


def test_audit_chain_is_thread_safe_under_concurrent_appends():
    from concurrent.futures import ThreadPoolExecutor
    from hidden_core.audit import AuditChain

    chain = AuditChain()
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(
            lambda index: chain.append(
                subject=f"agent-{index}", action="observe",
                resource="runtime", decision="allow"
            ),
            range(200),
        ))
    events = chain.list_events()
    assert len(events) == 200
    assert [event["sequence"] for event in events] == list(range(1, 201))
    assert chain.verify()


def test_audit_chain_bounds_retention_and_verifies_anchor():
    from hidden_core.audit import AuditChain

    chain = AuditChain(max_events=100)
    for index in range(150):
        chain.append(
            subject=f"agent-{index}",
            action="observe",
            resource="runtime",
            decision="allow",
        )
    events = chain.list_events()
    assert len(events) == 100
    assert events[0]["sequence"] == 51
    assert events[-1]["sequence"] == 150
    assert chain.verify()


def test_policy_api_rejects_non_technical_context_fields():
    response = client.post(
        "/v1/policies/evaluate",
        json={
            "subject": "agent:finance",
            "action": "document.read",
            "resource": "document:invoice-123",
            "context": {"prompt": "must not be ingested"},
        },
    )
    assert response.status_code == 422
