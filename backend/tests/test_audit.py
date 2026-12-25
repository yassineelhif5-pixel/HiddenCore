from hidden_core.audit import AuditChain


def test_empty_chain_is_valid():
    assert AuditChain().verify()


def test_appended_events_verify():
    chain = AuditChain()
    chain.append(
        subject="agent:a",
        action="document.read",
        resource="document:1",
        decision="allow",
    )
    chain.append(
        subject="agent:b",
        action="document.delete",
        resource="document:2",
        decision="deny",
    )
    assert chain.verify()


def test_tampering_is_detected():
    chain = AuditChain()
    chain.append(
        subject="agent:a",
        action="document.read",
        resource="document:1",
        decision="allow",
    )
    chain._events[0]["decision"] = "deny"
    assert not chain.verify()
