from hidden_core.policy import Policy, PolicyEngine


def test_explicit_policy_allows_matching_subject_and_scope():
    engine = PolicyEngine([Policy("p1", "agent:a", "document.read", "document:", "allow")])
    assert engine.evaluate("agent:a", "document.read", "document:1", {})[0] == "allow"


def test_unmatched_request_is_denied():
    assert PolicyEngine([]).evaluate("agent:a", "document.read", "document:1", {})[0] == "deny"


def test_subject_mismatch_is_denied():
    engine = PolicyEngine([Policy("p1", "agent:a", "document.read", "document:", "allow")])
    assert engine.evaluate("agent:b", "document.read", "document:1", {})[0] == "deny"


def test_resource_scope_is_enforced():
    engine = PolicyEngine([Policy("p1", "agent:a", "document.read", "document:", "allow")])
    assert engine.evaluate("agent:a", "document.read", "secret:1", {})[0] == "deny"


def test_explicit_deny_is_enforced():
    engine = PolicyEngine([Policy("p1", "*", "document.delete", "document:", "deny")])
    assert engine.evaluate("agent:a", "document.delete", "document:1", {})[0] == "deny"
