import base64
import json
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hidden_core.pep import PermitVerifier, SignedDecision
from hidden_core.replay_store import MemoryReplayStore
from hidden_core.triad import (
    ApprovalProof,
    HCTriadVerifier,
    PDPDecisionProof,
    TriadKeyRegistry,
    TriadVerificationError,
    WorkloadProof,
    sign_approval_proof,
    sign_pdp_decision_proof,
    sign_workload_proof,
    verify_attestation,
)


def _key_pair():
    private = Ed25519PrivateKey.generate()
    private_raw = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_raw = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    def encode(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).decode().rstrip("=")

    return encode(private_raw), encode(public_raw)


def _registry_json(public_key, *, not_before=None, not_after=None, revoked_at=None):
    return json.dumps({
        "version": 1,
        "keys": {
            "workload": {
                "agent:finance": {
                    "workload-01": {
                        "public_key": public_key,
                        "not_before": not_before,
                        "not_after": not_after,
                        "revoked_at": revoked_at,
                    }
                }
            }
        },
    })


def test_registry_resolves_active_key_and_rejects_not_yet_valid_key():
    _, public_key = _key_pair()
    registry = TriadKeyRegistry.from_json(
        _registry_json(public_key, not_before=100, not_after=200)
    )
    assert registry.resolve(
        "workload", "agent:finance", "workload-01", now=150
    ) == public_key
    with pytest.raises(TriadVerificationError, match="identity_key_inactive"):
        registry.resolve("workload", "agent:finance", "workload-01", now=99)


def test_registry_rejects_expired_and_revoked_keys():
    _, public_key = _key_pair()
    expired = TriadKeyRegistry.from_json(
        _registry_json(public_key, not_after=200)
    )
    revoked = TriadKeyRegistry.from_json(
        _registry_json(public_key, revoked_at=150)
    )
    with pytest.raises(TriadVerificationError, match="identity_key_inactive"):
        expired.resolve("workload", "agent:finance", "workload-01", now=200)
    with pytest.raises(TriadVerificationError, match="identity_key_inactive"):
        revoked.resolve("workload", "agent:finance", "workload-01", now=150)


def test_registry_supports_overlapping_key_rotation_and_unknown_key_denial():
    _, old_public = _key_pair()
    _, new_public = _key_pair()
    registry = TriadKeyRegistry.from_json(json.dumps({
        "version": 1,
        "keys": {
            "workload": {
                "agent:finance": {
                    "old-2026": {"public_key": old_public, "not_after": 300},
                    "new-2026": {"public_key": new_public, "not_before": 200},
                }
            }
        },
    }))
    assert registry.resolve("workload", "agent:finance", "old-2026", now=250) == old_public
    assert registry.resolve("workload", "agent:finance", "new-2026", now=250) == new_public
    with pytest.raises(TriadVerificationError, match="identity_key_not_trusted"):
        registry.resolve("workload", "agent:finance", "removed-key", now=250)


def test_registry_rejects_invalid_schema_and_short_public_key():
    with pytest.raises(ValueError, match="schema version"):
        TriadKeyRegistry.from_json('{"version":2,"keys":{}}')
    with pytest.raises(ValueError, match="schema version"):
        TriadKeyRegistry.from_json('{"version":true,"keys":{}}')
    with pytest.raises(TriadVerificationError, match="invalid_key_length"):
        TriadKeyRegistry.from_json(_registry_json("c2hvcnQ"))


def test_triad_verifier_and_pep_can_resolve_all_keys_from_registry():
    workload_private, workload_public = _key_pair()
    approval_private, approval_public = _key_pair()
    pdp_private, pdp_public = _key_pair()
    verifier_private, verifier_public = _key_pair()
    workload = WorkloadProof(
        request_id="request-registry-001",
        workload_id="agent:finance",
        key_id="workload-01",
        action="document.read",
        resource="document:invoice-123",
        request_digest="a" * 64,
        policy_version="policy-v10",
        issued_at=9_995,
        expires_at=10_020,
        nonce="nonce-registry-workload-001",
        previous_chain_hash="b" * 64,
        signature="",
    )
    workload = replace(
        workload, signature=sign_workload_proof(workload, workload_private)
    )
    approval = ApprovalProof(
        approver_id="operator:finance",
        key_id="approval-01",
        request_id=workload.request_id,
        request_digest=workload.request_digest,
        action=workload.action,
        resource=workload.resource,
        decision="approve",
        issued_at=9_997,
        expires_at=10_020,
        nonce="nonce-registry-approval-001",
        signature="",
    )
    approval = replace(
        approval, signature=sign_approval_proof(approval, approval_private)
    )
    pdp = PDPDecisionProof(
        decision_id="decision-registry-001",
        subject=workload.workload_id,
        action=workload.action,
        resource=workload.resource,
        decision="allow",
        reason="policy matched",
        policy_id="policy-v10",
        issued_at=9_998,
        expires_at=10_020,
        signature_algorithm="ed25519",
        key_id="pdp-01",
        request_id=workload.request_id,
        request_digest=workload.request_digest,
        policy_version=workload.policy_version,
        signature="",
        approval_required=True,
    )
    pdp = replace(pdp, signature=sign_pdp_decision_proof(pdp, pdp_private))
    registry = TriadKeyRegistry.from_json(json.dumps({
        "version": 1,
        "keys": {
            "workload": {"agent:finance": {"workload-01": {"public_key": workload_public}}},
            "approval": {"operator:finance": {"approval-01": {"public_key": approval_public}}},
            "pdp": {"pdp": {"pdp-01": {"public_key": pdp_public}}},
            "verifier": {
                "hc-triad-verifier": {
                    "verifier-01": {"public_key": verifier_public}
                }
            },
        },
    }))
    verifier = HCTriadVerifier(
        trust_registry=registry,
        verifier_key_id="verifier-01",
        verifier_private_seed=verifier_private,
        replay_store=MemoryReplayStore(clock=lambda: 10_000),
        clock=lambda: 10_000,
    )
    attestation = verifier.verify_and_attest(
        workload,
        pdp_proof=pdp,
        expected_policy_version="policy-v10",
        approval_proof=approval,
        expected_previous_chain_hash="b" * 64,
    )
    assert verify_attestation(
        attestation,
        trust_registry=registry,
        expected_request_digest=workload.request_digest,
        expected_action=workload.action,
        expected_resource=workload.resource,
        expected_policy_version="policy-v10",
        expected_request_id=workload.request_id,
        expected_workload_id=workload.workload_id,
        expected_pdp_decision_id=pdp.decision_id,
        clock=lambda: 10_001,
    )
    pep = PermitVerifier(
        clock=lambda: 10_000,
        replay_store=MemoryReplayStore(clock=lambda: 10_000),
    )
    result = pep.execute(
        SignedDecision(**pdp.__dict__),
        secret=None,
        subject=workload.workload_id,
        action=workload.action,
        resource=workload.resource,
        operation=lambda: "protected-effect",
        triad_attestation=attestation,
        triad_trust_registry=registry,
        require_triad_attestation=True,
    )
    assert result.executed
    assert result.output == "protected-effect"


def test_registry_can_be_loaded_from_environment(monkeypatch):
    _, public_key = _key_pair()
    monkeypatch.setenv(
        "HC_TRIAD_TRUST_REGISTRY",
        _registry_json(public_key, not_before=100, not_after=200),
    )
    registry = TriadKeyRegistry.from_env()
    assert registry.resolve(
        "workload", "agent:finance", "workload-01", now=150
    ) == public_key


def test_verifier_private_key_must_match_registered_public_key():
    _, registered_public = _key_pair()
    wrong_private, _ = _key_pair()
    registry = TriadKeyRegistry.from_json(json.dumps({
        "version": 1,
        "keys": {
            "verifier": {
                "hc-triad-verifier": {
                    "verifier-01": {"public_key": registered_public}
                }
            }
        },
    }))
    with pytest.raises(ValueError, match="does not match"):
        HCTriadVerifier(
            trust_registry=registry,
            verifier_key_id="verifier-01",
            verifier_private_seed=wrong_private,
        )
