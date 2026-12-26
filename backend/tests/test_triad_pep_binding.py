import base64
import json
from dataclasses import replace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hidden_core.pep import PermitVerifier, sign_decision
from hidden_core.replay_store import MemoryReplayStore
from hidden_core.triad import (
    ApprovalProof,
    HCTriadVerifier,
    PDPDecisionProof,
    TriadKeyRegistry,
    WorkloadProof,
    sign_approval_proof,
    sign_workload_proof,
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


def _triad_permit_bundle(now=5_000):
    request_id = "nonce-workload-binding-0001"
    digest = "d" * 64
    workload_private, workload_public = _key_pair()
    approval_private, approval_public = _key_pair()
    pdp_private, pdp_public = _key_pair()
    verifier_private, verifier_public = _key_pair()
    workload = WorkloadProof(
        request_id=request_id,
        workload_id="agent:finance",
        key_id="workload-01",
        action="document.export",
        resource="document:invoice-123",
        request_digest=digest,
        policy_version="policy-v9",
        issued_at=now - 1,
        expires_at=now + 10,
        nonce="nonce-triad-workload-proof-01",
        previous_chain_hash="e" * 64,
        signature="",
    )
    workload = replace(workload, signature=sign_workload_proof(workload, workload_private))
    approval = ApprovalProof(
        approver_id="operator:finance",
        key_id="approval-01",
        request_id=request_id,
        request_digest=digest,
        action=workload.action,
        resource=workload.resource,
        decision="approve",
        issued_at=now - 1,
        expires_at=now + 10,
        nonce="nonce-triad-approval-proof-01",
        signature="",
    )
    approval = replace(approval, signature=sign_approval_proof(approval, approval_private))
    permit = sign_decision(
        secret=None,
        subject=workload.workload_id,
        action=workload.action,
        resource=workload.resource,
        decision="allow",
        reason="policy matched",
        policy_id="policy-v9",
        now=now,
        ttl_seconds=15,
        algorithm="ed25519",
        ed25519_private_key=pdp_private,
        key_id="pdp-issuer-01",
        request_id=request_id,
        request_digest=digest,
        policy_version="policy-v9",
        approval_required=True,
    )
    pdp_proof = PDPDecisionProof(**permit.__dict__)
    triad = HCTriadVerifier(
        workload_public_keys={("agent:finance", "workload-01"): workload_public},
        approval_public_keys={("operator:finance", "approval-01"): approval_public},
        pdp_public_keys={"pdp-issuer-01": pdp_public},
        verifier_key_id="verifier-01",
        verifier_private_seed=verifier_private,
        replay_store=MemoryReplayStore(clock=lambda: now),
        clock=lambda: now,
        attestation_ttl_seconds=8,
    )
    attestation = triad.verify_and_attest(
        workload,
        pdp_proof=pdp_proof,
        expected_policy_version="policy-v9",
        approval_proof=approval,
        expected_previous_chain_hash="e" * 64,
    )
    registry = TriadKeyRegistry.from_json(json.dumps({
        "version": 1,
        "keys": {
            "pdp": {"pdp": {"pdp-issuer-01": {"public_key": pdp_public}}},
            "verifier": {
                "hc-triad-verifier": {
                    "verifier-01": {"public_key": verifier_public}
                }
            },
        },
    }))
    return permit, attestation, registry, now


def test_pep_requires_and_validates_matching_triad_attestation():
    permit, attestation, registry, now = _triad_permit_bundle()
    verifier = PermitVerifier(
        clock=lambda: now,
        replay_store=MemoryReplayStore(clock=lambda: now),
    )
    called = []
    result = verifier.execute(
        permit,
        secret=None,
        subject="agent:finance",
        action="document.export",
        resource="document:invoice-123",
        operation=lambda: called.append("executed"),
        triad_attestation=attestation,
        triad_trust_registry=registry,
        require_triad_attestation=True,
    )
    assert result.executed
    assert called == ["executed"]


def test_pep_fails_closed_when_triad_attestation_is_missing():
    permit, _, registry, now = _triad_permit_bundle()
    verifier = PermitVerifier(
        clock=lambda: now,
        replay_store=MemoryReplayStore(clock=lambda: now),
    )
    called = []
    result = verifier.execute(
        permit,
        secret=None,
        subject="agent:finance",
        action="document.export",
        resource="document:invoice-123",
        operation=lambda: called.append("executed"),
        triad_trust_registry=registry,
        require_triad_attestation=True,
    )
    assert result.decision == "deny"
    assert result.reason == "triad_attestation_required"
    assert called == []


def test_pep_rejects_attestation_bound_to_another_request_digest():
    permit, attestation, registry, now = _triad_permit_bundle()
    altered = replace(attestation, request_digest="f" * 64)
    verifier = PermitVerifier(
        clock=lambda: now,
        replay_store=MemoryReplayStore(clock=lambda: now),
    )
    called = []
    result = verifier.execute(
        permit,
        secret=None,
        subject="agent:finance",
        action="document.export",
        resource="document:invoice-123",
        operation=lambda: called.append("executed"),
        triad_attestation=altered,
        triad_trust_registry=registry,
        require_triad_attestation=True,
    )
    assert result.decision == "deny"
    assert result.reason == "triad_attestation_invalid_or_mismatched"
    assert called == []


def test_pep_rejects_attestation_bound_to_another_pdp_decision():
    permit, attestation, registry, now = _triad_permit_bundle()
    altered = replace(attestation, pdp_decision_id="another-decision")
    verifier = PermitVerifier(
        clock=lambda: now,
        replay_store=MemoryReplayStore(clock=lambda: now),
    )
    called = []
    result = verifier.execute(
        permit,
        secret=None,
        subject="agent:finance",
        action="document.export",
        resource="document:invoice-123",
        operation=lambda: called.append("executed"),
        triad_attestation=altered,
        triad_trust_registry=registry,
        require_triad_attestation=True,
    )
    assert result.decision == "deny"
    assert result.reason == "triad_attestation_invalid_or_mismatched"
    assert called == []


def test_pep_rejects_attestation_for_wrong_workload_or_resource():
    permit, attestation, registry, now = _triad_permit_bundle()
    verifier = PermitVerifier(
        clock=lambda: now,
        replay_store=MemoryReplayStore(clock=lambda: now),
    )
    called = []
    result = verifier.execute(
        permit,
        secret=None,
        subject="agent:other",
        action="document.export",
        resource="document:invoice-123",
        operation=lambda: called.append("executed"),
        triad_attestation=attestation,
        triad_trust_registry=registry,
        require_triad_attestation=True,
    )
    assert result.decision == "deny"
    assert result.reason == "permit_scope_mismatch"
    assert called == []


def test_pep_rejects_hmac_permit_when_triad_is_mandatory():
    permit = sign_decision(
        secret="legacy-hmac-permit-secret",
        subject="agent:finance",
        action="document.read",
        resource="document:invoice-123",
        decision="allow",
        reason="policy matched",
        policy_id="policy-v1",
        now=6_000,
        request_id="nonce-hmac-permit-0001",
        request_digest="a" * 64,
        policy_version="policy-v1",
    )
    verifier = PermitVerifier(
        clock=lambda: 6_000,
        replay_store=MemoryReplayStore(clock=lambda: 6_000),
    )
    called = []
    result = verifier.execute(
        permit,
        secret="legacy-hmac-permit-secret",
        subject="agent:finance",
        action="document.read",
        resource="document:invoice-123",
        operation=lambda: called.append("executed"),
        require_triad_attestation=True,
    )
    assert result.decision == "deny"
    assert result.reason == "triad_requires_ed25519_permit"
    assert called == []
