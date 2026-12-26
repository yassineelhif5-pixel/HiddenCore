import base64
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hidden_core.replay_store import MemoryReplayStore, ReplayStoreUnavailable
from hidden_core.triad import (
    ApprovalProof,
    HCTriadVerifier,
    PDPDecisionProof,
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


def _proofs(pdp_decision="allow", approval_waived=False):
    workload_private, workload_public = _key_pair()
    approval_private, approval_public = _key_pair()
    pdp_private, pdp_public = _key_pair()
    verifier_private, verifier_public = _key_pair()
    workload = WorkloadProof(
        request_id="request-123",
        workload_id="agent:finance",
        key_id="workload-2026-01",
        action="document.export",
        resource="document:invoice-123",
        request_digest="a" * 64,
        policy_version="policy-v7",
        issued_at=9_995,
        expires_at=10_020,
        nonce="nonce-workload-triad-0001",
        previous_chain_hash="b" * 64,
        signature="",
    )
    workload = replace(workload, signature=sign_workload_proof(workload, workload_private))
    approval = ApprovalProof(
        approver_id="operator:finance",
        key_id="operator-2026-01",
        request_id=workload.request_id,
        request_digest=workload.request_digest,
        action=workload.action,
        resource=workload.resource,
        decision="approve",
        issued_at=9_997,
        expires_at=10_020,
        nonce="nonce-approval-triad-0001",
        signature="",
    )
    approval = replace(approval, signature=sign_approval_proof(approval, approval_private))
    pdp_proof = PDPDecisionProof(
        decision_id="decision-123",
        subject=workload.workload_id,
        action=workload.action,
        resource=workload.resource,
        decision=pdp_decision,
        reason="policy evaluated",
        policy_id="policy-v7",
        issued_at=9_998,
        expires_at=10_020,
        signature_algorithm="ed25519",
        key_id="pdp-2026-01",
        request_id=workload.request_id,
        request_digest=workload.request_digest,
        policy_version=workload.policy_version,
        signature="",
        approval_waived=approval_waived,
    )
    pdp_proof = replace(
        pdp_proof, signature=sign_pdp_decision_proof(pdp_proof, pdp_private)
    )
    verifier = HCTriadVerifier(
        workload_public_keys={(workload.workload_id, workload.key_id): workload_public},
        approval_public_keys={(approval.approver_id, approval.key_id): approval_public},
        pdp_public_keys={pdp_proof.key_id: pdp_public},
        verifier_key_id="verifier-2026-01",
        verifier_private_seed=verifier_private,
        replay_store=MemoryReplayStore(clock=lambda: 10_000),
        clock=lambda: 10_000,
    )
    return workload, approval, pdp_proof, verifier, verifier_public


def test_triad_valid_a_b_and_signed_pdp_proofs_produce_c_attestation():
    workload, approval, pdp_proof, verifier, verifier_public = _proofs()
    attestation = verifier.verify_and_attest(
        workload,
        pdp_proof=pdp_proof,
        expected_policy_version="policy-v7",
        approval_required=True,
        approval_proof=approval,
        expected_previous_chain_hash="b" * 64,
    )
    assert attestation.decision == "allow"
    assert attestation.approver_id == "operator:finance"
    assert attestation.pdp_decision_id == pdp_proof.decision_id
    assert verify_attestation(
        attestation,
        verifier_public_key=verifier_public,
        expected_request_digest=workload.request_digest,
        expected_action=workload.action,
        expected_resource=workload.resource,
        expected_policy_version="policy-v7",
        expected_request_id=workload.request_id,
        expected_workload_id=workload.workload_id,
        expected_pdp_decision_id=pdp_proof.decision_id,
        clock=lambda: 10_001,
    )


def test_triad_requires_approval_when_policy_demands_it():
    workload, _, pdp_proof, verifier, _ = _proofs()
    with pytest.raises(TriadVerificationError, match="approval_required"):
        verifier.verify_and_attest(
            workload,
            pdp_proof=pdp_proof,
            expected_policy_version="policy-v7",
            approval_required=True,
        )


def test_triad_approval_must_be_bound_to_exact_request_digest():
    workload, approval, pdp_proof, verifier, _ = _proofs()
    altered = replace(approval, request_digest="c" * 64)
    with pytest.raises(TriadVerificationError, match="approval_scope_or_decision_mismatch"):
        verifier.verify_and_attest(
            workload,
            pdp_proof=pdp_proof,
            expected_policy_version="policy-v7",
            approval_required=True,
            approval_proof=altered,
        )


def test_triad_rejects_workload_signature_tampering():
    workload, approval, pdp_proof, verifier, _ = _proofs()
    altered = replace(workload, resource="document:other")
    with pytest.raises(TriadVerificationError, match="signature_invalid"):
        verifier.verify_and_attest(
            altered,
            pdp_proof=pdp_proof,
            expected_policy_version="policy-v7",
            approval_required=True,
            approval_proof=approval,
        )


def test_triad_rejects_policy_version_and_chain_discontinuity():
    workload, approval, pdp_proof, verifier, _ = _proofs()
    with pytest.raises(TriadVerificationError, match="policy_version_mismatch"):
        verifier.verify_and_attest(
            workload,
            pdp_proof=pdp_proof,
            expected_policy_version="policy-v8",
            approval_required=True,
            approval_proof=approval,
        )
    with pytest.raises(TriadVerificationError, match="chain_continuity_mismatch"):
        verifier.verify_and_attest(
            workload,
            pdp_proof=pdp_proof,
            expected_policy_version="policy-v7",
            approval_required=True,
            approval_proof=approval,
            expected_previous_chain_hash="d" * 64,
        )


def test_triad_attestation_is_deny_when_signed_pdp_decision_denies():
    workload, approval, pdp_proof, verifier, verifier_public = _proofs("deny")
    attestation = verifier.verify_and_attest(
        workload,
        pdp_proof=pdp_proof,
        expected_policy_version="policy-v7",
        approval_required=True,
        approval_proof=approval,
    )
    assert attestation.decision == "deny"
    assert not verify_attestation(
        attestation,
        verifier_public_key=verifier_public,
        expected_request_digest=workload.request_digest,
        expected_action=workload.action,
        expected_resource=workload.resource,
        expected_policy_version="policy-v7",
        clock=lambda: 10_001,
    )


def test_triad_rejects_tampered_pdp_decision():
    workload, approval, pdp_proof, verifier, _ = _proofs()
    altered = replace(pdp_proof, reason="forged allow reason")
    with pytest.raises(TriadVerificationError, match="signature_invalid"):
        verifier.verify_and_attest(
            workload,
            pdp_proof=altered,
            expected_policy_version="policy-v7",
            approval_required=True,
            approval_proof=approval,
        )


def test_triad_replay_is_rejected():
    workload, approval, pdp_proof, verifier, _ = _proofs()
    args = {
        "pdp_proof": pdp_proof,
        "expected_policy_version": "policy-v7",
        "approval_required": True,
        "approval_proof": approval,
    }
    verifier.verify_and_attest(workload, **args)
    with pytest.raises(TriadVerificationError, match="workload_proof_replayed"):
        verifier.verify_and_attest(workload, **args)


def test_triad_fails_closed_when_replay_store_is_unavailable():
    workload, approval, pdp_proof, verifier, _ = _proofs()

    class BrokenStore:
        def consume_once(self, key, ttl_seconds):
            raise ReplayStoreUnavailable("redis down")

    verifier.replay_store = BrokenStore()
    with pytest.raises(TriadVerificationError, match="replay_store_unavailable"):
        verifier.verify_and_attest(
            workload,
            pdp_proof=pdp_proof,
            expected_policy_version="policy-v7",
            approval_required=True,
            approval_proof=approval,
        )


def test_triad_attestation_rejects_expired_or_wrong_scope():
    workload, approval, pdp_proof, verifier, verifier_public = _proofs()
    attestation = verifier.verify_and_attest(
        workload,
        pdp_proof=pdp_proof,
        expected_policy_version="policy-v7",
        approval_required=True,
        approval_proof=approval,
    )
    args = {
        "verifier_public_key": verifier_public,
        "expected_request_digest": workload.request_digest,
        "expected_action": workload.action,
        "expected_resource": workload.resource,
        "expected_policy_version": "policy-v7",
    }
    assert not verify_attestation(attestation, **args, clock=lambda: 10_011)
    assert not verify_attestation(
        attestation,
        **{**args, "expected_resource": "document:other"},
        clock=lambda: 10_001,
    )


def test_triad_policy_can_explicitly_waive_identity_b_approval():
    workload, _, pdp_proof, verifier, _ = _proofs(approval_waived=True)
    attestation = verifier.verify_and_attest(
        workload,
        pdp_proof=pdp_proof,
        expected_policy_version="policy-v7",
        approval_required=True,
    )
    assert attestation.decision == "allow"
    assert attestation.approver_id is None
