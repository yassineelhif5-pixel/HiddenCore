"""Independent HC-TRIAD verifier primitives for workload, approval and verifier identities.

This module is a cryptographic library boundary, not a network service or mTLS
implementation. Trust maps and verifier private keys must be provisioned by the
deployment through a trusted secret/key-management channel.
"""
from __future__ import annotations

import base64
import json
import re
import time
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from typing import Any
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from hidden_core.replay_store import ReplayStore, ReplayStoreUnavailable, build_replay_store

_HEX_256 = re.compile(r"^[a-f0-9]{64}$")
_ID = re.compile(r"^[A-Za-z0-9._:@/-]{1,128}$")
_KEY_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SIGNATURE = re.compile(r"^[A-Za-z0-9_-]{86}$")


class TriadVerificationError(ValueError):
    """A proof failed HC-TRIAD validation; callers must fail closed."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class WorkloadProof:
    request_id: str
    workload_id: str
    key_id: str
    action: str
    resource: str
    request_digest: str
    policy_version: str
    issued_at: int
    expires_at: int
    nonce: str
    previous_chain_hash: str | None
    signature: str


@dataclass(frozen=True)
class ApprovalProof:
    approver_id: str
    key_id: str
    request_id: str
    request_digest: str
    action: str
    resource: str
    decision: str
    issued_at: int
    expires_at: int
    nonce: str
    signature: str


@dataclass(frozen=True)
class PDPDecisionProof:
    decision_id: str
    subject: str
    action: str
    resource: str
    decision: str
    reason: str
    policy_id: str | None
    issued_at: int
    expires_at: int
    signature_algorithm: str
    key_id: str | None
    request_id: str
    request_digest: str
    policy_version: str
    signature: str
    approval_waived: bool = False
    approval_required: bool = False


@dataclass(frozen=True)
class VerifierAttestation:
    attestation_id: str
    request_id: str
    request_digest: str
    pdp_decision_id: str
    workload_id: str
    approver_id: str | None
    action: str
    resource: str
    decision: str
    policy_version: str
    issued_at: int
    expires_at: int
    verifier_key_id: str
    signature: str


def _decode_key(encoded: str, expected_length: int) -> bytes:
    try:
        padded = encoded + "=" * (-len(encoded) % 4)
        raw = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise TriadVerificationError("invalid_key_encoding") from exc
    if len(raw) != expected_length:
        raise TriadVerificationError("invalid_key_length")
    return raw


def _canonical(value: Mapping[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def workload_proof_payload(proof: WorkloadProof) -> dict[str, Any]:
    return {
        "protocol": "HC-TRIAD-A-V1",
        "request_id": proof.request_id,
        "workload_id": proof.workload_id,
        "key_id": proof.key_id,
        "action": proof.action,
        "resource": proof.resource,
        "request_digest": proof.request_digest,
        "policy_version": proof.policy_version,
        "issued_at": proof.issued_at,
        "expires_at": proof.expires_at,
        "nonce": proof.nonce,
        "previous_chain_hash": proof.previous_chain_hash,
    }


def approval_proof_payload(proof: ApprovalProof) -> dict[str, Any]:
    return {
        "protocol": "HC-TRIAD-B-V1",
        "approver_id": proof.approver_id,
        "key_id": proof.key_id,
        "request_id": proof.request_id,
        "request_digest": proof.request_digest,
        "action": proof.action,
        "resource": proof.resource,
        "decision": proof.decision,
        "issued_at": proof.issued_at,
        "expires_at": proof.expires_at,
        "nonce": proof.nonce,
    }


def pdp_decision_payload(proof: PDPDecisionProof) -> dict[str, Any]:
    """Canonical payload shared with the Ed25519 SignedDecision format."""
    return {
        "decision_id": proof.decision_id,
        "subject": proof.subject,
        "action": proof.action,
        "resource": proof.resource,
        "decision": proof.decision,
        "reason": proof.reason,
        "policy_id": proof.policy_id,
        "issued_at": proof.issued_at,
        "expires_at": proof.expires_at,
        "signature_algorithm": proof.signature_algorithm,
        "key_id": proof.key_id,
        "request_id": proof.request_id,
        "request_digest": proof.request_digest,
        "policy_version": proof.policy_version,
        "approval_waived": proof.approval_waived,
        "approval_required": proof.approval_required,
    }


def attestation_payload(attestation: VerifierAttestation) -> dict[str, Any]:
    return {
        "protocol": "HC-TRIAD-C-V1",
        "attestation_id": attestation.attestation_id,
        "request_id": attestation.request_id,
        "request_digest": attestation.request_digest,
        "pdp_decision_id": attestation.pdp_decision_id,
        "workload_id": attestation.workload_id,
        "approver_id": attestation.approver_id,
        "action": attestation.action,
        "resource": attestation.resource,
        "decision": attestation.decision,
        "policy_version": attestation.policy_version,
        "issued_at": attestation.issued_at,
        "expires_at": attestation.expires_at,
        "verifier_key_id": attestation.verifier_key_id,
    }


def sign_workload_proof(proof: WorkloadProof, private_seed: str) -> str:
    """Signing helper for workload-side test/tooling; private key stays with A."""
    key = Ed25519PrivateKey.from_private_bytes(_decode_key(private_seed, 32))
    return base64.urlsafe_b64encode(key.sign(_canonical(workload_proof_payload(proof)))).decode().rstrip("=")


def sign_approval_proof(proof: ApprovalProof, private_seed: str) -> str:
    """Signing helper for approval-side test/tooling; private key stays with B."""
    key = Ed25519PrivateKey.from_private_bytes(_decode_key(private_seed, 32))
    return base64.urlsafe_b64encode(key.sign(_canonical(approval_proof_payload(proof)))).decode().rstrip("=")


def sign_pdp_decision_proof(proof: PDPDecisionProof, private_seed: str) -> str:
    """Signing helper for the policy decision issuer; private key stays with the PDP."""
    key = Ed25519PrivateKey.from_private_bytes(_decode_key(private_seed, 32))
    signature = base64.urlsafe_b64encode(
        key.sign(_canonical(pdp_decision_payload(proof)))
    ).decode().rstrip("=")
    return "ed25519=" + signature


class HCTriadVerifier:
    """Verify A and optional B proofs, then sign an independently verifiable C attestation."""

    def __init__(
        self,
        *,
        workload_public_keys: Mapping[tuple[str, str], str],
        approval_public_keys: Mapping[tuple[str, str], str],
        pdp_public_keys: Mapping[str, str],
        verifier_key_id: str,
        verifier_private_seed: str,
        replay_store: ReplayStore | None = None,
        clock=None,
        max_proof_ttl_seconds: int = 30,
        attestation_ttl_seconds: int = 10,
    ) -> None:
        if not _KEY_ID.fullmatch(verifier_key_id):
            raise ValueError("Invalid verifier key ID")
        self.workload_public_keys = dict(workload_public_keys)
        self.approval_public_keys = dict(approval_public_keys)
        self.pdp_public_keys = dict(pdp_public_keys)
        self.verifier_key_id = verifier_key_id
        self.verifier_private_key = Ed25519PrivateKey.from_private_bytes(
            _decode_key(verifier_private_seed, 32)
        )
        self.replay_store = replay_store or build_replay_store()
        self.clock = clock or time.time
        self.max_proof_ttl_seconds = max(1, min(60, max_proof_ttl_seconds))
        self.attestation_ttl_seconds = max(1, min(15, attestation_ttl_seconds))

    def _verify_signature(
        self, encoded_public_key: str | None, signature: str, message: bytes
    ) -> None:
        if not encoded_public_key:
            raise TriadVerificationError("identity_key_not_trusted")
        if not _SIGNATURE.fullmatch(signature):
            raise TriadVerificationError("invalid_signature_encoding")
        public_key = Ed25519PublicKey.from_public_bytes(_decode_key(encoded_public_key, 32))
        signature_bytes = _decode_key(signature, 64)
        try:
            public_key.verify(signature_bytes, message)
        except InvalidSignature as exc:
            raise TriadVerificationError("signature_invalid") from exc

    def _validate_time(self, issued_at: int, expires_at: int, code: str) -> None:
        now = int(self.clock())
        if (
            issued_at > now
            or expires_at <= now
            or expires_at <= issued_at
            or expires_at - issued_at > self.max_proof_ttl_seconds
        ):
            raise TriadVerificationError(code)

    def verify_and_attest(
        self,
        workload_proof: WorkloadProof,
        *,
        pdp_proof: PDPDecisionProof,
        expected_policy_version: str,
        approval_proof: ApprovalProof | None = None,
        expected_previous_chain_hash: str | None = None,
    ) -> VerifierAttestation:
        """Return C's signed attestation only after all required proofs validate."""
        proof = workload_proof
        if (
            not _ID.fullmatch(proof.request_id)
            or not _ID.fullmatch(proof.workload_id)
            or not _KEY_ID.fullmatch(proof.key_id)
            or not proof.action
            or not proof.resource
            or not _HEX_256.fullmatch(proof.request_digest)
            or not _ID.fullmatch(proof.policy_version)
            or not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", proof.nonce)
            or (
                proof.previous_chain_hash is not None
                and not _HEX_256.fullmatch(proof.previous_chain_hash)
            )
        ):
            raise TriadVerificationError("workload_proof_malformed")
        if proof.policy_version != expected_policy_version:
            raise TriadVerificationError("policy_version_mismatch")
        self._validate_time(proof.issued_at, proof.expires_at, "workload_proof_expired")
        if (
            expected_previous_chain_hash is not None
            and proof.previous_chain_hash != expected_previous_chain_hash
        ):
            raise TriadVerificationError("chain_continuity_mismatch")
        workload_key = self.workload_public_keys.get((proof.workload_id, proof.key_id))
        self._verify_signature(
            workload_key, proof.signature, _canonical(workload_proof_payload(proof))
        )

        decision_proof = pdp_proof
        if (
            decision_proof.subject != proof.workload_id
            or decision_proof.action != proof.action
            or decision_proof.resource != proof.resource
            or decision_proof.request_id != proof.request_id
            or decision_proof.request_digest != proof.request_digest
            or decision_proof.policy_version != proof.policy_version
            or decision_proof.decision not in {"allow", "deny", "hold"}
            or decision_proof.signature_algorithm != "ed25519"
            or not decision_proof.key_id
            or not _KEY_ID.fullmatch(decision_proof.key_id)
        ):
            raise TriadVerificationError("pdp_decision_scope_or_algorithm_mismatch")
        self._validate_time(
            decision_proof.issued_at,
            decision_proof.expires_at,
            "pdp_decision_expired",
        )
        if not decision_proof.signature.startswith("ed25519="):
            raise TriadVerificationError("invalid_signature_encoding")
        self._verify_signature(
            self.pdp_public_keys.get(decision_proof.key_id),
            decision_proof.signature.removeprefix("ed25519="),
            _canonical(pdp_decision_payload(decision_proof)),
        )

        approver_id: str | None = None
        if (
            decision_proof.approval_required
            and not decision_proof.approval_waived
            and approval_proof is None
        ):
            raise TriadVerificationError("approval_required")
        if approval_proof is not None:
            approval = approval_proof
            if (
                not _ID.fullmatch(approval.approver_id)
                or not _KEY_ID.fullmatch(approval.key_id)
                or approval.decision != "approve"
                or approval.request_id != proof.request_id
                or approval.request_digest != proof.request_digest
                or approval.action != proof.action
                or approval.resource != proof.resource
                or not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", approval.nonce)
            ):
                raise TriadVerificationError("approval_scope_or_decision_mismatch")
            self._validate_time(
                approval.issued_at, approval.expires_at, "approval_proof_expired"
            )
            approval_key = self.approval_public_keys.get(
                (approval.approver_id, approval.key_id)
            )
            self._verify_signature(
                approval_key, approval.signature, _canonical(approval_proof_payload(approval))
            )
            approver_id = approval.approver_id

        try:
            accepted = self.replay_store.consume_once(
                f"triad:workload:{proof.workload_id}:{proof.nonce}",
                max(1, proof.expires_at - int(self.clock())),
            )
            if not accepted:
                raise TriadVerificationError("workload_proof_replayed")
            if approval_proof is not None:
                accepted = self.replay_store.consume_once(
                    f"triad:approval:{approval_proof.approver_id}:{approval_proof.nonce}",
                    max(1, approval_proof.expires_at - int(self.clock())),
                )
                if not accepted:
                    raise TriadVerificationError("approval_proof_replayed")
        except ReplayStoreUnavailable as exc:
            raise TriadVerificationError("replay_store_unavailable") from exc

        decision = "allow" if decision_proof.decision == "allow" else "deny"
        now = int(self.clock())
        unsigned = VerifierAttestation(
            attestation_id=str(uuid4()),
            request_id=proof.request_id,
            request_digest=proof.request_digest,
            pdp_decision_id=decision_proof.decision_id,
            workload_id=proof.workload_id,
            approver_id=approver_id,
            action=proof.action,
            resource=proof.resource,
            decision=decision,
            policy_version=proof.policy_version,
            issued_at=now,
            expires_at=now + self.attestation_ttl_seconds,
            verifier_key_id=self.verifier_key_id,
            signature="",
        )
        signature = base64.urlsafe_b64encode(
            self.verifier_private_key.sign(_canonical(attestation_payload(unsigned)))
        ).decode().rstrip("=")
        return VerifierAttestation(**{**asdict(unsigned), "signature": signature})


def verify_attestation(
    attestation: VerifierAttestation,
    *,
    verifier_public_key: str,
    expected_request_digest: str,
    expected_action: str,
    expected_resource: str,
    expected_policy_version: str,
    expected_request_id: str | None = None,
    expected_pdp_decision_id: str | None = None,
    expected_workload_id: str | None = None,
    clock=None,
) -> bool:
    """PEP-side C attestation verification; returns False for every invalid condition."""
    now = int((clock or time.time)())
    if (
        attestation.decision != "allow"
        or attestation.request_digest != expected_request_digest
        or attestation.action != expected_action
        or attestation.resource != expected_resource
        or attestation.policy_version != expected_policy_version
        or attestation.issued_at > now
        or attestation.expires_at <= now
        or attestation.expires_at - attestation.issued_at > 15
        or not _KEY_ID.fullmatch(attestation.verifier_key_id)
    ):
        return False
    try:
        public_key = Ed25519PublicKey.from_public_bytes(_decode_key(verifier_public_key, 32))
        signature = _decode_key(attestation.signature, 64)
        public_key.verify(signature, _canonical(attestation_payload(attestation)))
    except (TriadVerificationError, InvalidSignature):
        return False
    return True
