import base64
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hidden_core.replay_store import MemoryReplayStore, ReplayStoreUnavailable
from hidden_core.transaction_identity import (
    ServiceAccountIdentity,
    TransactionVerificationError,
    account_fingerprint,
    sign_transaction,
    verify_transaction,
)


def _identity():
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
    def encode(value):
        return base64.urlsafe_b64encode(value).decode().rstrip("=")
    identity = ServiceAccountIdentity(
        tenant_id="tenant:acme",
        service_account_id="svc:billing",
        workload_id="workload:billing-api",
        environment="production",
        issuer="hc-identity-authority",
        key_id="billing-key-2026-01",
        public_key=encode(public_raw),
    )
    return identity, encode(private_raw)


def _signed(identity=None, private_seed=None, **kwargs):
    if identity is None or private_seed is None:
        identity, private_seed = _identity()
    payload = kwargs.pop("payload", {"invoice_id": "inv-123", "operation": "export"})
    envelope = sign_transaction(
        identity,
        private_seed,
        audience="hidden-core:production",
        action="invoice.export",
        resource="vault:finance",
        payload=payload,
        issued_at=10_000,
        nonce="nonce-HCP-TX-000000000001",
        request_id="1234567890abcdef",
        **kwargs,
    )
    return identity, private_seed, payload, envelope


def test_transaction_is_bound_to_account_and_executes_verification_once():
    identity, _, payload, envelope = _signed()
    store = MemoryReplayStore(clock=lambda: 10_000)
    verify_transaction(
        envelope,
        identity,
        payload,
        expected_audience="hidden-core:production",
        expected_action="invoice.export",
        expected_resource="vault:finance",
        replay_store=store,
        clock=lambda: 10_000,
    )
    with pytest.raises(TransactionVerificationError, match="transaction_replay_detected"):
        verify_transaction(
            envelope,
            identity,
            payload,
            expected_audience="hidden-core:production",
            replay_store=store,
            clock=lambda: 10_000,
        )


def test_account_fingerprint_is_stable_across_key_rotation():
    identity, _ = _identity()
    rotated, _ = _identity()
    rotated = replace(
        rotated,
        tenant_id=identity.tenant_id,
        service_account_id=identity.service_account_id,
        workload_id=identity.workload_id,
        environment=identity.environment,
        issuer=identity.issuer,
    )
    assert account_fingerprint(identity) == account_fingerprint(rotated)
    assert identity.public_key != rotated.public_key


def test_transaction_rejects_another_service_account():
    identity, _, payload, envelope = _signed()
    other, _ = _identity()
    other = replace(other, service_account_id="svc:other")
    with pytest.raises(TransactionVerificationError, match="service_account_identity_mismatch"):
        verify_transaction(
            envelope, other, payload,
            expected_audience="hidden-core:production",
            replay_store=MemoryReplayStore(), clock=lambda: 10_000,
        )


def test_transaction_rejects_payload_tampering():
    identity, _, payload, envelope = _signed()
    with pytest.raises(TransactionVerificationError, match="transaction_payload_digest_mismatch"):
        verify_transaction(
            envelope, identity, {**payload, "invoice_id": "inv-other"},
            expected_audience="hidden-core:production",
            replay_store=MemoryReplayStore(), clock=lambda: 10_000,
        )


def test_transaction_rejects_wrong_audience_and_environment_binding():
    identity, _, payload, envelope = _signed()
    with pytest.raises(TransactionVerificationError, match="transaction_audience_mismatch"):
        verify_transaction(
            envelope, identity, payload,
            expected_audience="hidden-core:development",
            replay_store=MemoryReplayStore(), clock=lambda: 10_000,
        )
    wrong_environment = replace(identity, environment="development")
    with pytest.raises(TransactionVerificationError, match="service_account_identity_mismatch"):
        verify_transaction(
            envelope, wrong_environment, payload,
            expected_audience="hidden-core:production",
            replay_store=MemoryReplayStore(), clock=lambda: 10_000,
        )


def test_transaction_rejects_expired_and_modified_signatures():
    identity, _, payload, envelope = _signed()
    with pytest.raises(TransactionVerificationError, match="transaction_expired_or_not_yet_valid"):
        verify_transaction(
            envelope, identity, payload,
            expected_audience="hidden-core:production",
            replay_store=MemoryReplayStore(), clock=lambda: 10_100,
        )
    modified = replace(envelope, resource="vault:other")
    with pytest.raises(TransactionVerificationError, match="transaction_signature_invalid"):
        verify_transaction(
            modified, identity, payload,
            expected_audience="hidden-core:production",
            replay_store=MemoryReplayStore(), clock=lambda: 10_000,
        )


def test_transaction_fails_closed_when_replay_store_is_unavailable():
    identity, _, payload, envelope = _signed()

    class UnavailableStore:
        def consume_once(self, key, ttl_seconds):
            raise ReplayStoreUnavailable("redis unavailable")

    with pytest.raises(TransactionVerificationError, match="replay_store_unavailable"):
        verify_transaction(
            envelope, identity, payload,
            expected_audience="hidden-core:production",
            replay_store=UnavailableStore(), clock=lambda: 10_000,
        )


def test_signing_rejects_a_private_key_that_does_not_match_account_identity():
    identity, _ = _identity()
    _, wrong_private = _identity()
    with pytest.raises(TransactionVerificationError, match="workload_private_key_identity_mismatch"):
        sign_transaction(
            identity,
            wrong_private,
            audience="hidden-core:production",
            action="invoice.export",
            resource="vault:finance",
            payload={"invoice_id": "inv-123"},
            issued_at=10_000,
            nonce="nonce-HCP-TX-000000000001",
            request_id="1234567890abcdef",
        )


def test_transaction_rejects_noncanonical_json_values():
    identity, private = _identity()
    with pytest.raises(TransactionVerificationError, match="payload_not_canonicalizable"):
        sign_transaction(
            identity, private,
            audience="hidden-core:production",
            action="invoice.export",
            resource="vault:finance",
            payload={"not_finite": float("nan")},
            issued_at=10_000,
            nonce="nonce-HCP-TX-000000000001",
            request_id="1234567890abcdef",
        )


def test_transaction_rejects_non_object_payload():
    identity, private = _identity()
    with pytest.raises(TransactionVerificationError, match="payload_not_canonicalizable"):
        sign_transaction(
            identity, private,
            audience="hidden-core:production",
            action="invoice.export",
            resource="vault:finance",
            payload=["not", "an", "object"],
            issued_at=10_000,
            nonce="nonce-HCP-TX-000000000001",
            request_id="1234567890abcdef",
        )
