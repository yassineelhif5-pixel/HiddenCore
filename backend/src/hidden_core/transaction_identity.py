"""Account-bound HCP transaction envelopes.

This module composes standard Ed25519/SHA-256 primitives; it is not a custom
cryptographic primitive. Private keys remain with workloads or their KMS/HSM.
The verifier receives a trusted service-account record from an independently
managed registry and fails closed when replay protection is unavailable.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from hidden_core.replay_store import (
    ReplayStore,
    ReplayStoreUnavailable,
    build_replay_store,
)

_PROTOCOL = "HCP-TX/1"
_DOMAIN_ACCOUNT = b"HCP-TX:ACCOUNT-FINGERPRINT:V1\x00"
_DOMAIN_TRANSACTION = b"HCP-TX:TRANSACTION-SIGNATURE:V1\x00"
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$")
_KEY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_NONCE = re.compile(r"^[A-Za-z0-9_-]{22,128}$")
_HEX_256 = re.compile(r"^[a-f0-9]{64}$")
_SIGNATURE = re.compile(r"^ed25519=[A-Za-z0-9_-]{86}$")


class TransactionVerificationError(ValueError):
    """A transaction failed HCP-TX verification; protected actions must not run."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _canonical(value: Mapping[str, Any]) -> bytes:
    if not isinstance(value, Mapping):
        raise TransactionVerificationError("payload_not_canonicalizable")
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise TransactionVerificationError("payload_not_canonicalizable") from exc


def _decode_b64url(value: str, expected_length: int, code: str) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise TransactionVerificationError(code)
    try:
        padded = value + "=" * (-len(value) % 4)
        raw = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise TransactionVerificationError(code) from exc
    if len(raw) != expected_length:
        raise TransactionVerificationError(code)
    return raw


def _encode_b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


@dataclass(frozen=True)
class ServiceAccountIdentity:
    """Trusted account record; public key only, never a private credential."""

    tenant_id: str
    service_account_id: str
    workload_id: str
    environment: str
    issuer: str
    key_id: str
    public_key: str


@dataclass(frozen=True)
class HCPTransactionEnvelope:
    protocol: str
    request_id: str
    tenant_id: str
    service_account_id: str
    workload_id: str
    environment: str
    issuer: str
    account_fingerprint: str
    key_id: str
    key_thumbprint: str
    audience: str
    action: str
    resource: str
    payload_sha256: str
    issued_at: int
    expires_at: int
    nonce: str
    signature: str


def _validate_identity(identity: ServiceAccountIdentity) -> bytes:
    for name in ("tenant_id", "service_account_id", "workload_id", "environment", "issuer"):
        value = getattr(identity, name)
        if not isinstance(value, str) or not _ID.fullmatch(value):
            raise TransactionVerificationError("service_account_identity_malformed")
    if not isinstance(identity.key_id, str) or not _KEY_ID.fullmatch(identity.key_id):
        raise TransactionVerificationError("service_account_key_id_malformed")
    return _decode_b64url(identity.public_key, 32, "service_account_public_key_invalid")


def account_fingerprint(identity: ServiceAccountIdentity) -> str:
    """Stable account identity fingerprint, intentionally independent of key rotation."""
    _validate_identity(identity)
    claims = {
        "tenant_id": identity.tenant_id,
        "service_account_id": identity.service_account_id,
        "workload_id": identity.workload_id,
        "environment": identity.environment,
        "issuer": identity.issuer,
    }
    return hashlib.sha256(_DOMAIN_ACCOUNT + _canonical(claims)).hexdigest()


def public_key_thumbprint(identity: ServiceAccountIdentity) -> str:
    public_raw = _validate_identity(identity)
    return hashlib.sha256(public_raw).hexdigest()


def transaction_digest(payload: Mapping[str, Any]) -> str:
    encoded = _canonical(payload)
    if len(encoded) > 65_536:
        raise TransactionVerificationError("transaction_payload_too_large")
    return hashlib.sha256(encoded).hexdigest()


def _unsigned_payload(envelope: HCPTransactionEnvelope) -> dict[str, Any]:
    return {
        "protocol": envelope.protocol,
        "request_id": envelope.request_id,
        "tenant_id": envelope.tenant_id,
        "service_account_id": envelope.service_account_id,
        "workload_id": envelope.workload_id,
        "environment": envelope.environment,
        "issuer": envelope.issuer,
        "account_fingerprint": envelope.account_fingerprint,
        "key_id": envelope.key_id,
        "key_thumbprint": envelope.key_thumbprint,
        "audience": envelope.audience,
        "action": envelope.action,
        "resource": envelope.resource,
        "payload_sha256": envelope.payload_sha256,
        "issued_at": envelope.issued_at,
        "expires_at": envelope.expires_at,
        "nonce": envelope.nonce,
    }


def sign_transaction(
    identity: ServiceAccountIdentity,
    private_seed: str,
    *,
    audience: str,
    action: str,
    resource: str,
    payload: Mapping[str, Any],
    issued_at: int | None = None,
    ttl_seconds: int = 20,
    nonce: str | None = None,
    request_id: str | None = None,
) -> HCPTransactionEnvelope:
    """Create a signed envelope on the workload side; never call from the verifier."""
    public_raw = _validate_identity(identity)
    private_raw = _decode_b64url(private_seed, 32, "workload_private_key_invalid")
    private_key = Ed25519PrivateKey.from_private_bytes(private_raw)
    derived_public = private_key.public_key().public_bytes_raw()
    if not secrets.compare_digest(derived_public, public_raw):
        raise TransactionVerificationError("workload_private_key_identity_mismatch")
    for value, code in (
        (audience, "transaction_audience_invalid"),
        (action, "transaction_action_invalid"),
        (resource, "transaction_resource_invalid"),
    ):
        if not isinstance(value, str) or not _ID.fullmatch(value):
            raise TransactionVerificationError(code)
    now = int(time.time()) if issued_at is None else issued_at
    if isinstance(now, bool) or not isinstance(now, int):
        raise TransactionVerificationError("transaction_timestamp_invalid")
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 1 <= ttl_seconds <= 30:
        raise TransactionVerificationError("transaction_ttl_invalid")
    transaction_nonce = nonce or secrets.token_urlsafe(24)
    if not isinstance(transaction_nonce, str) or not _NONCE.fullmatch(transaction_nonce):
        raise TransactionVerificationError("transaction_nonce_invalid")
    transaction_id = request_id or uuid4().hex
    if not isinstance(transaction_id, str) or not re.fullmatch(r"[A-Fa-f0-9-]{16,64}", transaction_id):
        raise TransactionVerificationError("transaction_request_id_invalid")

    envelope = HCPTransactionEnvelope(
        protocol=_PROTOCOL,
        request_id=transaction_id,
        tenant_id=identity.tenant_id,
        service_account_id=identity.service_account_id,
        workload_id=identity.workload_id,
        environment=identity.environment,
        issuer=identity.issuer,
        account_fingerprint=account_fingerprint(identity),
        key_id=identity.key_id,
        key_thumbprint=hashlib.sha256(public_raw).hexdigest(),
        audience=audience,
        action=action,
        resource=resource,
        payload_sha256=transaction_digest(payload),
        issued_at=now,
        expires_at=now + ttl_seconds,
        nonce=transaction_nonce,
        signature="",
    )
    signature = _encode_b64url(
        private_key.sign(_DOMAIN_TRANSACTION + _canonical(_unsigned_payload(envelope)))
    )
    return HCPTransactionEnvelope(**{**envelope.__dict__, "signature": "ed25519=" + signature})


def verify_transaction(
    envelope: HCPTransactionEnvelope,
    trusted_identity: ServiceAccountIdentity,
    payload: Mapping[str, Any],
    *,
    expected_audience: str,
    replay_store: ReplayStore | None = None,
    expected_action: str | None = None,
    expected_resource: str | None = None,
    clock=None,
    max_clock_skew_seconds: int = 30,
    max_ttl_seconds: int = 30,
) -> None:
    """Verify account binding, signature, transaction context and one-time use."""
    public_raw = _validate_identity(trusted_identity)
    if envelope.protocol != _PROTOCOL:
        raise TransactionVerificationError("transaction_protocol_mismatch")
    expected_identity = {
        "tenant_id": trusted_identity.tenant_id,
        "service_account_id": trusted_identity.service_account_id,
        "workload_id": trusted_identity.workload_id,
        "environment": trusted_identity.environment,
        "issuer": trusted_identity.issuer,
        "key_id": trusted_identity.key_id,
    }
    if any(getattr(envelope, field) != value for field, value in expected_identity.items()):
        raise TransactionVerificationError("service_account_identity_mismatch")
    if not secrets.compare_digest(envelope.account_fingerprint, account_fingerprint(trusted_identity)):
        raise TransactionVerificationError("service_account_fingerprint_mismatch")
    if not secrets.compare_digest(envelope.key_thumbprint, hashlib.sha256(public_raw).hexdigest()):
        raise TransactionVerificationError("service_account_key_thumbprint_mismatch")
    if envelope.audience != expected_audience:
        raise TransactionVerificationError("transaction_audience_mismatch")
    if expected_action is not None and envelope.action != expected_action:
        raise TransactionVerificationError("transaction_action_mismatch")
    if expected_resource is not None and envelope.resource != expected_resource:
        raise TransactionVerificationError("transaction_resource_mismatch")
    if not _HEX_256.fullmatch(envelope.payload_sha256) or not secrets.compare_digest(
        envelope.payload_sha256, transaction_digest(payload)
    ):
        raise TransactionVerificationError("transaction_payload_digest_mismatch")
    if (
        not isinstance(envelope.issued_at, int)
        or isinstance(envelope.issued_at, bool)
        or not isinstance(envelope.expires_at, int)
        or isinstance(envelope.expires_at, bool)
        or envelope.expires_at <= envelope.issued_at
        or envelope.expires_at - envelope.issued_at > max_ttl_seconds
    ):
        raise TransactionVerificationError("transaction_time_window_invalid")
    now = int(time.time()) if clock is None else int(clock())
    if envelope.issued_at > now + max_clock_skew_seconds or envelope.expires_at <= now:
        raise TransactionVerificationError("transaction_expired_or_not_yet_valid")
    if not _NONCE.fullmatch(envelope.nonce):
        raise TransactionVerificationError("transaction_nonce_invalid")
    if not re.fullmatch(r"[A-Fa-f0-9-]{16,64}", envelope.request_id):
        raise TransactionVerificationError("transaction_request_id_invalid")
    if not _SIGNATURE.fullmatch(envelope.signature):
        raise TransactionVerificationError("transaction_signature_encoding_invalid")

    public_key = Ed25519PublicKey.from_public_bytes(public_raw)
    signature = _decode_b64url(
        envelope.signature.removeprefix("ed25519="), 64, "transaction_signature_encoding_invalid"
    )
    try:
        public_key.verify(
            signature,
            _DOMAIN_TRANSACTION + _canonical(_unsigned_payload(envelope)),
        )
    except InvalidSignature as exc:
        raise TransactionVerificationError("transaction_signature_invalid") from exc

    store = replay_store or build_replay_store()
    replay_key = hashlib.sha256(
        (envelope.account_fingerprint + ":" + envelope.nonce).encode("utf-8")
    ).hexdigest()
    try:
        accepted = store.consume_once("hcp-tx:" + replay_key, max(1, envelope.expires_at - now))
    except ReplayStoreUnavailable as exc:
        raise TransactionVerificationError("replay_store_unavailable") from exc
    if not accepted:
        raise TransactionVerificationError("transaction_replay_detected")
