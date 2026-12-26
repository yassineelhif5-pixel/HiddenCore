import base64
import json
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hidden_core.replay_store import MemoryReplayStore, ReplayStoreUnavailable
from hidden_core.workload_ed25519 import (
    Ed25519WorkloadAuthenticator,
    canonical_ed25519_message,
)


def _key_pair():
    private_key = Ed25519PrivateKey.generate()
    raw_public = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    public_b64 = base64.urlsafe_b64encode(raw_public).decode().rstrip("=")
    return private_key, public_b64


def _signed(private_key, agent_id, key_id, payload, *, nonce="nonce-ed25519-000001", timestamp=None):
    issued = str(int(time.time())) if timestamp is None else timestamp
    message = canonical_ed25519_message(
        agent_id, key_id, "POST", "/v1/pep/authorize", issued, nonce, payload
    )
    signature = "ed25519=" + base64.urlsafe_b64encode(
        private_key.sign(message)
    ).decode().rstrip("=")
    return issued, nonce, signature


def test_ed25519_workload_signature_verifies_and_rejects_replay(monkeypatch):
    private_key, public_b64 = _key_pair()
    monkeypatch.setenv(
        "HC_AGENT_PUBLIC_KEYS",
        json.dumps({"agent:ed25519": {"key-2026-01": public_b64}}),
    )
    store = MemoryReplayStore()
    auth = Ed25519WorkloadAuthenticator(replay_store=store)
    payload = {"action": "document.read", "resource": "document:123"}
    timestamp, nonce, signature = _signed(
        private_key, "agent:ed25519", "key-2026-01", payload
    )
    kwargs = {
        "agent_id": "agent:ed25519",
        "key_id": "key-2026-01",
        "method": "POST",
        "path": "/v1/pep/authorize",
        "timestamp": timestamp,
        "nonce": nonce,
        "signature": signature,
        "payload": payload,
    }
    assert auth.verify(**kwargs) == (True, "verified")
    assert auth.verify(**kwargs) == (False, "request_replay_detected")


def test_ed25519_workload_signature_rejects_payload_tampering(monkeypatch):
    private_key, public_b64 = _key_pair()
    monkeypatch.setenv(
        "HC_AGENT_PUBLIC_KEYS",
        json.dumps({"agent:ed25519": {"key-2026-01": public_b64}}),
    )
    auth = Ed25519WorkloadAuthenticator(replay_store=MemoryReplayStore())
    payload = {"action": "document.read", "resource": "document:123"}
    timestamp, nonce, signature = _signed(
        private_key, "agent:ed25519", "key-2026-01", payload
    )
    tampered = {**payload, "resource": "document:other"}
    result = auth.verify(
        agent_id="agent:ed25519", key_id="key-2026-01", method="POST",
        path="/v1/pep/authorize", timestamp=timestamp, nonce=nonce,
        signature=signature, payload=tampered,
    )
    assert result == (False, "invalid_request_signature")


def test_ed25519_workload_signature_rejects_unprovisioned_or_revoked_key(monkeypatch):
    private_key, _ = _key_pair()
    monkeypatch.setenv(
        "HC_AGENT_PUBLIC_KEYS",
        json.dumps({"agent:ed25519": {"key-active": _key_pair()[1]}}),
    )
    auth = Ed25519WorkloadAuthenticator(replay_store=MemoryReplayStore())
    timestamp, nonce, signature = _signed(
        private_key, "agent:ed25519", "key-revoked", {"action": "read"}
    )
    result = auth.verify(
        agent_id="agent:ed25519", key_id="key-revoked", method="POST",
        path="/v1/pep/authorize", timestamp=timestamp, nonce=nonce,
        signature=signature, payload={"action": "read"},
    )
    assert result == (False, "workload_key_not_provisioned")


def test_ed25519_workload_signature_rejects_stale_request(monkeypatch):
    private_key, public_b64 = _key_pair()
    monkeypatch.setenv(
        "HC_AGENT_PUBLIC_KEYS",
        json.dumps({"agent:ed25519": {"key-2026-01": public_b64}}),
    )
    auth = Ed25519WorkloadAuthenticator(clock=lambda: 10_000, replay_store=MemoryReplayStore())
    payload = {"action": "read"}
    timestamp, nonce, signature = _signed(
        private_key, "agent:ed25519", "key-2026-01", payload, timestamp="1"
    )
    result = auth.verify(
        agent_id="agent:ed25519", key_id="key-2026-01", method="POST",
        path="/v1/pep/authorize", timestamp=timestamp, nonce=nonce,
        signature=signature, payload=payload,
    )
    assert result == (False, "request_timestamp_out_of_window")


def test_ed25519_workload_signature_fails_closed_when_replay_store_is_unavailable(monkeypatch):
    private_key, public_b64 = _key_pair()
    monkeypatch.setenv(
        "HC_AGENT_PUBLIC_KEYS",
        json.dumps({"agent:ed25519": {"key-2026-01": public_b64}}),
    )

    class BrokenStore:
        def consume_once(self, key, ttl_seconds):
            raise ReplayStoreUnavailable("redis unavailable")

    auth = Ed25519WorkloadAuthenticator(replay_store=BrokenStore())
    payload = {"action": "read"}
    timestamp, nonce, signature = _signed(
        private_key, "agent:ed25519", "key-2026-01", payload
    )
    result = auth.verify(
        agent_id="agent:ed25519", key_id="key-2026-01", method="POST",
        path="/v1/pep/authorize", timestamp=timestamp, nonce=nonce,
        signature=signature, payload=payload,
    )
    assert result == (False, "replay_store_unavailable")
