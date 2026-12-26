"""Ed25519 workload request authentication (versioned asymmetric protocol).

Public keys are provisioned server-side in HC_AGENT_PUBLIC_KEYS as:
{"agent-id": {"key-id": "<base64url-encoded 32-byte Ed25519 public key>"}}

Private keys remain with workload owners and must never be deployed to HIDDEN CORE.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import time
from collections.abc import Mapping
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from hidden_core.replay_store import ReplayStore, ReplayStoreUnavailable, build_replay_store

_NONCE_PATTERN = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SIGNATURE_PATTERN = re.compile(r"^ed25519=[A-Za-z0-9_-]{86}$")


def _agent_public_keys() -> dict[str, dict[str, str]]:
    raw = os.getenv("HC_AGENT_PUBLIC_KEYS", "").strip()
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError("HC_AGENT_PUBLIC_KEYS must be a JSON object") from exc
    if not isinstance(value, dict):
        raise RuntimeError("HC_AGENT_PUBLIC_KEYS must map agent IDs to key maps")
    result: dict[str, dict[str, str]] = {}
    for agent_id, keys in value.items():
        if (
            not isinstance(agent_id, str)
            or not agent_id
            or not isinstance(keys, dict)
            or not keys
        ):
            raise RuntimeError("HC_AGENT_PUBLIC_KEYS entries must map agent IDs to non-empty key maps")
        if any(
            not isinstance(key_id, str)
            or not _KEY_ID_PATTERN.fullmatch(key_id)
            or not isinstance(encoded, str)
            or not encoded
            for key_id, encoded in keys.items()
        ):
            raise RuntimeError("HC_AGENT_PUBLIC_KEYS contains an invalid key ID or public key")
        result[agent_id] = keys
    return result


def _decode_public_key(encoded: str) -> bytes:
    try:
        padded = encoded + "=" * (-len(encoded) % 4)
        raw = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError("Invalid Ed25519 public-key encoding") from exc
    if len(raw) != 32:
        raise ValueError("Ed25519 public keys must contain exactly 32 bytes")
    return raw


def ed25519_is_required(agent_id: str) -> bool:
    """Registered Ed25519 identities cannot downgrade to the legacy HMAC scheme."""
    return bool(_agent_public_keys().get(agent_id))


def canonical_ed25519_message(
    agent_id: str,
    key_id: str,
    method: str,
    path: str,
    timestamp: str,
    nonce: str,
    payload: Mapping[str, Any],
) -> bytes:
    body_hash = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()
    envelope = {
        "version": "HC-WORKLOAD-V2",
        "agent_id": agent_id,
        "key_id": key_id,
        "method": method.upper(),
        "path": path,
        "timestamp": timestamp,
        "nonce": nonce,
        "body_sha256": body_hash,
    }
    return json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()


class Ed25519WorkloadAuthenticator:
    """Verify Ed25519 workload signatures and consume nonces atomically."""

    def __init__(
        self,
        *,
        max_clock_skew_seconds: int = 60,
        nonce_ttl_seconds: int = 120,
        clock=None,
        replay_store: ReplayStore | None = None,
    ) -> None:
        self.max_clock_skew_seconds = max(1, max_clock_skew_seconds)
        self.nonce_ttl_seconds = max(self.max_clock_skew_seconds, nonce_ttl_seconds)
        self.clock = clock or time.time
        self.replay_store = replay_store or build_replay_store()

    def verify(
        self,
        *,
        agent_id: str,
        key_id: str,
        method: str,
        path: str,
        timestamp: str,
        nonce: str,
        signature: str,
        payload: Mapping[str, Any],
    ) -> tuple[bool, str]:
        blocked = {
            item.strip()
            for item in os.getenv("HC_BLOCKED_AGENT_IDS", "").split(",")
            if item.strip()
        }
        if agent_id in blocked:
            return False, "workload_not_provisioned"
        if (
            not _KEY_ID_PATTERN.fullmatch(key_id)
            or not timestamp.isdigit()
            or len(timestamp) > 12
            or not _NONCE_PATTERN.fullmatch(nonce)
            or not _SIGNATURE_PATTERN.fullmatch(signature)
        ):
            return False, "invalid_signature_headers"
        if abs(self.clock() - int(timestamp)) > self.max_clock_skew_seconds:
            return False, "request_timestamp_out_of_window"

        encoded = _agent_public_keys().get(agent_id, {}).get(key_id)
        if not encoded:
            return False, "workload_key_not_provisioned"
        try:
            public_key = Ed25519PublicKey.from_public_bytes(_decode_public_key(encoded))
            signature_bytes = base64.urlsafe_b64decode(signature.removeprefix("ed25519=") + "==")
            public_key.verify(
                signature_bytes,
                canonical_ed25519_message(
                    agent_id, key_id, method, path, timestamp, nonce, payload
                ),
            )
        except (ValueError, InvalidSignature):
            return False, "invalid_request_signature"

        try:
            accepted = self.replay_store.consume_once(
                f"workload:{agent_id}:{nonce}", self.nonce_ttl_seconds
            )
        except ReplayStoreUnavailable:
            return False, "replay_store_unavailable"
        if not accepted:
            return False, "request_replay_detected"
        return True, "verified"
