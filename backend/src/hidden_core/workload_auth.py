"""Signed workload request authentication (HMAC-SHA256 prototype).

This is a symmetric workload credential mechanism, not mTLS or Ed25519.
Replay protection is shared when HC_REDIS_URL is configured.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
from collections.abc import Mapping
from typing import Any

from hidden_core.replay_store import ReplayStore, ReplayStoreUnavailable, build_replay_store
from hidden_core.shield import _agent_credentials

_NONCE_PATTERN = re.compile(r"^[A-Za-z0-9_-]{16,128}$")


def canonical_json(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


class WorkloadAuthenticator:
    def __init__(
        self,
        *,
        max_clock_skew_seconds: int = 60,
        nonce_ttl_seconds: int = 120,
        max_nonces: int = 100_000,
        clock=None,
        replay_store: ReplayStore | None = None,
    ) -> None:
        self.max_clock_skew_seconds = max(1, max_clock_skew_seconds)
        self.nonce_ttl_seconds = max(self.max_clock_skew_seconds, nonce_ttl_seconds)
        self.max_nonces = max(100, max_nonces)
        self.clock = clock or time.time
        self.replay_store = replay_store or build_replay_store()

    @staticmethod
    def signing_message(
        agent_id: str, method: str, path: str, timestamp: str, nonce: str,
        payload: Mapping[str, Any],
    ) -> bytes:
        body_hash = hashlib.sha256(canonical_json(payload)).hexdigest()
        return (
            f"HC-WORKLOAD-V1\n{agent_id}\n{method.upper()}\n"
            f"{path}\n{timestamp}\n{nonce}\n{body_hash}"
        ).encode()

    @classmethod
    def sign(
        cls, secret: str, agent_id: str, method: str, path: str,
        timestamp: str, nonce: str, payload: Mapping[str, Any],
    ) -> str:
        digest = hmac.new(
            secret.encode(),
            cls.signing_message(agent_id, method, path, timestamp, nonce, payload),
            hashlib.sha256,
        ).hexdigest()
        return "sha256=" + digest

    def verify(
        self, *, agent_id: str, method: str, path: str, timestamp: str,
        nonce: str, signature: str, payload: Mapping[str, Any],
    ) -> tuple[bool, str]:
        credentials = _agent_credentials()
        blocked = {
            item.strip() for item in os.getenv("HC_BLOCKED_AGENT_IDS", "").split(",")
            if item.strip()
        }
        secret = credentials.get(agent_id)
        if not secret or agent_id in blocked:
            return False, "workload_not_provisioned"
        if len(secret.encode()) < 32:
            return False, "workload_secret_too_short"
        if (
            not timestamp.isdigit() or len(timestamp) > 12
            or not _NONCE_PATTERN.fullmatch(nonce)
            or not re.fullmatch(r"sha256=[0-9a-f]{64}", signature)
        ):
            return False, "invalid_signature_headers"
        issued_at = int(timestamp)
        if abs(self.clock() - issued_at) > self.max_clock_skew_seconds:
            return False, "request_timestamp_out_of_window"
        expected = self.sign(secret, agent_id, method, path, timestamp, nonce, payload)
        if not hmac.compare_digest(expected, signature):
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


workload_authenticator = WorkloadAuthenticator()
