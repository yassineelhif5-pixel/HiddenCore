"""ShieldHiddenCore request protection.

This layer inspects transport metadata only. It never reads request bodies,
prompts, RAG context, documents, database content or other business payloads.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import threading
import time
from collections import defaultdict, deque
from urllib.parse import unquote

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse


SUSPICIOUS_PATH_PARTS = (
    "../", "..\\", "%2e%2e", "%252e%252e", "\x00",
)
SCANNER_PATHS = (
    "/wp-admin", "/wp-login.php", "/.env", "/.git/", "/phpmyadmin",
    "/cgi-bin/", "/server-status", "/vendor/phpunit",
)
SAFE_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}


def _normalize_certificate_fingerprint(value: str) -> str:
    normalized = value.replace(":", "").replace(" ", "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", normalized):
        raise ValueError("Client certificate fingerprint must be a SHA-256 hex digest")
    return normalized


def _mtls_agent_certificates() -> dict[str, set[str]]:
    raw = os.getenv("HC_MTLS_AGENT_CERTS", "").strip()
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError("HC_MTLS_AGENT_CERTS must be a JSON object") from exc
    if not isinstance(value, dict):
        raise TypeError("HC_MTLS_AGENT_CERTS must map agent IDs to fingerprint arrays")
    result: dict[str, set[str]] = {}
    for agent_id, fingerprints in value.items():
        if (
            not isinstance(agent_id, str)
            or not isinstance(fingerprints, list)
            or any(not isinstance(item, str) for item in fingerprints)
        ):
            raise TypeError("HC_MTLS_AGENT_CERTS contains an invalid agent or fingerprint list")
        if not agent_id or not fingerprints:
            raise RuntimeError("HC_MTLS_AGENT_CERTS contains an empty agent or fingerprint list")
        try:
            result[agent_id] = {_normalize_certificate_fingerprint(item) for item in fingerprints}
        except ValueError as exc:
            raise RuntimeError("HC_MTLS_AGENT_CERTS contains an invalid SHA-256 fingerprint") from exc
    return result


def _agent_credentials() -> dict[str, str]:
    raw = os.getenv("HC_AGENT_TOKENS", "").strip()
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError("HC_AGENT_TOKENS must be a JSON object") from exc
    if not isinstance(value, dict) or any(
        not isinstance(k, str) or not isinstance(v, str) or not k or not v
        for k, v in value.items()
    ):
        raise RuntimeError("HC_AGENT_TOKENS must map non-empty agent IDs to non-empty tokens")
    return value


class ShieldHiddenCore:
    """Small in-process guard for suspicious requests and per-agent credentials."""

    def __init__(
        self, limit: int = 120, window_seconds: int = 60, max_rate_keys: int = 10000
    ) -> None:
        self.limit = limit
        self.window_seconds = window_seconds
        self.max_rate_keys = max(100, max_rate_keys)
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow_rate(self, key: str, now: float | None = None) -> bool:
        instant = time.monotonic() if now is None else now
        with self._lock:
            if key not in self._hits and len(self._hits) >= self.max_rate_keys:
                self._hits.pop(next(iter(self._hits)))
            hits = self._hits[key]
            while hits and instant - hits[0] >= self.window_seconds:
                hits.popleft()
            if len(hits) >= self.limit:
                return False
            hits.append(instant)
            return True

    @staticmethod
    def suspicious_path(path: str) -> bool:
        lowered = path.lower()
        decoded = unquote(unquote(lowered))
        if any(part in lowered or part in decoded for part in SUSPICIOUS_PATH_PARTS):
            return True
        return any(decoded.startswith(prefix) for prefix in SCANNER_PATHS)

    @staticmethod
    def validate_agent(
        agent_id: str,
        authorization: str,
        client_cert_fingerprint: str | None = None,
    ) -> bool:
        credentials = _agent_credentials()
        blocked = {item.strip() for item in os.getenv("HC_BLOCKED_AGENT_IDS", "").split(",") if item.strip()}
        if agent_id in blocked:
            return False
        expected = credentials.get(agent_id)
        if not expected or not authorization.startswith("Bearer "):
            return False
        if not hmac.compare_digest(authorization[7:], expected):
            return False
        mtls_required = os.getenv("HC_MTLS_REQUIRED", "false").strip().lower() in {"1", "true", "yes", "on"}
        if not mtls_required:
            return True
        if not client_cert_fingerprint:
            return False
        try:
            fingerprint = _normalize_certificate_fingerprint(client_cert_fingerprint)
        except ValueError:
            return False
        trusted = _mtls_agent_certificates().get(agent_id, set())
        return any(hmac.compare_digest(fingerprint, item) for item in trusted)


class ShieldMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, shield: ShieldHiddenCore | None = None) -> None:
        super().__init__(app)
        self.shield = shield or ShieldHiddenCore()

    async def dispatch(self, request, call_next):
        path = request.url.path
        method = request.method.upper()

        if method not in SAFE_METHODS:
            return JSONResponse(status_code=405, content={"detail": "Method not allowed by ShieldHiddenCore"})

        if self.shield.suspicious_path(path):
            return JSONResponse(status_code=404, content={"detail": "Resource not found"})

        cookie_header = request.headers.get("cookie", "")
        if len(cookie_header) > 8192:
            return JSONResponse(status_code=431, content={"detail": "Cookie header too large"})

        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > 10 * 1024 * 1024:
                    return JSONResponse(status_code=413, content={"detail": "Request too large"})
            except ValueError:
                return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length"})

        # API agent identities must have their own explicitly provisioned credential.
        # Human/admin access remains governed by the separate API/admin token layer.
        agent_id = request.headers.get("x-hc-agent-id")
        if agent_id:
            if len(agent_id) > 128 or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]*", agent_id):
                return JSONResponse(status_code=400, content={"detail": "Invalid agent identity"})
            try:
                authorized = self.shield.validate_agent(
                    agent_id,
                    request.headers.get("authorization", ""),
                    request.headers.get("x-hc-client-cert-fingerprint"),
                )
            except (RuntimeError, TypeError):
                return JSONResponse(
                    status_code=503,
                    content={"detail": "Workload certificate registry is misconfigured"},
                )
            if not authorized:
                return JSONResponse(status_code=403, content={"detail": "Agent is not authorized"})

        # Do not key buckets by arbitrary bearer values: attackers could force unbounded state.
        # Approved agents get individual buckets; other traffic shares the gateway peer bucket.
        rate_peer = request.headers.get("x-real-ip") or (request.client.host if request.client else "unknown")
        rate_identity = "agent:" + agent_id if agent_id else "peer:" + rate_peer
        if not self.shield.allow_rate(rate_identity):
            return JSONResponse(
                status_code=429,
                headers={"Retry-After": str(self.shield.window_seconds)},
                content={"detail": "Request rate limit exceeded"},
            )

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if path.startswith("/v1/"):
            response.headers["Cache-Control"] = "no-store, max-age=0"
            response.headers["Pragma"] = "no-cache"
        elif path.startswith("/assets/"):
            try:
                ttl = max(0, min(86400, int(os.getenv("HC_BROWSER_CACHE_TTL_SECONDS", "300"))))
            except ValueError:
                ttl = 300
            response.headers["Cache-Control"] = f"private, max-age={ttl}, must-revalidate"
        else:
            response.headers["Cache-Control"] = "no-store, max-age=0"
            response.headers["Pragma"] = "no-cache"
        response.headers["X-HC-Shield"] = "active"

        # Harden cookies set by the application; never expose cookie values in logs.
        cookies = response.headers.getlist("set-cookie")
        if cookies:
            response.raw_headers = [(name, value) for name, value in response.raw_headers if name.lower() != b"set-cookie"]
            for cookie in cookies:
                parts = [part.strip() for part in cookie.split(";")]
                attributes = {part.split("=", 1)[0].lower() for part in parts[1:]}
                if "secure" not in attributes:
                    parts.append("Secure")
                if "httponly" not in attributes:
                    parts.append("HttpOnly")
                if "samesite" not in attributes:
                    parts.append("SameSite=Strict")
                hardened = "; ".join(parts)
                response.headers.append("set-cookie", hardened)
        return response
