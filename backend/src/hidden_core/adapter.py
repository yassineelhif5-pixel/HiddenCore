"""Allowlisted outbound HTTP adapter guarded by HIDDEN CORE PEP.

The adapter sends only operation metadata to HIDDEN CORE. Downstream request bodies,
authorization headers, query values and response bodies never enter route telemetry.
"""
from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from typing import Any

import httpx

from hidden_core.client import PEPClient


class ExternalAdapterError(RuntimeError):
    """Base error for guarded outbound HTTP calls."""


class OriginNotAllowed(ExternalAdapterError):
    """The destination origin is not explicitly allowlisted."""


class ResponseTooLarge(ExternalAdapterError):
    """The downstream response exceeded the configured safety limit."""


def _origin(url: httpx.URL) -> str:
    port = url.port
    default_port = 443 if url.scheme == "https" else 80
    suffix = f":{port}" if port and port != default_port else ""
    return f"{url.scheme}://{url.host}{suffix}".lower()


class GuardedHTTPClient:
    """Perform outbound HTTP only after a verified HIDDEN CORE ALLOW decision.

    Redirects are disabled, HTTPS is mandatory, and destinations must match an exact
    configured origin. No automatic retries are performed. Route telemetry is best
    effort and cannot change the downstream response or operation outcome.
    """

    def __init__(
        self,
        *,
        pep_client: PEPClient,
        allowed_origins: Sequence[str],
        agent_token: str,
        control_plane_url: str,
        timeout_seconds: float = 10.0,
        max_response_bytes: int = 10 * 1024 * 1024,
        observe_latency_ms: int = 1000,
        transport: httpx.BaseTransport | None = None,
        telemetry_transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not allowed_origins:
            raise ValueError("At least one exact HTTPS origin must be allowlisted")
        normalized: set[str] = set()
        for value in allowed_origins:
            parsed = httpx.URL(value)
            if parsed.scheme != "https" or not parsed.host or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
                raise ValueError("Allowed origins must be HTTPS origins without path, query or fragment")
            normalized.add(_origin(parsed))
        if not agent_token or len(agent_token) < 16:
            raise ValueError("agent_token must contain at least 16 characters")
        if max_response_bytes < 1:
            raise ValueError("max_response_bytes must be positive")
        if observe_latency_ms < 1:
            raise ValueError("observe_latency_ms must be positive")

        self.pep_client = pep_client
        self.agent_id = pep_client.agent_id
        self.allowed_origins = frozenset(normalized)
        self.max_response_bytes = max_response_bytes
        self.observe_latency_ms = observe_latency_ms
        self.agent_token = agent_token
        self.telemetry = httpx.Client(
            base_url=control_plane_url.rstrip("/"),
            timeout=timeout_seconds,
            follow_redirects=False,
            trust_env=False,
            transport=telemetry_transport,
        )
        self.downstream = httpx.Client(
            timeout=timeout_seconds,
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        )

    def close(self) -> None:
        self.downstream.close()
        self.telemetry.close()

    def __enter__(self) -> GuardedHTTPClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def request(
        self,
        method: str,
        url: str,
        *,
        action: str,
        resource: str,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | Sequence[tuple[str, Any]] | None = None,
        content: bytes | str | None = None,
        json: Any = None,
        idempotent: bool = False,
        context: Mapping[str, str | int | float | bool | None] | None = None,
        risk: Mapping[str, Any] | None = None,
    ) -> httpx.Response:
        """Authorize and perform one HTTP request; never retry the protected call."""
        verb = method.upper()
        if verb not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
            raise ValueError("Unsupported outbound HTTP method")
        parsed = httpx.URL(url)
        if parsed.scheme != "https" or _origin(parsed) not in self.allowed_origins:
            raise OriginNotAllowed("Destination must match an explicitly allowlisted HTTPS origin")
        if parsed.username or parsed.password:
            raise ValueError("Credentials in destination URLs are not permitted")
        if not action or not resource:
            raise ValueError("A policy action and resource are required")

        started = time.monotonic()

        def perform() -> httpx.Response:
            request = self.downstream.build_request(
                verb,
                parsed,
                headers=dict(headers or {}),
                params=params,
                content=content,
                json=json,
            )
            with self.downstream.send(request, stream=True, follow_redirects=False) as response:
                chunks: list[bytes] = []
                size = 0
                for chunk in response.iter_bytes():
                    size += len(chunk)
                    if size > self.max_response_bytes:
                        raise ResponseTooLarge(
                            f"Downstream response exceeded {self.max_response_bytes} bytes"
                        )
                    chunks.append(chunk)
                response_headers = dict(response.headers)
                response_headers.pop("content-encoding", None)
                response_headers.pop("content-length", None)
                return httpx.Response(
                    status_code=response.status_code,
                    headers=response_headers,
                    content=b"".join(chunks),
                    request=request,
                    extensions=response.extensions,
                )

        try:
            response = self.pep_client.execute(
                action=action,
                resource=resource,
                operation=perform,
                context=context,
                risk=risk,
            )
        except (httpx.RequestError, ResponseTooLarge) as exc:
            elapsed_ms = round((time.monotonic() - started) * 1000)
            self._observe(
                action=action,
                resource=resource,
                event_type="api_error",
                error_code=(
                    "downstream_response_too_large"
                    if isinstance(exc, ResponseTooLarge)
                    else "downstream_transport_error"
                ),
                latency_ms=elapsed_ms,
                idempotent=idempotent,
            )
            raise

        elapsed_ms = round((time.monotonic() - started) * 1000)
        if response.status_code == 429 or response.status_code >= 500:
            self._observe(
                action=action,
                resource=resource,
                event_type="api_error",
                status_code=response.status_code,
                error_code=f"HTTP_{response.status_code}",
                latency_ms=elapsed_ms,
                idempotent=idempotent,
            )
        elif elapsed_ms >= self.observe_latency_ms:
            self._observe(
                action=action,
                resource=resource,
                event_type="latency",
                latency_ms=elapsed_ms,
                idempotent=idempotent,
            )
        return response

    def _observe(
        self,
        *,
        action: str,
        resource: str,
        event_type: str,
        status_code: int | None = None,
        error_code: str | None = None,
        latency_ms: int,
        idempotent: bool,
    ) -> None:
        # Keep telemetry deliberately metadata-only. Never add request/response bodies,
        # downstream headers, query values, URLs or exception messages.
        payload: dict[str, Any] = {
            "subject": self.agent_id,
            "action": action,
            "resource": resource,
            "event_type": event_type,
            "api_status_code": status_code,
            "error_code": error_code,
            "latency_ms": latency_ms,
            "idempotent": idempotent,
        }
        try:
            self.telemetry.post(
                "/v1/route/evaluate",
                json=payload,
                headers={
                    "X-HC-Agent-ID": self.agent_id,
                    "Authorization": f"Bearer {self.agent_token}",
                    "X-HC-Action": action,
                    "X-HC-Resource": resource,
                },
            )
        except httpx.HTTPError:
            # Telemetry is advisory; it must never mask the downstream outcome.
            return
