"""Safe discovery of public free model listings; never harvests credentials."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import httpx


class FreePool:
    """Refresh OpenRouter's public model catalogue every 30 minutes."""

    def __init__(self) -> None:
        self.models: list[dict[str, object]] = []
        self.last_refresh: str | None = None
        self.last_error: str | None = None
        self.lock = asyncio.Lock()

    async def refresh(self) -> dict[str, object]:
        async with self.lock:
            try:
                async with httpx.AsyncClient(timeout=20.0, follow_redirects=False) as client:
                    response = await client.get("https://openrouter.ai/api/v1/models")
                    response.raise_for_status()
                    payload = response.json()
                if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
                    raise ValueError("Invalid public model catalogue response")

                free: list[dict[str, object]] = []
                for item in payload["data"]:
                    if not isinstance(item, dict):
                        continue
                    pricing = item.get("pricing")
                    pricing = pricing if isinstance(pricing, dict) else {}
                    model_id = item.get("id")
                    if not isinstance(model_id, str) or not model_id:
                        continue
                    try:
                        is_free = (
                            float(pricing.get("prompt", -1)) == 0
                            and float(pricing.get("completion", -1)) == 0
                        )
                    except (TypeError, ValueError):
                        is_free = False
                    if is_free or model_id.endswith(":free"):
                        free.append({
                            "id": model_id,
                            "name": item.get("name") if isinstance(item.get("name"), str) else model_id,
                            "context_length": item.get("context_length"),
                            "pricing": {
                                "prompt": pricing.get("prompt"),
                                "completion": pricing.get("completion"),
                            },
                            "provider": "OpenRouter",
                        })
                self.models = sorted(free, key=lambda x: str(x["id"]))
                self.last_refresh = datetime.now(timezone.utc).isoformat()
                self.last_error = None
            except (httpx.HTTPError, ValueError, TypeError, AttributeError) as exc:
                # Preserve the last known good catalogue on transient or malformed responses.
                self.last_error = type(exc).__name__
            return self.snapshot()

    def snapshot(self) -> dict[str, object]:
        return {
            "provider_catalogue": "OpenRouter public models API",
            "refresh_interval_seconds": 1800,
            "last_refresh": self.last_refresh,
            "last_error": self.last_error,
            "count": len(self.models),
            "models": [dict(item) for item in self.models],
            "credential_harvesting": False,
            "credential_source": "Only administrator-configured server secrets are used for inference.",
        }


free_pool = FreePool()


async def refresh_loop() -> None:
    """Background refresh loop; public catalogue only, no API key required."""
    while True:
        await free_pool.refresh()
        await asyncio.sleep(1800)
