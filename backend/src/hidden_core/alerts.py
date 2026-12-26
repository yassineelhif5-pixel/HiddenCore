"""Bounded alert journal with HTTPS webhook and SMTP delivery."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import re
import smtplib
import threading
import time
from email.message import EmailMessage
from typing import Literal
from uuid import uuid4

import httpx
from pydantic import BaseModel, Field, field_validator

_METADATA_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")


class AlertIn(BaseModel):
    source: str = Field(min_length=1, max_length=100)
    event_type: str = Field(min_length=1, max_length=160)
    severity: Literal["info", "warning", "high", "critical", "emergency"]
    message: str = Field(min_length=1, max_length=2000)
    environment: str = Field(default="unknown", max_length=80)
    agent_id: str | None = Field(default=None, max_length=160)
    event_id: str | None = Field(default=None, max_length=160)
    metadata: dict[str, str | int | float | bool | None] = Field(default_factory=dict, max_length=50)
    channels: list[Literal["api", "email", "sms"]] = Field(default_factory=lambda: ["api"], max_length=3)

    @field_validator("metadata")
    @classmethod
    def validate_metadata(cls, value):
        for key, item in value.items():
            if not _METADATA_KEY.fullmatch(key):
                raise ValueError("Alert metadata keys must be safe identifiers")
            if isinstance(item, str) and len(item) > 256:
                raise ValueError("Alert metadata values are limited to 256 characters")
        return value

    @field_validator("channels")
    @classmethod
    def unique_channels(cls, value):
        if len(value) != len(set(value)):
            raise ValueError("Alert channels must be unique")
        return value


class DeliveryResult(BaseModel):
    channel: str
    status: Literal["sent", "skipped", "failed"]
    detail: str = ""


class AlertRecord(AlertIn):
    alert_id: str
    fingerprint: str
    created_at: float
    deliveries: list[DeliveryResult]


class AlertManager:
    def __init__(self, dedupe_seconds: int = 300, max_items: int = 2000):
        self.items: list[AlertRecord] = []
        self.recent: dict[str, float] = {}
        self.lock = threading.Lock()
        self.dedupe_seconds = dedupe_seconds
        self.max_items = max(100, max_items)

    def create(self, alert: AlertIn) -> tuple[AlertRecord, bool]:
        raw = "|".join([
            alert.source, alert.event_type, alert.severity,
            alert.agent_id or "", alert.event_id or "", alert.message,
        ])
        fingerprint = hashlib.sha256(raw.encode()).hexdigest()
        now = time.time()
        with self.lock:
            last = self.recent.get(fingerprint)
            if last is not None and now - last < self.dedupe_seconds:
                old = next((item for item in reversed(self.items) if item.fingerprint == fingerprint), None)
                if old:
                    return old, False

            item = AlertRecord(
                **alert.model_dump(),
                alert_id=str(uuid4()),
                fingerprint=fingerprint,
                created_at=now,
                deliveries=[],
            )
            self.items.append(item)
            if len(self.items) > self.max_items:
                del self.items[:-self.max_items]

            self.recent = {
                key: timestamp for key, timestamp in self.recent.items()
                if now - timestamp < self.dedupe_seconds
            }
            if len(self.recent) >= self.max_items:
                oldest = min(self.recent, key=self.recent.get)
                self.recent.pop(oldest, None)
            self.recent[fingerprint] = now
            return item, True

    def update(self, alert_id: str, deliveries: list[DeliveryResult]) -> AlertRecord | None:
        with self.lock:
            for index, item in enumerate(self.items):
                if item.alert_id == alert_id:
                    self.items[index] = item.model_copy(update={"deliveries": deliveries})
                    return self.items[index]
        return None

    def list(self, limit: int = 100) -> list[AlertRecord]:
        with self.lock:
            return list(reversed(self.items[-limit:]))


class NotificationDispatcher:
    async def dispatch(self, alert: AlertRecord) -> list[DeliveryResult]:
        results: list[DeliveryResult] = []
        if "api" in alert.channels:
            results += await self.webhook(alert, os.getenv("HC_ALERT_API_WEBHOOK"), "api")
        if "sms" in alert.channels:
            results += await self.webhook(alert, os.getenv("HC_ALERT_SMS_WEBHOOK"), "sms")
        if "email" in alert.channels:
            results.append(await self.email(alert))
        return results

    async def webhook(self, alert: AlertRecord, url: str | None, channel: str) -> list[DeliveryResult]:
        if not url:
            return [DeliveryResult(channel=channel, status="skipped", detail="provider_not_configured")]
        if not url.lower().startswith("https://"):
            return [DeliveryResult(channel=channel, status="failed", detail="https_required")]
        body = alert.model_dump_json()
        headers = {"Content-Type": "application/json"}
        secret = os.getenv("HC_ALERT_WEBHOOK_SECRET", "").encode()
        if secret:
            headers["X-HC-Signature"] = "sha256=" + hmac.new(
                secret, body.encode(), hashlib.sha256
            ).hexdigest()
        try:
            async with httpx.AsyncClient(timeout=5, follow_redirects=False) as client:
                response = await client.post(url, content=body, headers=headers)
                response.raise_for_status()
            return [DeliveryResult(channel=channel, status="sent", detail=f"HTTP {response.status_code}")]
        except httpx.HTTPError as exc:
            return [DeliveryResult(channel=channel, status="failed", detail=type(exc).__name__)]

    async def email(self, alert: AlertRecord) -> DeliveryResult:
        host = os.getenv("HC_SMTP_HOST")
        to_addr = os.getenv("HC_ALERT_EMAIL_TO")
        from_addr = os.getenv("HC_SMTP_FROM")
        if not host or not to_addr or not from_addr:
            return DeliveryResult(channel="email", status="skipped", detail="smtp_not_configured")

        message = EmailMessage()
        message["Subject"] = f"[HIDDEN CORE] {alert.severity.upper()}: {alert.event_type}"
        message["From"], message["To"] = from_addr, to_addr
        message.set_content(
            f"{alert.message}\nSource: {alert.source}\nEnvironment: {alert.environment}\n"
            f"Alert: {alert.alert_id}"
        )
        try:
            port = int(os.getenv("HC_SMTP_PORT", "587"))
            user = os.getenv("HC_SMTP_USER")
            password = os.getenv("HC_SMTP_PASSWORD")

            def send() -> None:
                with smtplib.SMTP(host, port, timeout=8) as smtp:
                    smtp.starttls()
                    if user and password:
                        smtp.login(user, password)
                    smtp.send_message(message)

            await asyncio.to_thread(send)
            return DeliveryResult(channel="email", status="sent", detail="smtp_accepted")
        except (OSError, ValueError, smtplib.SMTPException) as exc:
            return DeliveryResult(channel="email", status="failed", detail=type(exc).__name__)


alert_manager = AlertManager()
notification_dispatcher = NotificationDispatcher()
