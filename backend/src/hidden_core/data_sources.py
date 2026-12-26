"""Allowlisted technical event sources; no arbitrary SQL or business payload ingestion."""
from __future__ import annotations

import re
import threading
from datetime import UTC, datetime
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator

IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")


class DataSourceConfig(BaseModel):
    source_id: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9._-]+$")
    connector_type: Literal["sqlserver", "postgresql", "mysql", "oracle", "mongodb", "rest", "custom"]
    display_name: str = Field(min_length=1, max_length=160)
    environment: str = Field(default="unknown", max_length=80)
    credential_reference: str = Field(min_length=1, max_length=200)
    approved_views: list[str] = Field(default_factory=list, max_length=50)
    approved_fields: list[str] = Field(default_factory=list, max_length=100)

    @field_validator("credential_reference")
    @classmethod
    def validate_credential_reference(cls, value: str) -> str:
        if not (
            re.fullmatch(r"env:[A-Z][A-Z0-9_]{1,127}", value)
            or re.fullmatch(r"secret://[A-Za-z0-9._/-]{1,180}", value)
        ):
            raise ValueError("Use env:VARIABLE_NAME or secret://path; never store raw credentials")
        return value

    def validate_identifiers(self) -> None:
        if any(not IDENTIFIER.fullmatch(item) for item in self.approved_views + self.approved_fields):
            raise ValueError("Unsafe database identifier")


class TechnicalEventIn(BaseModel):
    source_id: str = Field(min_length=1, max_length=100)
    event_type: str = Field(min_length=1, max_length=120)
    agent_id: str | None = Field(default=None, max_length=160)
    model_id: str | None = Field(default=None, max_length=160)
    status: str = Field(default="unknown", max_length=40)
    duration_ms: int = Field(default=0, ge=0, le=86_400_000)
    input_tokens: int = Field(default=0, ge=0, le=2_147_483_647)
    output_tokens: int = Field(default=0, ge=0, le=2_147_483_647)
    cost_usd: float = Field(default=0, ge=0, le=1_000_000)
    occurred_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    attributes: dict[str, str | int | float | bool | None] = Field(default_factory=dict, max_length=100)

    @field_validator("attributes")
    @classmethod
    def validate_attributes(cls, value):
        for key, item in value.items():
            if not IDENTIFIER.fullmatch(key):
                raise ValueError("Technical attribute names must be safe identifiers")
            if isinstance(item, str) and len(item) > 256:
                raise ValueError("Technical attribute values are limited to 256 characters")
        return value


class TechnicalEvent(TechnicalEventIn):
    event_id: str
    received_at: datetime


class DataSourceRegistry:
    def __init__(self, max_sources: int = 500, max_events: int = 5000):
        self.sources: dict[str, DataSourceConfig] = {}
        self.events: list[TechnicalEvent] = []
        self.lock = threading.RLock()
        self.max_sources = max(50, max_sources)
        self.max_events = max(100, max_events)

    def register(self, config: DataSourceConfig) -> DataSourceConfig:
        config.validate_identifiers()
        with self.lock:
            if config.source_id not in self.sources and len(self.sources) >= self.max_sources:
                raise ValueError("Maximum number of registered data sources reached")
            self.sources[config.source_id] = config
        return config

    def list_sources(self) -> list[DataSourceConfig]:
        with self.lock:
            return list(self.sources.values())

    def ingest(self, event: TechnicalEventIn) -> TechnicalEvent:
        with self.lock:
            config = self.sources.get(event.source_id)
            if config is None:
                raise KeyError("Unknown data source")
            if any(key not in config.approved_fields for key in event.attributes):
                raise ValueError("Unapproved event attribute")
            item = TechnicalEvent(
                **event.model_dump(),
                event_id=str(uuid4()),
                received_at=datetime.now(UTC),
            )
            self.events.append(item)
            if len(self.events) > self.max_events:
                del self.events[:-self.max_events]
            return item

    def list_events(self, limit: int = 100) -> list[TechnicalEvent]:
        with self.lock:
            return list(reversed(self.events[-limit:]))


data_source_registry = DataSourceRegistry()
