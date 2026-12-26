"""Non-secret administrative settings with atomic local persistence.

Credentials are referenced by secret-manager/environment variable names only.
This module never stores API keys, passwords or database connection strings.
"""
import os
import re
import tempfile
import threading
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_SECRET_REF = re.compile(r"^(env:[A-Z][A-Z0-9_]{1,127}|secret://[A-Za-z0-9._/-]{1,180})$")


class ModelSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider: Literal["openrouter", "openai", "azure_openai", "anthropic", "custom"] = "openrouter"
    model_id: str = Field(default="openrouter/free", min_length=1, max_length=160)
    base_url: str | None = Field(default=None, max_length=500)
    api_key_ref: str | None = Field(default="env:OPENROUTER_API_KEY", max_length=220)

    @field_validator("base_url")
    @classmethod
    def validate_base_url(cls, value):
        if value is None or value == "":
            return None
        parsed = urlparse(value)
        if parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1"}):
            raise ValueError("Provider endpoint must use HTTPS (HTTP is allowed only for localhost)")
        if not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Invalid provider endpoint; credentials must not be embedded in the URL")
        return value.rstrip("/")

    @field_validator("api_key_ref")
    @classmethod
    def validate_api_key_ref(cls, value):
        if value and not _SECRET_REF.fullmatch(value):
            raise ValueError("Use env:VARIABLE_NAME or secret://path as the API key reference")
        return value


class DatabaseSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    engine: Literal["postgresql", "sqlserver", "mysql", "sqlite"] = "sqlite"
    connection_secret_ref: str | None = Field(default=None, max_length=220)
    pool_size: int = Field(default=5, ge=1, le=100)

    @field_validator("connection_secret_ref")
    @classmethod
    def validate_connection_ref(cls, value):
        if value and not _SECRET_REF.fullmatch(value):
            raise ValueError("Use env:VARIABLE_NAME or secret://path; never enter a connection string")
        return value


class CacheSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    backend: Literal["memory", "redis"] = "memory"
    redis_secret_ref: str | None = Field(default=None, max_length=220)

    @field_validator("redis_secret_ref")
    @classmethod
    def validate_redis_ref(cls, value):
        if value and not _SECRET_REF.fullmatch(value):
            raise ValueError("Use env:VARIABLE_NAME or secret://path; never enter a Redis URL")
        return value


class RiskSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    medium_threshold: int = Field(default=25, ge=1, le=99)
    high_threshold: int = Field(default=50, ge=2, le=100)
    critical_threshold: int = Field(default=75, ge=3, le=100)


class AdminSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    model: ModelSettings = Field(default_factory=ModelSettings)
    database: DatabaseSettings = Field(default_factory=DatabaseSettings)
    cache: CacheSettings = Field(default_factory=CacheSettings)
    risk: RiskSettings = Field(default_factory=RiskSettings)

    @model_validator(mode="after")
    def validate_risk_order(self):
        if not (self.risk.medium_threshold < self.risk.high_threshold < self.risk.critical_threshold):
            raise ValueError("Risk thresholds must satisfy medium < high < critical")
        if self.cache.backend == "redis" and not self.cache.redis_secret_ref:
            raise ValueError("Redis backend requires a redis_secret_ref")
        if self.database.engine != "sqlite" and not self.database.connection_secret_ref:
            raise ValueError("A non-SQLite database requires a connection_secret_ref")
        return self


class AdminSettingsStore:
    """Atomic settings-file store; configure a persistent volume in deployments."""

    def __init__(self):
        self.path = Path(os.getenv("HC_SETTINGS_PATH", ".hidden_core/settings.json"))
        self.lock = threading.RLock()
        self._settings = self._load()

    def _load(self):
        try:
            if self.path.is_file():
                return AdminSettings.model_validate_json(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            # Invalid persisted configuration must not crash the API or be silently trusted.
            pass
        return AdminSettings()

    def get(self):
        with self.lock:
            return self._settings.model_copy(deep=True)

    def update(self, settings: AdminSettings):
        with self.lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, temp_name = tempfile.mkstemp(prefix=".hc-settings-", dir=self.path.parent)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(settings.model_dump_json(indent=2))
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(temp_name, 0o600)
                os.replace(temp_name, self.path)
            finally:
                if os.path.exists(temp_name):
                    os.unlink(temp_name)
            self._settings = settings.model_copy(deep=True)
            return self.get()


admin_settings_store = AdminSettingsStore()
