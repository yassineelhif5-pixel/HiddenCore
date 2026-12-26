"""Core API models. Context is limited to operational metadata, never business payloads."""
from pydantic import BaseModel, Field, field_validator


_ALLOWED_CONTEXT_KEYS = {
    "environment",
    "region",
    "request_id",
    "trace_id",
    "verified",
    "network_zone",
    "workload_type",
}


class EvaluationRequest(BaseModel):
    subject: str = Field(min_length=1, max_length=200)
    action: str = Field(min_length=1, max_length=200)
    resource: str = Field(min_length=1, max_length=500)
    context: dict[str, str | int | float | bool | None] = Field(default_factory=dict, max_length=7)

    @field_validator("context")
    @classmethod
    def validate_technical_context(cls, value):
        unknown = set(value) - _ALLOWED_CONTEXT_KEYS
        if unknown:
            raise ValueError(
                "Context accepts technical metadata keys only: "
                + ", ".join(sorted(_ALLOWED_CONTEXT_KEYS))
            )
        if any(isinstance(item, str) and len(item) > 128 for item in value.values()):
            raise ValueError("Technical context string values are limited to 128 characters")
        return value


class EvaluationResult(BaseModel):
    decision: str
    reason: str
    policy_id: str | None = None
